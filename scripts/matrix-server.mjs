#!/usr/bin/env node
/**
 * matrix-server.mjs — 零依赖原生 SSE 实时攻防大屏服务 (Live Matrix Server)
 *
 * 核心功能：
 * 1. 采用 Node.js 原生 http / fs / path 模块编写，零第三方 npm 依赖，开箱即用；
 * 2. 默认监听本地端口 30142 (与主服务 30141 物理隔离，互不干扰)；
 * 3. 提供 /events 端点 (Server-Sent Events / SSE 协议)：
 *    - 实时监听 cwd/pix-live-matrix.json 文件更新，毫秒级向前端推流最新增量；
 * 4. 提供 /api/matrix REST 端点与 / 根路由原生赛博暗黑主题大屏前端页面。
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const PORT = Number.parseInt(process.env.PIX_MATRIX_PORT || "30142", 10);
const HOST = process.env.PIX_MATRIX_HOST || "127.0.0.1";

const sseClients = new Set();

function resolveRuntimeCwd(cwdOverride) {
	return path.resolve(cwdOverride || process.cwd());
}

function shouldMaskForPublic(cwd) {
	const env = String(process.env.PIX_PROFILE || "").trim().toLowerCase();
	if (env === "operator" || env === "local") return false;
	if (env === "public_ci" || env === "public" || env === "opensource") return true;
	for (const p of [
		path.join(cwd, "pix-config.json"),
		path.join(cwd, "extension", "pix-config.json"),
	]) {
		try {
			if (fs.existsSync(p)) {
				const cfg = JSON.parse(fs.readFileSync(p, "utf8"));
				const prof = String(cfg?.profile || "").trim().toLowerCase();
				if (prof === "operator" || prof === "local") return false;
				if (prof === "public_ci" || prof === "public" || prof === "opensource") return true;
			}
		} catch {}
	}
	return true;
}

function maskTraceSnippet(text) {
	return String(text || "")
		.replace(/(Authorization:\s*Bearer\s+)[^\s\r\n"']+/gi, "$1[REDACTED_TOKEN]")
		.replace(/(Authorization:\s*Basic\s+)[^\s\r\n"']+/gi, "$1[REDACTED_CREDENTIAL]")
		.replace(/(Cookie:\s*)[^\r\n"']+/gi, "$1[REDACTED_COOKIE]")
		.replace(/((?:X-(?:Api-Key|Token|Auth-Token|Access-Token)|Api-Key|Private-Token):\s*)[^\r\n"']+/gi, "$1[REDACTED_TOKEN]")
		.replace(/("(?:password|passwd|secret|client_secret|token|accessToken|access_token|refreshToken)"\s*:\s*")[^"]+(")/gi, "$1[REDACTED_SECRET]$2")
		.replace(/(^|[^\d])(1[3-9]\d)\d{4}(\d{4})(?=[^\d]|$)/g, "$1$2****$3")
		.replace(/(^|[^\w])([1-9]\d{5})\d{8}(\d{3}[\dXx])(?=[^\w]|$)/g, "$1$2********$3")
		.replace(/([a-zA-Z0-9_.+-]{1,2})[a-zA-Z0-9_.+-]+(@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)/g, "$1***$2");
}

const emptySwarm = () => ({
	maxConcurrency: 2,
	activeSlots: 0,
	totalSlots: 4,
	slots: Array.from({ length: 4 }, (_, i) => ({
		id: `slot-${i + 1}`,
		status: "idle",
		workerId: null,
		targetHost: null,
		modelTier: "FastTier",
		turnCount: 0,
		elapsedMs: 0,
		currentAction: "等待派发任务",
	})),
	hostLocks: [],
	throttle: { state: "normal", currentWindow: 2, inCooldown: false },
});

/** Read the local snapshot; absent Swarm fields receive an idle display placeholder. */
export function getMatrixData(cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	const matrixFile = path.join(workDir, "pix-live-matrix.json");
	if (fs.existsSync(matrixFile)) {
		try {
			const parsed = JSON.parse(fs.readFileSync(matrixFile, "utf8"));
			return { ...parsed, swarm: parsed.swarm ?? emptySwarm() };
		} catch {
			// Ignore malformed or unreadable snapshots and return an idle view.
		}
	}
	return {
		version: "3.5.2",
		updatedAt: new Date().toISOString(),
		lastSource: "idle",
		metrics: {
			totalEndpoints: 0,
			closedEndpoints: 0,
			closedPercentage: 0,
			confirmedCount: 0,
			rejectedCount: 0,
			blockedCount: 0,
			escalatingCount: 0,
			bypassingCount: 0,
			probingCount: 0,
			discoveredCount: 0,
		},
		currentFocus: null,
		hosts: [],
		endpoints: [],
		swarm: emptySwarm(),
	};
}

/** 广播 SSE 增量事件给所有已连接的浏览器客户端 */
export function broadcastSSE(data) {
	const payload = `data: ${JSON.stringify(data)}\n\n`;
	for (const client of sseClients) {
		if (client.destroyed || client.writableEnded) {
			sseClients.delete(client);
			continue;
		}
		try {
			client.write(payload);
		} catch {
			sseClients.delete(client);
		}
	}
}

/** Start a watcher only for an explicitly started server; returns a cleanup function. */
export function watchMatrixFile(cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	let watchDebounce = null;
	let watcher = null;
	try {
		if (fs.existsSync(workDir)) {
			watcher = fs.watch(workDir, (_eventType, filename) => {
				if (filename !== "pix-live-matrix.json") return;
				if (watchDebounce) clearTimeout(watchDebounce);
				watchDebounce = setTimeout(() => broadcastSSE(getMatrixData(workDir)), 150);
			});
			if (watcher && typeof watcher.unref === "function") {
				watcher.unref();
			}
		}
	} catch {
		// Filesystem watching is optional; REST reads still return the current snapshot.
	}
	return () => {
		if (watchDebounce) clearTimeout(watchDebounce);
		watcher?.close();
	};
}

/** 读取安全沙箱内的 .pix/artifacts 或 .pix/evidence 文件切片 */
export function readMatrixArtifactSlice(relPath, offset = 0, limit = 120, cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	const rawPath = String(relPath || "").trim().replace(/\\/g, "/");
	if (!rawPath) {
		return { ok: false, status: 400, error: "Missing path parameter" };
	}
	const resolved = path.resolve(workDir, rawPath);
	const allowedDirs = [
		path.resolve(workDir, ".pix", "artifacts"),
		path.resolve(workDir, ".pix", "evidence"),
	];
	const normResolved = process.platform === "win32" ? resolved.toLowerCase() : resolved;
	const isInsideSandbox = allowedDirs.some((dir) => {
		const normDir = process.platform === "win32" ? dir.toLowerCase() : dir;
		return normResolved.startsWith(normDir + path.sep);
	});
	if (!isInsideSandbox) {
		return {
			ok: false,
			status: 403,
			error: "Forbidden: only files inside .pix/artifacts/ or .pix/evidence/ can be read",
		};
	}
	if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
		return { ok: false, status: 404, error: `File not found: ${rawPath}` };
	}
	const mask = shouldMaskForPublic(workDir);
	const rawLines = fs.readFileSync(resolved, "utf8").split("\n");
	const safeOffset = Math.max(0, Number.parseInt(String(offset), 10) || 0);
	const safeLimit = Math.max(1, Math.min(200, Number.parseInt(String(limit), 10) || 120));
	const slicedLines = rawLines.slice(safeOffset, safeOffset + safeLimit).map((line) =>
		mask ? maskTraceSnippet(line) : line,
	);
	return {
		ok: true,
		status: 200,
		data: {
			filePath: rawPath,
			totalLines: rawLines.length,
			offset: safeOffset,
			limit: safeLimit,
			content: slicedLines.join("\n"),
			hasMore: safeOffset + safeLimit < rawLines.length,
		},
	};
}

/** 读取只读 Worker/Planner 过程轨迹 */
export function readMatrixTraces(options = {}, cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	const tracesDir = path.join(workDir, ".pix", "traces");
	const mask = shouldMaskForPublic(workDir);
	const filterWorker = String(options.workerId || "").trim();
	const query = String(options.q || "").trim().toLowerCase();
	const limit = Math.max(1, Math.min(200, Number.parseInt(String(options.limit || "50"), 10) || 50));

	if (!fs.existsSync(tracesDir)) {
		return { totalFiles: 0, summaries: [], entries: [] };
	}

	const files = fs.readdirSync(tracesDir).filter((f) => f.endsWith(".jsonl")).sort();
	const summaries = [];
	const entries = [];

	for (const file of files) {
		const full = path.join(tracesDir, file);
		let raw = "";
		try {
			raw = fs.readFileSync(full, "utf8");
		} catch {
			continue;
		}
		const lines = raw.split("\n").map((l) => l.trim()).filter(Boolean);
		let fileWorker = file.replace(/\.jsonl$/, "");
		let endpointId;
		let targetUrl;
		let lastTimestamp;

		for (const line of lines) {
			try {
				const rec = JSON.parse(line);
				if (rec.workerId) fileWorker = rec.workerId;
				if (rec.endpointId && !endpointId) endpointId = rec.endpointId;
				if (rec.targetUrl && !targetUrl) targetUrl = rec.targetUrl;
				if (rec.timestamp) lastTimestamp = rec.timestamp;
				if (filterWorker && rec.workerId !== filterWorker) continue;
				if (query) {
					const hay = `${rec.command || ""}\n${rec.content || ""}\n${rec.targetUrl || ""}`.toLowerCase();
					if (!hay.includes(query)) continue;
				}
				if (entries.length < limit) {
					entries.push({
						...rec,
						command: mask && rec.command ? maskTraceSnippet(rec.command) : rec.command,
						content: mask && rec.content ? maskTraceSnippet(rec.content) : rec.content,
					});
				}
			} catch {}
		}

		summaries.push({
			workerId: fileWorker,
			file: `.pix/traces/${file}`,
			endpointId,
			targetUrl,
			entryCount: lines.length,
			lastTimestamp,
		});
	}

	return { totalFiles: files.length, summaries, entries };
}

/** 读取 AttackPlan 规划与全局工作区覆盖率 */
export function readMatrixPlanAndWorkspace(cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	const matrix = getMatrixData(workDir);
	let plan = Array.isArray(matrix.plan) ? matrix.plan : [];
	let coverage = matrix.coverage || null;
	let workspace = { hosts: matrix.hosts || [], endpointsCount: (matrix.endpoints || []).length };

	const stateFile = path.join(workDir, "pix-state.json");
	if (plan.length === 0 && fs.existsSync(stateFile)) {
		try {
			const snap = JSON.parse(fs.readFileSync(stateFile, "utf8"));
			if (Array.isArray(snap?.state?.attackPlan)) plan = snap.state.attackPlan;
		} catch {}
	}

	const wsFile = path.join(workDir, ".pix", "workspace-assets.json");
	if (fs.existsSync(wsFile)) {
		try {
			const ws = JSON.parse(fs.readFileSync(wsFile, "utf8"));
			coverage = ws.coverage || coverage;
			workspace = {
				hosts: ws.hosts || workspace.hosts,
				endpointsCount: Array.isArray(ws.endpoints) ? ws.endpoints.length : workspace.endpointsCount,
				updatedAt: ws.updatedAt,
			};
		} catch {}
	}

	return { plan, coverage, workspace };
}

/** 读取单端点下钻详情（合并 .pix/evidence/ 完整正文） */
export function readMatrixEndpointDetail(idOrUrl, cwdOverride) {
	const workDir = resolveRuntimeCwd(cwdOverride);
	const needle = String(idOrUrl || "").trim();
	if (!needle) return null;

	const matrix = getMatrixData(workDir);
	let ep = (matrix.endpoints || []).find((e) => e.id === needle || e.url === needle) || null;

	const evidenceDir = path.join(workDir, ".pix", "evidence");
	if (fs.existsSync(evidenceDir)) {
		for (const file of fs.readdirSync(evidenceDir)) {
			if (!file.endsWith(".json")) continue;
			try {
				const rec = JSON.parse(fs.readFileSync(path.join(evidenceDir, file), "utf8"));
				if (rec.endpointId === needle || rec.url === needle || (ep && rec.url === ep.url)) {
					const mask = shouldMaskForPublic(workDir);
					return {
						...(ep || {}),
						id: ep?.id || rec.endpointId,
						url: rec.url,
						method: rec.method,
						status: ep?.status || rec.status,
						vulnerabilities: ep?.vulnerabilities || rec.vulnerabilities,
						evidenceFile: `.pix/evidence/${file}`,
						evidenceRequest: mask && rec.evidenceRequest ? maskTraceSnippet(rec.evidenceRequest) : rec.evidenceRequest,
						evidenceResponse: mask && rec.evidenceResponse ? maskTraceSnippet(rec.evidenceResponse) : rec.evidenceResponse,
						testHistory: rec.testHistory || ep?.testHistory || [],
					};
				}
			} catch {}
		}
	}
	if (ep && shouldMaskForPublic(workDir)) {
		return {
			...ep,
			evidenceRequest: ep.evidenceRequest ? maskTraceSnippet(ep.evidenceRequest) : ep.evidenceRequest,
			evidenceResponse: ep.evidenceResponse ? maskTraceSnippet(ep.evidenceResponse) : ep.evidenceResponse,
		};
	}
	return ep;
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>PiX — 攻防接口测试实时监控大屏</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    :root {
      --bg: #0b0f19;
      --card: #111827;
      --border: #1f293d;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --primary: #3b82f6;
      --green: #10b981;
      --red: #ef4444;
      --yellow: #f59e0b;
      --purple: #8b5cf6;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 14px;
      min-height: 100vh;
    }
    header {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px 20px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 15px;
      font-weight: 700;
    }
    .pulse {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 10px var(--green);
      animation: p 2s infinite;
    }
    @keyframes p { 0%,100%{opacity:1} 50%{opacity:.3} }
    .stats-bar {
      display: flex;
      gap: 18px;
      font-size: 12px;
      color: var(--muted);
      flex-wrap: wrap;
      width: 100%;
      border-top: 1px solid var(--border);
      padding-top: 10px;
      margin-top: 6px;
    }
    .stats-bar b { color: var(--text); }
    .progress-wrap {
      width: 100%;
      height: 8px;
      background: #1f2937;
      border-radius: 999px;
      overflow: hidden;
      display: flex;
      margin-top: 4px;
    }
    .seg { height: 100%; transition: width .3s ease; }
    .main-grid {
      display: grid;
      grid-template-columns: 280px 1fr;
      gap: 14px;
      flex: 1;
    }
    @media (max-width: 860px) { .main-grid { grid-template-columns: 1fr; } }
    .card-panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 6px;
      max-height: 480px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th { background: #0f172a; padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; position: sticky; top: 0; }
    td { padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    tr:hover { background: rgba(255,255,255,0.03); cursor: pointer; }
    .badge {
      font-size: 10px;
      padding: 2px 7px;
      border-radius: 12px;
      font-weight: 600;
      display: inline-block;
    }
    .badge.confirmed { background: rgba(239,68,68,0.2); color: #fca5a5; }
    .badge.rejected { background: rgba(16,185,129,0.18); color: #86efac; }
    .badge.bypassing { background: rgba(139,92,246,0.2); color: #c4b5fd; }
    .badge.probing { background: rgba(245,158,11,0.2); color: #fcd34d; }
    .badge.discovered { background: rgba(100,116,139,0.2); color: #94a3b8; }
    .badge.escalating { background: rgba(59,130,246,0.2); color: #93c5fd; }
    .method { font-weight: 700; font-size: 10px; padding: 1px 4px; border-radius: 3px; }
    .method.get { background: #1e3a8a; color: #93c5fd; }
    .method.post { background: #064e3b; color: #6ee7b7; }
    .code-box {
      background: #080c14;
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 10px;
      font-size: 11px;
      max-height: 160px;
      overflow-x: auto;
      white-space: pre-wrap;
      color: #cbd5e1;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="pulse" id="sse-pulse"></span>
      PiX 攻防接口测试实时监控大屏 (Live SSE Matrix)
    </div>
    <div style="font-size: 11px; color: var(--muted);" id="sse-status">
      已建立 SSE 实时通道 (端口 30142)
    </div>
    <div class="stats-bar">
      <div>全部资产: <b id="stat-hosts">0</b> 主机</div>
      <div>提取端点: <b id="stat-total">0</b> 接口</div>
      <div>已闭环: <b id="stat-closed" style="color: var(--green);">0</b> (<span id="stat-pct">0%</span>)</div>
      <div>坐实漏洞: <b id="stat-vuln" style="color: var(--red);">0</b> 处</div>
      <div>变异绕过中: <b id="stat-bypassing" style="color: var(--purple);">0</b> 处</div>
      <div>焦点攻坚: <b id="stat-focus" style="color: #60a5fa;">空闲</b></div>
      <div>并发窗口: <b id="stat-concurrency" style="color: #60a5fa;">2</b></div>
      <div>活跃 Worker: <b id="stat-active-workers" style="color: var(--yellow);">0/4</b></div>
    </div>
    <div class="progress-wrap">
      <div class="seg" id="b-confirmed" style="background: var(--red); width: 0%;"></div>
      <div class="seg" id="b-rejected" style="background: var(--green); width: 0%;"></div>
      <div class="seg" id="b-bypassing" style="background: var(--purple); width: 0%;"></div>
      <div class="seg" id="b-probing" style="background: var(--yellow); width: 0%;"></div>
      <div class="seg" id="b-discovered" style="background: #475569; width: 0%;"></div>
    </div>
  </header>

  <div class="main-grid">
    <div class="card-panel">
      <div style="font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase;">目标站点资产</div>
      <div id="hosts-container" style="display:flex; flex-direction:column; gap:8px;"></div>
      <div style="font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase; margin-top:8px;">Swarm 调度槽位（快照）</div>
      <div id="slots-container" style="display:flex; flex-direction:column; gap:6px;"></div>
      <div style="font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase; margin-top:8px;">HostMutex 站点锁（快照）</div>
      <div id="locks-container" style="display:flex; flex-direction:column; gap:6px;"></div>
    </div>

    <div class="card-panel">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase;">全量接口台账矩阵</span>
        <span style="font-size: 11px; color: var(--muted);" id="table-summary">0 接口</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:60px;">方法</th>
              <th>URL 端点</th>
              <th>核心参数</th>
              <th style="width:70px; text-align:center;">测试次数</th>
              <th style="width:95px;">状态机</th>
              <th>实测结论</th>
            </tr>
          </thead>
          <tbody id="ep-tbody"></tbody>
        </table>
      </div>

      <div style="border-top:1px solid var(--border); padding-top:10px; display:flex; flex-direction:column; gap:8px;">
        <div style="font-size:12px; font-weight:600;" id="drawer-title">点击上方任意接口查看实时复现报文与证据</div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <div>
            <div style="font-size:10px; color:var(--muted); margin-bottom:2px;">原始请求包 (Raw Request):</div>
            <div class="code-box" id="drawer-req">暂无</div>
          </div>
          <div>
            <div style="font-size:10px; color:var(--muted); margin-bottom:2px;">响应差分证据 (Response Diff):</div>
            <div class="code-box" id="drawer-resp">暂无</div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let currentData = null;
    let selectedId = null;

    function textNode(value) { return document.createTextNode(String(value ?? '')); }
    function renderRows(containerId, items, formatter, emptyText) {
      const box = document.getElementById(containerId);
      box.replaceChildren();
      if (!items.length) {
        const empty = document.createElement('div');
        empty.style.color = 'var(--muted)';
        empty.style.fontSize = '11px';
        empty.textContent = emptyText;
        box.append(empty);
        return;
      }
      for (const item of items) {
        const row = document.createElement('div');
        row.className = 'slot-card';
        row.style.cssText = 'background:#080c14;border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:11px';
        row.append(textNode(formatter(item)));
        box.append(row);
      }
    }

    function render(data) {
      if (!data) return;
      currentData = data;
      const m = data.metrics || {};
      const swarm = data.swarm || {};
      const total = m.totalEndpoints || 0;
      document.getElementById('stat-concurrency').textContent = swarm.maxConcurrency ?? 2;
      document.getElementById('stat-active-workers').textContent = (swarm.activeSlots ?? 0) + '/' + (swarm.totalSlots ?? 4);
      renderRows('slots-container', swarm.slots || [], s => s.id + ' | ' + s.status + ' | Worker: ' + (s.workerId || '空闲') + ' | ' + (s.currentAction || ''), '暂无槽位快照');
      renderRows('locks-container', swarm.hostLocks || [], l => l.host + ' → ' + l.workerId, '无活动站点锁定');

      document.getElementById('stat-hosts').innerText = (data.hosts || []).length;
      document.getElementById('stat-total').innerText = total;
      document.getElementById('stat-closed').innerText = m.closedEndpoints || 0;
      document.getElementById('stat-pct').innerText = (m.closedPercentage || 0) + '%';
      document.getElementById('stat-vuln').innerText = m.confirmedCount || 0;
      document.getElementById('stat-bypassing').innerText = m.bypassingCount || 0;
      document.getElementById('stat-focus').innerText = data.currentFocus ? (data.currentFocus.method + ' ' + data.currentFocus.url) : '无活动焦点';

      if (total > 0) {
        document.getElementById('b-confirmed').style.width = ((m.confirmedCount / total) * 100) + '%';
        document.getElementById('b-rejected').style.width = ((m.rejectedCount / total) * 100) + '%';
        document.getElementById('b-bypassing').style.width = ((m.bypassingCount / total) * 100) + '%';
        document.getElementById('b-probing').style.width = ((m.probingCount / total) * 100) + '%';
        document.getElementById('b-discovered').style.width = ((m.discoveredCount / total) * 100) + '%';
      }

      // 渲染 Hosts
      renderRows('hosts-container', data.hosts || [], h => [h.hostname || h.ips?.[0] || '未知主机', h.isCompromised ? 'PWNED' : h.networkScope || 'EXT', (h.ips || []).join('/')].join(' | '), '暂无存活主机资产');

      // Render endpoint rows with DOM text nodes rather than HTML interpolation.
      const tbody = document.getElementById('ep-tbody');
      tbody.replaceChildren();
      for (const e of data.endpoints || []) {
        const row = document.createElement('tr');
        row.addEventListener('click', () => selectEp(e.id));
        for (const value of [e.method, e.url, (e.params || []).join(', ') || '-', e.testedTimes || 0, e.status, (e.vulnerabilities || []).join('、') || '-']) {
          const cell = document.createElement('td');
          cell.append(textNode(value));
          row.append(cell);
        }
        tbody.append(row);
      }
      if (!(data.endpoints || []).length) {
        const row = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 6;
        cell.textContent = '暂无接口台账记录';
        cell.style.cssText = 'text-align:center;padding:20px;color:var(--muted)';
        row.append(cell);
        tbody.append(row);
      }

      document.getElementById('table-summary').innerText = \`共 \${total} 端点\`;
      if (selectedId) selectEp(selectedId);
    }

    function selectEp(id) {
      selectedId = id;
      if (!currentData || !currentData.endpoints) return;
      const ep = currentData.endpoints.find(e => e.id === id);
      if (!ep) return;
      document.getElementById('drawer-title').innerText = \`[\${ep.id}] \${ep.method} \${ep.url} (已测 \${ep.testedTimes} 次 | 状态: \${ep.status.toUpperCase()})\`;
      document.getElementById('drawer-req').innerText = ep.evidenceRequest || '未捕获原始请求包';
      document.getElementById('drawer-resp').innerText = ep.evidenceResponse || '未捕获差分响应特征';
    }

    // 建立 SSE 实时通道
    function initSSE() {
      const evt = new EventSource('/events');
      evt.onmessage = (e) => {
        try { render(JSON.parse(e.data)); } catch {}
      };
      evt.onerror = () => {
        document.getElementById('sse-status').innerText = '正在尝试重连 SSE...';
      };
      evt.onopen = () => {
        document.getElementById('sse-status').innerText = 'SSE 实时推流已就绪 (端口 30142)';
      };
    }

    fetch('/api/matrix').then(r => r.json()).then(render).finally(initSSE);
  </script>
</body>
</html>`;

/** Passive read-only HTTP server. Caller chooses a local bind address; import alone opens nothing. */
export function createMatrixServer(options = {}) {
	const cwdOverride = options.cwd;
	return http.createServer((req, res) => {
	let url;
	try {
		url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
	} catch {
		res.writeHead(400, { "Content-Type": "application/json" });
		res.end(JSON.stringify({ error: "Bad Request", message: "Malformed request URL" }));
		return;
	}

	// Passive telemetry only: reject all methods that could be interpreted as writes.
	if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
		res.writeHead(405, {
			"Content-Type": "application/json",
			Allow: "GET, HEAD, OPTIONS",
			"Access-Control-Allow-Origin": "*",
		});
		res.end(JSON.stringify({ error: "Method Not Allowed", message: "PiX Matrix Server is read-only; state changes must use the authorized CLI session." }));
		return;
	}

	const jsonReply = (status, data) => {
		res.writeHead(status, {
			"Content-Type": "application/json",
			"Access-Control-Allow-Origin": "*",
		});
		res.end(JSON.stringify(data));
	};

	// 1. SSE 实时推流
	if (url.pathname === "/events") {
		res.writeHead(200, {
			"Content-Type": "text/event-stream",
			"Cache-Control": "no-cache",
			Connection: "keep-alive",
			"Access-Control-Allow-Origin": "*",
		});
		res.write(`data: ${JSON.stringify(getMatrixData(cwdOverride))}\n\n`);
		sseClients.add(res);
		req.on("close", () => sseClients.delete(res));
		return;
	}

	// 2. REST API 只读接口
	if (url.pathname === "/api/matrix" || url.pathname === "/api/snapshot") {
		jsonReply(200, getMatrixData(cwdOverride));
		return;
	}

	if (url.pathname === "/api/artifact") {
		const relPath = url.searchParams.get("path") || "";
		const offset = url.searchParams.get("offset") || "0";
		const limit = url.searchParams.get("limit") || "120";
		const slice = readMatrixArtifactSlice(relPath, offset, limit, cwdOverride);
		if (!slice.ok) {
			jsonReply(slice.status, { error: slice.error });
			return;
		}
		jsonReply(200, slice.data);
		return;
	}

	if (url.pathname === "/api/traces") {
		const result = readMatrixTraces(
			{
				workerId: url.searchParams.get("workerId") || "",
				q: url.searchParams.get("q") || "",
				limit: url.searchParams.get("limit") || "50",
			},
			cwdOverride,
		);
		jsonReply(200, result);
		return;
	}

	if (url.pathname === "/api/plan") {
		jsonReply(200, readMatrixPlanAndWorkspace(cwdOverride));
		return;
	}

	if (url.pathname === "/api/endpoint") {
		const id = url.searchParams.get("id") || "";
		const detail = readMatrixEndpointDetail(id, cwdOverride);
		if (!detail) {
			jsonReply(404, { error: `Endpoint not found: ${id}` });
			return;
		}
		jsonReply(200, detail);
		return;
	}

	// 3. HTML 大屏页面
	res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
	res.end(HTML_PAGE);
});

}

if (process.argv[1] && /matrix-server\.mjs$/i.test(process.argv[1].replace(/\\/g, '/'))) {
	const server = createMatrixServer();
	const stopWatcher = watchMatrixFile();
	server.on('close', stopWatcher);
	server.on('error', (err) => {
		console.error(`[PiX Matrix Server] 启动/监听失败: ${err.message}`);
		stopWatcher();
		process.exitCode = 1;
	});
	server.listen(PORT, HOST, () => {
		console.log(`[PiX Matrix Server] 只读遥测大屏已启动: http://${HOST}:${PORT}`);
	});
}
