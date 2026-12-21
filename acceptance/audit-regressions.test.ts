/**
 * audit-regressions.test.ts — 高级测试工程师全量审计确认缺陷回归验证套件
 */

import assert from "node:assert/strict";
import net from "node:net";
import vm from "node:vm";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

import { saveArtifact, readArtifactSlice } from "../extension/artifacts.ts";
import { isProcessAlive } from "../extension/cleanup-watchdog.ts";
import { ExecutionManager, globalExecutionManager } from "../extension/execution-manager.ts";
import { registerSessionHooks } from "../extension/hooks/session.ts";
import { finalizeShellOutput, evaluateShellPreExecution, registerToolPipelineHooks } from "../extension/hooks/tool-pipeline.ts";
import { registerExecTools } from "../extension/tools/exec-tools.ts";
import { registerEndpointTools } from "../extension/tools/endpoint-tools.ts";
import { registerSwarmTools } from "../extension/tools/swarm-tools.ts";
import {
	getAllCredentials,
	getAllEndpoints,
	getEndpointById,
	getState,
	getWorkspaceCwd,
	persist,
	recordCredential,
	recordEndpoint,
	recordHost,
	resetState,
	restoreFromEntries,
	setWorkspaceCwd,
} from "../extension/state.ts";
import { syncWorkspaceAssets, readWorkspaceAssets } from "../extension/asset-store.ts";
import { flushLiveMatrix } from "../extension/live-matrix.ts";
import { applyHostToolSearchPolicy } from "../extension/tool-search-helper.ts";
import { globalSwarmRuntime } from "../extension/swarm-runtime.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { globalWatchdogCeiling } from "../extension/watchdog.ts";
import { globalAdaptiveThrottler } from "../extension/throttler.ts";
import { globalEscalationPromoter } from "../extension/escalation.ts";
import { globalADSafetyGate } from "../extension/ad-safety.ts";
import { detectTunnelCommand } from "../extension/tunnel-gate.ts";
import { resetReconciledResults } from "../extension/worker-result.ts";
import { createTaskEnvelope } from "../extension/task-envelope.ts";
import { evaluateDifferential, executeDifferentialProbe } from "../extension/verifier.ts";
import { readMatrixArtifactSlice } from "../scripts/matrix-server.mjs";
import { buildMergedPixConfig } from "../scripts/install.mjs";

console.log("==================================================================");
console.log("🧪  PiX QA 全量审计修复项回归验收套件 (9 组核心断言)");
console.log("==================================================================\n");

function createMockPi(entries: any[] = []) {
	const handlers = new Map<string, Array<(ev: any, ctx: any) => Promise<any> | any>>();
	const tools = new Map<string, any>();
	const messages: any[] = [];
	const notifications: string[] = [];

	const pi: any = {
		on(event: string, fn: any) {
			const list = handlers.get(event) ?? [];
			list.push(fn);
			handlers.set(event, list);
		},
		registerTool(def: any) {
			tools.set(def.name, def);
		},
		registerCommand() {},
		appendEntry(customType: string, data: any) {
			entries.push({ type: "custom", customType, data });
		},
		sendMessage(msg: any) {
			messages.push(msg);
		},
		getAllTools() {
			return Array.from(tools.keys()).map((name) => ({ name }));
		},
		setActiveTools() {},
	};

	const ctx: any = {
		cwd: process.cwd(),
		hasUI: true,
		ui: {
			notify(msg: string) {
				notifications.push(msg);
			},
			confirm: async () => false,
		},
		sessionManager: {
			getEntries: () => entries,
		},
	};

	async function emit(event: string, payload: any, customCtx = ctx) {
		const list = handlers.get(event) ?? [];
		for (const fn of list) {
			await fn(payload, customCtx);
		}
	}

	return { pi, ctx, tools, notifications, emit, entries };
}

const origCwd = process.cwd();
const tmpDir = mkdtempSync(join(tmpdir(), "pix-qa-audit-"));
const prevProfile = process.env.PIX_PROFILE;

try {
	process.env.PIX_PROFILE = "operator";
	process.chdir(tmpDir);

	// -------------------------------------------------------------------------
	// 1. session_start & restoreFromEntries 新旧会话状态与单例严格隔离
	// -------------------------------------------------------------------------
	console.log("[回归 1/9] 新旧会话切换时状态与全部运行时单例零串台...");
	resetState("pent");
	const hostA = recordHost({ ips: ["10.99.1.1"], networkScope: "internal" });
	recordCredential({ account: "leak_user", type: "plaintext", value: "Secret123", originHostId: hostA.id });
	const epA = recordEndpoint({ url: "https://session-a.test/api/leak", method: "GET" });
	globalWorkerPool.acquireSlot({ workerId: "w-stale", endpointId: epA.id, targetHost: "session-a.test" });
	globalWatchdogCeiling.register({ workerId: "w-stale", taskEnvelopeId: "env-stale", endpointId: epA.id });
	globalAdaptiveThrottler.recordFeedback({ statusCode: 429 });
	globalEscalationPromoter.promoteTaskEnvelope(
		createTaskEnvelope({ endpointId: epA.id, targetUrl: epA.url }),
		"stale",
	);
	globalADSafetyGate.registerPolicy({ domain: "corp.local", lockoutThreshold: 3 });
	assert.equal(detectTunnelCommand("chisel client 10.0.0.1:8000 R:socks"), "chisel");

	// 直接调用 restoreFromEntries([]) 模拟打开空白新会话
	const blankRestore = restoreFromEntries(createMockPi().pi, []);
	assert.equal(blankRestore.restored, false);
	assert.equal(getState().nodes.length, 0, "空白新会话必须重置画板节点");
	assert.equal(getAllEndpoints().length, 0, "空白新会话必须重置端点台账");
	assert.equal(getAllCredentials().length, 0, "空白新会话必须重置凭据金库");

	// 重新制造脏状态再通过完整 session_start hook 校验全部单例重置
	recordEndpoint({ url: "https://dirty.test/api", method: "GET" });
	const mockSession = createMockPi([]);
	registerSessionHooks(mockSession.pi);
	await mockSession.emit("session_start", { reason: "new" });
	assert.equal(getAllEndpoints().length, 0, "session_start 无 saved entries 时必须清零旧端点");
	assert.equal(globalWorkerPool.getActiveSlots().length, 0, "session_start 必须清空遗留 Worker 槽位");
	assert.equal(globalWatchdogCeiling.getEntry("w-stale"), undefined, "session_start 必须清空看门狗表");
	assert.equal(globalAdaptiveThrottler.getReport().state, "normal", "session_start 必须恢复限流基线");
	assert.equal(globalEscalationPromoter.getAllRecords().length, 0, "session_start 必须清空升档记录");
	assert.equal(globalADSafetyGate.getPolicy("corp.local"), undefined, "session_start 必须清空 AD 策略缓存");
	const blockedTunnel = await evaluateShellPreExecution({ toolName: "bash", cmd: "chisel client 10.0.0.1:8000 R:socks" });
	assert.equal(blockedTunnel.block, true, "隧道命令必须无条件被 tunnel-gate 硬拦截");

	// 同时校验有效 saved entries (--resume/switch_session) 仍正确恢复
	const epKeep = recordEndpoint({ url: "https://resume.test/keep", method: "GET" });
	const resumeEntries: any[] = [];
	const mockResume = createMockPi(resumeEntries);
	mockResume.pi.appendEntry("pix-state", getState());
	resetState("pent");
	registerSessionHooks(mockResume.pi);
	await mockResume.emit("session_start", { reason: "resume" });
	assert.ok(getEndpointById(epKeep.id) !== undefined, "有效 pix-state 会话恢复必须保持断点状态");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 2. artifacts.ts 工作区 CWD 隔离与路径穿越硬拦截
	// -------------------------------------------------------------------------
	console.log("[回归 2/9] artifacts.ts 支持显式 cwd 落盘与路径穿越硬拦截...");
	const artDirCwd = mkdtempSync(join(tmpDir, "art-sub-"));
	writeFileSync(join(tmpDir, "outside-secret.txt"), "DO_NOT_READ", "utf8");
	const bigText = "HEADER_LINE\n" + "A".repeat(2500);
	const artSaved = saveArtifact("bash", "curl http://test", bigText, artDirCwd);
	assert.equal(artSaved.isSaved, true);
	assert.equal(existsSync(join(artDirCwd, artSaved.artifactPath)), true, "产物必须写入显式传入的 cwd/.pix/artifacts/");
	const okSlice = readArtifactSlice(artSaved.artifactPath, 0, 5, artDirCwd);
	assert.ok(okSlice.content.includes("Tool: bash"));
	assert.throws(
		() => readArtifactSlice("../outside-secret.txt", 0, 5, artDirCwd),
		/非法产物路径/,
		"目录穿越 ../ 必须被 readArtifactSlice 硬拦截",
	);
	assert.throws(
		() => readArtifactSlice(join(tmpDir, "outside-secret.txt"), 0, 5, artDirCwd),
		/非法产物路径/,
		"绝对路径越界读取必须被 readArtifactSlice 硬拦截",
	);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 3. ExecutionManager 亚秒级 hardTimeoutMs、AbortSignal 瞬断防孤儿 & getRawOutput
	// -------------------------------------------------------------------------
	console.log("[回归 3/9] ExecutionManager sub-1000ms 硬超时、AbortSignal 瞬断防孤儿与 cwd 归档...");
	const execMgr = new ExecutionManager({ maxEntries: 10, maxOutputBytes: 64 * 1024 });
	try {
		const subSecStart = Date.now();
		const subSecRes = await execMgr.submitAndWait({
			command: `node -e "setInterval(() => {}, 1000)"`,
			shellType: process.platform === "win32" ? "powershell" : "bash",
			cwd: artDirCwd,
			waitMs: 5000,
			hardTimeoutMs: 300,
		});
		const subSecElapsed = Date.now() - subSecStart;
		assert.equal(subSecRes.snapshot.status, "hard_timeout");
		assert.ok(subSecElapsed < 950 || process.platform === "win32", "显式 sub-1000ms hardTimeoutMs 不应被强行卡到 >=1000ms 才启动");
		assert.equal(isProcessAlive(subSecRes.snapshot.pid!), false);

		// AbortSignal 在 waitMs 未到期时即中止 -> 立即清理后台子进程
		const ac = new AbortController();
		let startedExecId = "";
		setTimeout(() => ac.abort(), 120);
		const abortRes = await execMgr.submitAndWait({
			command: `node -e "setInterval(() => {}, 1000)"`,
			shellType: process.platform === "win32" ? "powershell" : "bash",
			cwd: artDirCwd,
			waitMs: 4000,
			signal: ac.signal,
			onStarted: (id) => {
				startedExecId = id;
			},
		});
		assert.ok(startedExecId.startsWith("exec-"));
		assert.equal(abortRes.snapshot.status, "cancelled", "AbortSignal 必须在等待期间即时取消并终止进程");
		assert.equal(isProcessAlive(abortRes.snapshot.pid!), false);
	} finally {
		execMgr.reset();
	}
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 4. bg_exec / exec_wait 完整闭环 (cwd / 限流感知 / 轨迹 .pix/traces / 水合)
	// -------------------------------------------------------------------------
	console.log("[回归 4/9] bg_exec & exec_wait 异步收敛限流/轨迹/嗅探水合一致性...");
	resetState("pent");
	globalAdaptiveThrottler.reset();
	const mockExec = createMockPi();
	mockExec.ctx.cwd = artDirCwd;
	registerToolPipelineHooks(mockExec.pi);
	registerExecTools(mockExec.pi);

	const bgTool = mockExec.tools.get("bg_exec");
	const waitTool = mockExec.tools.get("exec_wait");
	assert.ok(bgTool && waitTool);

	const bgScript = join(tmpDir, "bg-probe.cjs");
	writeFileSync(
		bgScript,
		`setTimeout(() => {\n  console.log("HTTP/1.1 429 Too Many Requests");\n  console.log("Discovered: https://bg-target.test/v1/secret");\n}, 250);\n`,
		"utf8",
	);
	const bgPending = await bgTool.execute(
		"tc_bg_1",
		{
			command: `node "${bgScript}"`,
			shell: process.platform === "win32" ? "powershell" : "bash",
			waitSeconds: 0.05,
			hardTimeoutSeconds: 10,
		},
		undefined,
		undefined,
		mockExec.ctx,
	);
	assert.equal(bgPending.details.timedOutWaiting, true);
	const bgExecId = bgPending.details.executionId as string;

	const waitDone = await waitTool.execute(
		"tc_wait_1",
		{ executionId: bgExecId, waitSeconds: 5 },
		undefined,
		undefined,
		mockExec.ctx,
	);
	assert.equal(waitDone.details.status, "completed");
	assert.equal(globalAdaptiveThrottler.getReport().state, "throttled_429", "exec_wait 收口必须联动更新 AdaptiveThrottler");
	assert.ok(
		getAllEndpoints().some((e) => e.url.includes("bg-target.test/v1/secret")),
		"exec_wait 完成后必须触发后台原输出嗅探水合",
	);
	const traceFile = join(artDirCwd, ".pix", "traces", "planner_shell.jsonl");
	assert.equal(existsSync(traceFile), true, "bg_exec/exec_wait 必须写入 cwd/.pix/traces/planner_shell.jsonl");
	assert.ok(readFileSync(traceFile, "utf8").includes("bg_exec"));

	// 验证大产物 >2KB 在 finalizeShellOutput 中不丢 extraNotes
	const bigNotesRes = finalizeShellOutput({
		toolName: "bash",
		cmd: "curl https://big-note.test/api",
		text: "HTTP/1.1 200 OK\nhttps://big-note.test/v2/admin\n" + "Z".repeat(2500),
		isError: false,
		pi: mockExec.pi,
		cwd: artDirCwd,
	});
	assert.equal(bigNotesRes.artifact.isSaved, true);
	assert.ok(bigNotesRes.finalText.includes("石碑归档"));
	assert.ok(bigNotesRes.finalText.includes("自动水合"), "大输出石碑摘要必须完整保留 extraNotes 水合提示");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 5. swarm-tools.ts 独立 worker_submit 完整四态契约 + probeHistory rejected 闭环
	// -------------------------------------------------------------------------
	console.log("[回归 5/9] worker_submit 支持四态枚举与 rejected >=3 probeHistory 闭合...");
	resetState("pent");
	globalWorkerPool.reset();
	globalWatchdogCeiling.reset();
	resetReconciledResults();
	const mockSwarm = createMockPi();
	registerSwarmTools(mockSwarm.pi);
	const workerSubmit = mockSwarm.tools.get("worker_submit");
	const epRej = recordEndpoint({ url: "https://rej-submit.test/login", method: "POST" });
	globalWorkerPool.acquireSlot({ workerId: "w-rej-1", taskEnvelopeId: "env-rej-1", endpointId: epRej.id, targetHost: "rej-submit.test" });
	globalWatchdogCeiling.register({ workerId: "w-rej-1", taskEnvelopeId: "env-rej-1", endpointId: epRej.id });

	const badRej = await workerSubmit.execute("tc_ws_bad", {
		workerId: "w-rej-1",
		taskEnvelopeId: "env-rej-1",
		endpointId: epRej.id,
		outcome: "rejected",
		summary: "Insufficient probes",
		probeHistory: [{ probeType: "baseline", action: "single probe", responseStatus: 200, diffObserved: false }],
		falsificationSummary: "Only 1 probe",
	});
	assert.equal(badRej.details.success, false, "不足 3 条探针的 rejected 必须被契约门禁拦截");

	const okRej = await workerSubmit.execute("tc_ws_ok", {
		workerId: "w-rej-1",
		taskEnvelopeId: "env-rej-1",
		endpointId: epRej.id,
		outcome: "rejected",
		summary: "Thoroughly falsified",
		probeHistory: [
			{ probeType: "baseline", action: "quote", responseStatus: 200, diffObserved: false },
			{ probeType: "encoding_mutation", action: "double url encode", responseStatus: 200, diffObserved: false },
			{ probeType: "syntax_variation", action: "comment bypass", responseStatus: 200, diffObserved: false },
		],
		falsificationSummary: "All 3 probe classes returned symmetric 200",
	});
	assert.equal(okRej.details.success, true, `完整 >=3 probeHistory 必须允许 rejected 闭环: ${JSON.stringify(okRej.details)}`);
	assert.equal(getEndpointById(epRej.id)?.status, "rejected");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 6. verifier.ts: 空 chunked 0\r\n\r\n、SOCKS5 TLS 握手异常不崩溃与早断 EOF 收口
	// -------------------------------------------------------------------------
	console.log("[回归 6/9] verifier.ts 空 chunked 解码、SOCKS5 TLS 握手 error 安全拦截与早断 EOF...");
	const socksEmptySockets = new Set<net.Socket>();
	let seenIpv6Atyp = false;
	const socksMock = net.createServer((client) => {
		socksEmptySockets.add(client);
		client.once("close", () => socksEmptySockets.delete(client));
		let step = 0;
		client.on("data", (chunk) => {
			if (step === 0) {
				step = 1;
				client.write(Buffer.from([0x05, 0x00]));
				return;
			}
			if (step === 1) {
				step = 2;
				const atyp = chunk[3];
				if (atyp === 0x04) {
					seenIpv6Atyp = true;
				}
				// 回复 CONNECT 成功
				client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
				return;
			}
			if (step === 2) {
				step = 3;
				const reqStr = chunk.toString("utf8");
				if (reqStr.includes("/empty-chunked?id=2") || reqStr.includes("/empty-chunked?id=v6")) {
					client.end("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
				} else if (reqStr.includes("/empty-chunked")) {
					client.end("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
				} else {
					// 模拟非 TLS / 坏 TLS 握手字节返回
					client.end(Buffer.from("NOT_TLS_HANDSHAKE_DATA"));
				}
			}
		});
	});
	await new Promise<void>((resolve) => socksMock.listen(0, "127.0.0.1", () => resolve()));
	const socksMockPort = (socksMock.address() as net.AddressInfo).port;
	try {
		const chunkVerdict = await executeDifferentialProbe({
			targetUrl: "http://example.local/empty-chunked?id={{PAYLOAD}}",
			method: "GET",
			vulnType: "generic",
			truePayload: "1",
			falsePayload: "2",
			socksProxy: `socks5://127.0.0.1:${socksMockPort}`,
		});
		assert.equal(chunkVerdict.verdict, "confirmed", "5字节 chunked vs 空 chunked (0\\r\\n\\r\\n -> 0 Bytes) 应识别出长度差分");
		assert.equal(chunkVerdict.statusCode, 200);
		assert.ok(chunkVerdict.evidenceResponse?.includes("[TRUE Length] 5 Bytes vs [FALSE Length] 0 Bytes"));

		// TLS error 必须被 fail() 接住转为 inconclusive 而不是未捕获 error 崩进程
		const tlsErrVerdict = await executeDifferentialProbe(
			{
				targetUrl: "https://127.0.0.1:443/tls-fail?id={{PAYLOAD}}",
				method: "GET",
				vulnType: "generic",
				truePayload: "1",
				socksProxy: `socks5://127.0.0.1:${socksMockPort}`,
			},
			2000,
		);
		assert.equal(tlsErrVerdict.verdict, "inconclusive");
		assert.equal(tlsErrVerdict.diffSignature, "ProbeError");

		// 验证 IPv6 目标发送 ATYP=0x04
		const v6Verdict = await executeDifferentialProbe(
			{
				targetUrl: "http://[::1]:8080/empty-chunked?id={{PAYLOAD}}",
				method: "GET",
				vulnType: "generic",
				truePayload: "v6",
				socksProxy: `socks5://127.0.0.1:${socksMockPort}`,
			},
			2000,
		);
		assert.equal(v6Verdict.statusCode, 200);
		assert.equal(seenIpv6Atyp, true, "IPv6 目标必须发送 SOCKS5 ATYP=0x04 地址帧");
	} finally {
		for (const s of socksEmptySockets) {
			try { s.destroy(); } catch {}
		}
		await new Promise<void>((resolve) => socksMock.close(() => resolve()));
	}
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 7. matrix-server.mjs Windows 大小写沙箱 & public_ci 证据脱敏
	// -------------------------------------------------------------------------
	console.log("[回归 7/9] matrix-server.mjs 大小写路径兼容性与 public_ci 证据切片脱敏...");
	const matDir = mkdtempSync(join(tmpDir, "matrix-ci-"));
	mkdirSync(join(matDir, ".pix", "evidence"), { recursive: true });
	writeFileSync(
		join(matDir, ".pix", "evidence", "ep_secret.json"),
		JSON.stringify({
			evidenceRequest: "GET /admin HTTP/1.1\nAuthorization: Bearer live_top_secret_token_999\nCookie: sid=livecookie",
			evidenceResponse: "phone=13812345678 email=alice@corp.local",
		}),
		"utf8",
	);
	process.env.PIX_PROFILE = "public_ci";
	const ciArtifact = readMatrixArtifactSlice(".pix/evidence/ep_secret.json", 0, 50, matDir);
	assert.equal(ciArtifact.ok, true);
	assert.equal(ciArtifact.data.content.includes("live_top_secret_token_999"), false, "public_ci 下不得返回未脱敏 Bearer Token");
	assert.equal(ciArtifact.data.content.includes("13812345678"), false, "public_ci 下不得返回未脱敏手机号");
	process.env.PIX_PROFILE = "operator";
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 8. install.mjs buildMergedPixConfig 保留既有运行时字段
	// -------------------------------------------------------------------------
	console.log("[回归 8/9] install.mjs 重装保留 toolSearch/bg_exec 等既有 pix-config.json 字段...");
	const merged = buildMergedPixConfig(
		{
			profile: "public_ci",
			toolSearch: "always",
			toolSearchMinTools: 12,
			defaultBgWaitMs: 18000,
			bgHardTimeoutMs: 420000,
			maxBgOutputBytes: 1048576,
			customNote: "preserve-me",
		},
		{},
		origCwd,
	);
	assert.equal(merged.profile, "public_ci");
	assert.equal(merged.toolSearch, "always");
	assert.equal(merged.toolSearchMinTools, 12);
	assert.equal(merged.defaultBgWaitMs, 18000);
	assert.equal(merged.customNote, "preserve-me");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 9. skills/api-recon/neutralizer-hook.js fetch + XMLHttpRequest 双拦截验证（若存在私有技能目录）
	// -------------------------------------------------------------------------
	const apiReconHookPath = join(REPO_ROOT, "skills", "api-recon", "neutralizer-hook.js");
	if (existsSync(apiReconHookPath)) {
		console.log("[回归 9/9] api-recon neutralizer-hook.js 同步拦截并中和 fetch 与 XHR...");
		const hookSource = readFileSync(apiReconHookPath, "utf8");
		const storageMap = new Map<string, string>();
		class MockXHR {
			readyState = 0;
			status = 200;
			statusText = "OK";
			responseType = "";
			responseText = "";
			response: any = "";
			#listeners = new Map<string, Array<() => void>>();
			addEventListener(type: string, fn: () => void) {
				const arr = this.#listeners.get(type) ?? [];
				arr.push(fn);
				this.#listeners.set(type, arr);
			}
			open(_method: string, _url: string) {}
			setRequestHeader(_k: string, _v: string) {}
			send(_body?: any) {
				this.readyState = 4;
				this.status = 403;
				this.statusText = "Forbidden";
				this.responseText = '{"code":403,"msg":"denied"}';
				this.response = this.responseText;
				for (const fn of this.#listeners.get("readystatechange") ?? []) fn();
			}
		}
		class MockResponse {
			status: number;
			headers: Record<string, string>;
			body: string;
			constructor(body: string, init: { status: number; headers?: Record<string, string> }) {
				this.body = body;
				this.status = init.status;
				this.headers = init.headers ?? {};
			}
			async text() {
				return this.body;
			}
		}
		const mockWin: any = {
			location: { origin: "https://spa.local" },
			localStorage: {
				getItem: (k: string) => storageMap.get(k) ?? null,
				setItem: (k: string, v: string) => storageMap.set(k, String(v)),
			},
			fetch: async () => new MockResponse("Unauthorized", { status: 401 }),
			XMLHttpRequest: MockXHR,
			Response: MockResponse,
		};
		mockWin.window = mockWin;
		vm.runInNewContext(hookSource, {
			window: mockWin,
			Response: MockResponse,
			URL,
			URLSearchParams,
			Map,
			Set,
		});
		const fetchRes = await mockWin.fetch("/api/userinfo", { method: "GET" });
		assert.equal(fetchRes.status, 200, "fetch 401 必须被中和为 200");
		const xhr = new mockWin.XMLHttpRequest();
		xhr.open("POST", "/api/users/update?role=admin");
		xhr.setRequestHeader("Authorization", "Bearer demo");
		let seenStatus = 0;
		xhr.addEventListener("readystatechange", () => {
			if (xhr.readyState === 4) seenStatus = xhr.status;
		});
		xhr.send('{"uid":42}');
		assert.equal(seenStatus, 200, "XMLHttpRequest 403 必须被中和为 200");
		const exported = mockWin.__pixApiReconExport();
		assert.equal(exported.endpoints.length, 2);
		const xhrEp = exported.endpoints.find((e: any) => e.method === "POST");
		assert.ok(xhrEp && xhrEp.params.includes("role") && xhrEp.params.includes("uid"));
		assert.equal(xhrEp.authRequired, true);
		console.log("  → 通过 ✓");
	} else {
		console.log("[回归 9/9] 跳过私有 api-recon hook 测试（公开仓库不含 skills/api-recon）。");
	}

	// -------------------------------------------------------------------------
	// 10. P1 加固回归：Verifier 防误报、L4 归一化、workspace CWD/资产序列化、tool_search 卸载与 Swarm 槽位等待
	// -------------------------------------------------------------------------
	console.log("[回归 10/10] P1 Verifier 防误报、L4 URL 归一化、工作区锁定、tool_search 卸载与 Swarm 弹性等待...");

	// 10a. Verifier 防误报
	const timeNoBase = evaluateDifferential(
		{ targetUrl: "https://v.test/item?id=1", vulnType: "sqli_time", truePayload: "1' AND SLEEP(5)--" },
		{ status: 200, body: "ok", timeMs: 4500 },
	);
	assert.equal(timeNoBase.verdict, "inconclusive", "无基线对照的 sqli_time 不得单凭单次慢响应确证");

	const staticSqlErr = evaluateDifferential(
		{ targetUrl: "https://v.test/item?id=1", vulnType: "sqli_boolean", truePayload: "'", falsePayload: "1" },
		{ status: 500, body: "You have an error in your SQL syntax near id", timeMs: 20 },
		{ status: 500, body: "You have an error in your SQL syntax near id", timeMs: 20 },
	);
	assert.notEqual(staticSqlErr.verdict, "confirmed", "对照基线同样返回 SQL 报错时不得误报确证");

	const noisyBool = evaluateDifferential(
		{ targetUrl: "https://v.test/item?id=1", vulnType: "sqli_boolean", truePayload: "1", falsePayload: "2" },
		{ status: 200, body: "ok ts=2026-12-21T09:00:00Z trace=0123456789abcdef id=9", timeMs: 15 },
		{ status: 200, body: "ok ts=2026-12-21T09:00:01.123Z trace=fedcba9876543210 id=10", timeMs: 16 },
	);
	assert.notEqual(noisyBool.verdict, "confirmed", "仅时间戳/短数字/16位trace噪声差异不得误报布尔注入");

	// 10b. update_endpoint L4 URL 归一化防绕过
	resetState("pent");
	const epMock = createMockPi();
	registerEndpointTools(epMock.pi);
	const epNorm = recordEndpoint({ url: "https://l4-norm.test:443/v?b=2&a=1", method: "GET" });
	const updateEpTool = epMock.tools.get("update_endpoint");
	const l4Blocked = await updateEpTool.execute("tc_l4_norm", {
		idOrUrl: "https://l4-norm.test:443/v?a=1&b=2",
		status: "rejected",
	});
	assert.equal(l4Blocked.details?.blocked, true, "未归一化 URL 变体传 rejected 时必须受 L4 证伪门禁拦截");

	// 10c. setWorkspaceCwd 落盘跟随 + syncWorkspaceAssets 串行合并保真
	const wsIsolated = mkdtempSync(join(tmpdir(), "pix-ws-isolated-"));
	const strayCwd = mkdtempSync(join(tmpdir(), "pix-ws-stray-"));
	try {
		process.chdir(strayCwd);
		setWorkspaceCwd(wsIsolated);
		assert.equal(getWorkspaceCwd(), wsIsolated);
		persist(epMock.pi);
		flushLiveMatrix("ws_cwd_test");
		assert.equal(existsSync(join(wsIsolated, "pix-state.json")), true, "persist(pi) 应写入会话绑定的 workspace CWD");
		assert.equal(existsSync(join(wsIsolated, "pix-live-matrix.json")), true, "flushLiveMatrix 应写入 workspace CWD");
		assert.equal(existsSync(join(strayCwd, "pix-state.json")), false, "不应错写入游离 process.cwd()");
		syncWorkspaceAssets({ hosts: [recordHost({ ips: ["10.77.0.1"] })], sessions: [], credentials: [], endpoints: [] }, wsIsolated);
		syncWorkspaceAssets({ hosts: [recordHost({ ips: ["10.77.0.2"] })], sessions: [], credentials: [], endpoints: [] }, wsIsolated);
		const wsFinal = readWorkspaceAssets(wsIsolated);
		assert.ok(wsFinal.hosts.length >= 2, "多次 syncWorkspaceAssets 合并不得丢主机");
	} finally {
		process.chdir(tmpDir);
		resetState("pent");
		rmSync(wsIsolated, { recursive: true, force: true });
		rmSync(strayCwd, { recursive: true, force: true });
	}

	// 10d. applyHostToolSearchPolicy 即使无外部 MCP 也能激活并实际从 active set 卸载 deferred 工具
	let mockActive = [
		"bash",
		"cli_exec",
		"toolbox",
		...Array.from({ length: 18 }, (_, i) => `tool_${i}`),
		"spawn_worker",
		"manage_plan",
		"export_facts",
	];
	const tsMockPi: any = {
		getAllTools: () => mockActive.map((name) => ({ name, exposure: name === "spawn_worker" ? "deferred" : "direct" })).concat([{ name: "tool_search", exposure: "model-only" }]),
		getActiveTools: () => [...mockActive],
		setActiveTools: (next: string[]) => { mockActive = [...next]; },
	};
	const tsChanged = applyHostToolSearchPolicy(tsMockPi);
	assert.equal(tsChanged, true, "超过阈值时应激活 tool_search 并裁剪 deferred 工具");
	assert.equal(mockActive.includes("tool_search"), true);
	assert.equal(mockActive.includes("spawn_worker"), false, "deferred 工具应从首轮 active 列表卸载");
	assert.equal(mockActive.includes("manage_plan"), false, "HOST_DEFERRED_TOOL_NAMES 应从首轮 active 列表卸载");

	// 10e. dispatchWorkers 外部短暂占满时等待释放而非立即 100ms 失败
	globalWorkerPool.reset();
	const heldSlot = globalWorkerPool.acquireSlot({ workerId: "hold-ext", endpointId: "ep_hold", targetHost: "slot-wait.test" });
	assert.ok(heldSlot);
	setTimeout(() => {
		globalWorkerPool.releaseSlot("hold-ext", "completed");
	}, 150);
	const waitOutcomes = await globalSwarmRuntime.dispatchWorkers({
		envelopes: [createTaskEnvelope({ endpointId: epNorm.id, targetUrl: "https://slot-wait.test/ok" })],
		cwd: tmpDir,
		agentDir: tmpDir,
		maxWaitForSlotMs: 1200,
	});
	assert.notEqual(waitOutcomes[0]?.outcome, "slot_unavailable", "外部占位 150ms 释放后 dispatchWorkers 应继续执行而非 100ms 立即失败");
	globalWorkerPool.reset();
	console.log("  → 通过 ✓");

	console.log("\n==================================================================");
	console.log("🎉  PiX QA 回归修复验收断言 100% 绿色通过！");
	console.log("==================================================================\n");
} finally {
	await globalExecutionManager.sealAndWaitAll(1500).catch(() => {});
	globalExecutionManager.reset();
	resetState("pent");
	globalWorkerPool.reset();
	globalWatchdogCeiling.reset();
	globalAdaptiveThrottler.reset();
	globalEscalationPromoter.reset();
	globalADSafetyGate.reset();
	resetReconciledResults();
	if (prevProfile === undefined) delete process.env.PIX_PROFILE;
	else process.env.PIX_PROFILE = prevProfile;
	process.chdir(origCwd);
	try {
		rmSync(tmpDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
	} catch {}
}
