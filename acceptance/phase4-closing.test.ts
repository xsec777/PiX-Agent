/**
 * phase4-closing.test.ts — Phase 4 Verifier(Header/Body/SOCKS5)、Finalizer、根因归并、api-recon、:30142 下钻与 tool_search 验收套件
 */

import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
import { InMemoryCredentialStore } from "../extension/node_modules/@earendil-works/pi-ai/dist/index.js";
import { defineTool, ModelRuntime } from "../extension/node_modules/@earendil-works/pi-coding-agent/dist/index.js";
import { Type } from "../extension/node_modules/typebox/build/index.mjs";
import { executeDifferentialProbe } from "../extension/verifier.ts";
import { verifyFinalizerGate } from "../extension/gate.ts";
import { globalExecutionManager } from "../extension/execution-manager.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { globalWatchdogCeiling } from "../extension/watchdog.ts";
import { assembleDataPlaneReport } from "../extension/report-engine.ts";
import { ingestApiReconCapture } from "../extension/sniffer.ts";
import {
	getAllEndpoints,
	recordEndpoint,
	recordPivotSession,
	resetState,
	updateEndpointStatus,
	writeStateSnapshot,
} from "../extension/state.ts";
import { addPlanSteps, updatePlanStep } from "../extension/plan-store.ts";
import { recordTrace } from "../extension/trace-store.ts";
import { createMatrixServer } from "../scripts/matrix-server.mjs";
import { globalSwarmRuntime } from "../extension/swarm-runtime.ts";
import { createTaskEnvelope } from "../extension/task-envelope.ts";
import { ModelRouter } from "../extension/model-tiering.ts";

console.log("==================================================================");
console.log("🚀  PiX Phase 4: Verifier/SOCKS5、Finalizer、归并、SPA、大屏与 ToolSearch 验收套件");
console.log("==================================================================\n");

const origCwd = process.cwd();
const tmpDir = mkdtempSync(join(tmpdir(), "pix-phase4-"));
const prevProfile = process.env.PIX_PROFILE;

function writeSseToolCall(
	res: http.ServerResponse,
	model: string,
	callId: string,
	name: string,
	argsObj: Record<string, unknown>,
): void {
	res.writeHead(200, {
		"Content-Type": "text/event-stream",
		"Cache-Control": "no-cache",
		Connection: "keep-alive",
	});
	res.write(
		`data: ${JSON.stringify({
			id: `chatcmpl-${callId}`,
			object: "chat.completion.chunk",
			created: Math.floor(Date.now() / 1000),
			model,
			choices: [
				{
					index: 0,
					delta: {
						role: "assistant",
						tool_calls: [{ index: 0, id: callId, type: "function", function: { name, arguments: JSON.stringify(argsObj) } }],
					},
					finish_reason: null,
				},
			],
		})}\n\n`,
	);
	res.write(
		`data: ${JSON.stringify({
			id: `chatcmpl-${callId}`,
			object: "chat.completion.chunk",
			created: Math.floor(Date.now() / 1000),
			model,
			choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
		})}\n\n`,
	);
	res.write("data: [DONE]\n\n");
	res.end();
}

function httpGetJson(url: string): Promise<{ status: number; body: any; raw: string }> {
	return new Promise((resolve, reject) => {
		http
			.get(url, (res) => {
				let raw = "";
				res.on("data", (d) => (raw += d));
				res.on("end", () => {
					try {
						resolve({ status: res.statusCode || 0, body: JSON.parse(raw), raw });
					} catch {
						resolve({ status: res.statusCode || 0, body: null, raw });
					}
				});
			})
			.on("error", reject);
	});
}

try {
	process.env.PIX_PROFILE = "operator";
	process.chdir(tmpDir);
	resetState("pent");
	globalWorkerPool.reset();
	globalWatchdogCeiling.reset();
	globalExecutionManager.reset();

	// -------------------------------------------------------------------------
	// 1. Verifier: Header/Cookie/JSON Body 占位符 + 原生 SOCKS5 跳板隧道透传
	// -------------------------------------------------------------------------
	console.log("[断言 1/6] verifier.ts Header/Cookie/JSON Body 注入与 SOCKS5 跳板透传...");
	let socksConnections = 0;
	const targetHttp = http.createServer((req, res) => {
		const chunks: Buffer[] = [];
		req.on("data", (c) => chunks.push(Buffer.from(c)));
		req.on("end", () => {
			const body = Buffer.concat(chunks).toString("utf8");
			const cookie = String(req.headers["cookie"] || "");
			const xAuth = String(req.headers["x-auth-token"] || "");
			if (cookie.includes("admin-bypass") || xAuth.includes("admin-bypass")) {
				res.writeHead(200, { "Content-Type": "application/json" });
				res.end(JSON.stringify({ role: "superadmin", secret: "HEADER_OK" }));
				return;
			}
			if (body.includes("1=1")) {
				res.writeHead(200, { "Content-Type": "text/plain" });
				res.end("You have an error in your SQL syntax near '1=1'");
				return;
			}
			res.writeHead(403, { "Content-Type": "text/plain" });
			res.end("denied");
		});
	});
	await new Promise<void>((resolve) => targetHttp.listen(0, "127.0.0.1", () => resolve()));
	const targetPort = (targetHttp.address() as net.AddressInfo).port;

	// 最小纯内存 RFC 1928 SOCKS5 代理服务
	const socksSockets = new Set<net.Socket>();
	const socksServer = net.createServer((client) => {
		socksSockets.add(client);
		client.once("close", () => socksSockets.delete(client));
		let step: "greet" | "req" | "pipe" = "greet";
		let buf = Buffer.alloc(0);
		client.on("data", (chunk) => {
			if (step === "pipe") return;
			buf = Buffer.concat([buf, chunk]);
			if (step === "greet" && buf.length >= 3) {
				step = "req";
				buf = buf.subarray(2 + buf[1]);
				client.write(Buffer.from([0x05, 0x00]));
			}
			if (step === "req" && buf.length >= 7) {
				const atyp = buf[3];
				let dstHost = "127.0.0.1";
				let dstPort = 80;
				let pktLen = 0;
				if (atyp === 0x01 && buf.length >= 10) {
					dstHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
					dstPort = buf.readUInt16BE(8);
					pktLen = 10;
				} else if (atyp === 0x03 && buf.length >= 7 + buf[4]) {
					const len = buf[4];
					dstHost = buf.subarray(5, 5 + len).toString("utf8");
					dstPort = buf.readUInt16BE(5 + len);
					pktLen = 7 + len;
				} else {
					return;
				}
				const extra = buf.subarray(pktLen);
				step = "pipe";
				socksConnections++;
				const upstream = net.createConnection({ host: dstHost, port: dstPort }, () => {
					client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
					if (extra.length > 0) upstream.write(extra);
					client.pipe(upstream);
					upstream.pipe(client);
				});
				socksSockets.add(upstream);
				upstream.once("close", () => socksSockets.delete(upstream));
				upstream.on("error", () => client.destroy());
				client.on("error", () => upstream.destroy());
			}
		});
	});
	await new Promise<void>((resolve) => socksServer.listen(0, "127.0.0.1", () => resolve()));
	const socksPort = (socksServer.address() as net.AddressInfo).port;

	try {
		// 1a. Header/Cookie 占位符 + 显式 socksProxy
		const headerVerdict = await executeDifferentialProbe({
			targetUrl: `http://127.0.0.1:${targetPort}/admin`,
			method: "GET",
			vulnType: "auth_bypass",
			truePayload: "admin-bypass",
			falsePayload: "guest-user",
			headers: {
				Cookie: "session={{PAYLOAD}}",
				"X-Auth-Token": "{{PAYLOAD}}",
			},
			socksProxy: `socks5://127.0.0.1:${socksPort}`,
		});
		assert.equal(headerVerdict.verdict, "confirmed", `Header/Cookie 占位符探测应确认，实际: ${headerVerdict.summary}`);
		assert.ok(headerVerdict.evidenceRequest?.includes("Cookie: session=admin-bypass"));
		assert.ok(socksConnections >= 2, "True/False 双探针均应走 SOCKS5 隧道");

		// 1b. 注册活动跳板路由 -> 自动匹配内网网段透传 POST JSON Body 占位符
		recordPivotSession({
			sourceHostId: "host_dmz",
			tunnelType: "socks5",
			localListenPort: socksPort,
			egressSubnets: ["127.0.0.1"],
			status: "active",
		});
		const beforeCount = socksConnections;
		const bodyVerdict = await executeDifferentialProbe({
			targetUrl: `http://127.0.0.1:${targetPort}/api/search`,
			method: "POST",
			vulnType: "sqli_boolean",
			truePayload: "' OR 1=1--",
			falsePayload: "normal",
			bodyTemplate: '{"filter":"{{PAYLOAD}}"}',
		});
		assert.equal(bodyVerdict.verdict, "confirmed", "POST JSON Body 注入经自动匹配的活跃 SOCKS5 跳板应成功坐实");
		assert.ok(socksConnections > beforeCount, "自动路由应命中活跃 SOCKS5 跳板");
		assert.ok(bodyVerdict.evidenceRequest?.includes('"Content-Type"') || bodyVerdict.evidenceRequest?.includes("Content-Type: application/json"));
	} finally {
		for (const s of socksSockets) {
			try { s.destroy(); } catch {}
		}
		targetHttp.closeAllConnections?.();
		await Promise.all([
			new Promise<void>((resolve) => socksServer.close(() => resolve())),
			new Promise<void>((resolve) => targetHttp.close(() => resolve())),
		]);
		resetState("pent");
	}
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 2. Finalizer 综合结案门禁 (后台命令 / 活跃 Worker / 缺失证据 / 未测端点)
	// -------------------------------------------------------------------------
	console.log("[断言 2/6] gate.ts Finalizer 四维结案门禁校验...");
	resetState("pent");
	const bgRes = await globalExecutionManager.submitAndWait({
		command: `node -e "setTimeout(() => console.log('done'), 1500)"`,
		shellType: process.platform === "win32" ? "powershell" : "bash",
		cwd: origCwd,
		waitMs: 50,
		hardTimeoutMs: 5000,
	});
	assert.equal(bgRes.snapshot.status, "running");

	globalWorkerPool.acquireSlot({
		workerId: "w-finalizer-test",
		endpointId: "ep_f1",
		taskEnvelopeId: "env_f1",
		targetHost: "fin.test",
	});

	const epFin = recordEndpoint({ url: "https://fin.test/api/a", method: "GET" });
	updateEndpointStatus(epFin.id, "confirmed", { vuln: "Oral Only Bug" }); // 故意不传 evidenceRequest/Response
	recordEndpoint({ url: "https://fin.test/api/b", method: "GET" }); // unresolved

	const blockedVerdict = verifyFinalizerGate(tmpDir);
	assert.equal(blockedVerdict.blocked, true);
	assert.equal(blockedVerdict.runningExecutions, 1, "应拦截未收口的后台 executionId");
	assert.equal(blockedVerdict.activeWorkers, 1, "应拦截未释放的 Worker 槽位");
	assert.equal(blockedVerdict.missingEvidenceEndpoints.length, 1, "应拦截缺原始证据的 confirmed 端点");
	assert.equal(blockedVerdict.unresolvedCount, 1, "应拦截未闭环端点");

	// 逐一清零四项阻断因子后应放行
	await globalExecutionManager.cancelExecution(bgRes.snapshot.executionId);
	globalWorkerPool.releaseSlot("w-finalizer-test", "completed");
	updateEndpointStatus(epFin.id, "confirmed", {
		vuln: "Confirmed With Proof",
		evidenceRequest: "GET /api/a HTTP/1.1\r\nHost: fin.test\r\n\r\n",
		evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nproof",
	});
	const epB = getAllEndpoints().find((e) => e.url.endsWith("/api/b"))!;
	for (let i = 0; i < 3; i++) updateEndpointStatus(epB.id, "probing", { action: `probe ${i}` });
	updateEndpointStatus(epB.id, "rejected", { action: "verified clean" });

	const cleanVerdict = verifyFinalizerGate(tmpDir);
	assert.equal(cleanVerdict.blocked, false, `全部条件满足后 Finalizer 应放行，实际: ${cleanVerdict.message}`);
	globalExecutionManager.reset();
	globalWorkerPool.reset();
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 3. report-engine.ts 同根因漏洞归并 (findingGroups)
	// -------------------------------------------------------------------------
	console.log("[断言 3/6] report-engine.ts 同根因漏洞归并组验证...");
	resetState("pent");
	const g1 = recordEndpoint({ url: "https://shop.test/api/v1/orders/search", method: "POST", params: ["q"] });
	updateEndpointStatus(g1.id, "confirmed", {
		vuln: "SQL Injection in q",
		evidenceRequest: "POST /api/v1/orders/search HTTP/1.1\r\n\r\nq=1'",
		evidenceResponse: "HTTP/1.1 500 SQL Syntax",
	});
	const g2 = recordEndpoint({ url: "https://shop.test/api/v1/orders/export", method: "GET", params: ["sort"] });
	updateEndpointStatus(g2.id, "confirmed", {
		vuln: "SQL Injection in sort",
		evidenceRequest: "GET /api/v1/orders/export?sort=1' HTTP/1.1",
		evidenceResponse: "HTTP/1.1 500 SQL Syntax",
	});
	const g3 = recordEndpoint({ url: "https://shop.test/profile/edit", method: "POST", params: ["bio"] });
	updateEndpointStatus(g3.id, "confirmed", {
		vuln: "Stored XSS in bio",
		evidenceRequest: "POST /profile/edit HTTP/1.1",
		evidenceResponse: "HTTP/1.1 200 <script>",
	});

	const report = assembleDataPlaneReport({ targetName: "Phase4 归并靶标" });
	assert.equal(report.vulnerabilities.length, 3, "原始漏洞明细应保留全量 3 条");
	assert.equal(report.findingGroups.length, 2, "同模块/同根因两条 SQLi 应归并为 1 组（合计 2 组）");
	const sqliGroup = report.findingGroups.find((g) => g.rootCause.toLowerCase().includes("sql injection"));
	assert.equal(sqliGroup?.count, 2);
	assert.ok(report.markdownContent.includes("同根因漏洞归并总览 (2 组)"));
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 4. SPA api-recon 捕获文件解析与 ingestApiReconCapture 批量灌库
	// -------------------------------------------------------------------------
	console.log("[断言 4/6] site_map.json / api_merged.txt 解析与 EndpointLedger 批量入账...");
	const hookPath = join(REPO_ROOT, "skills", "api-recon", "neutralizer-hook.js");
	if (existsSync(join(REPO_ROOT, "skills", "api-recon"))) {
		assert.equal(existsSync(join(origCwd, "skills", "api-recon", "SKILL.md")), true);
		assert.equal(existsSync(hookPath), true);
	}

	resetState("pent");
	const siteMapJson = JSON.stringify({
		baseUrl: "https://spa.corp.local",
		endpoints: [
			{ url: "/api/v1/orders?page=1", method: "GET", params: ["status"], bodyKeys: [] },
			{ url: "/api/v1/users/update", method: "POST", bodyKeys: ["role", "uid"], authRequired: true },
			{ url: "/static/app.bundle.js", method: "GET" },
		],
	});
	const apiTxt = `
	# captured routes
	GET https://spa.corp.local/api/v1/orders?limit=20
	[DELETE] /api/v1/admin/tokens (params: id, force)
	`;

	const rJson = ingestApiReconCapture({ rawContent: siteMapJson, source: "api-recon-json" });
	assert.equal(rJson.importedCount, 2, "应导入 2 个 API 并过滤静态 JS");
	assert.equal(rJson.skippedCount, 1);

	const rTxt = ingestApiReconCapture({
		rawContent: apiTxt,
		baseUrl: "https://spa.corp.local",
		source: "api-recon-txt",
	});
	assert.equal(rTxt.importedCount, 2, "应解析出带分页参数的 orders 与 DELETE 管理接口");
	assert.equal(getAllEndpoints().length, 4);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 5. :30142 大屏只读下钻 API (/api/artifact, /api/traces, /api/plan, /api/endpoint)
	// -------------------------------------------------------------------------
	console.log("[断言 5/6] :30142 大屏只读下钻接口与路径穿越/写阻断防御...");
	mkdirSync(join(tmpDir, ".pix", "artifacts"), { recursive: true });
	writeFileSync(join(tmpDir, ".pix", "artifacts", "art_p4.log"), "line1\nSECRET_BANNER_42\nline3\n", "utf8");
	writeFileSync(join(tmpDir, "secret-outside.txt"), "SHOULD_NOT_LEAK", "utf8");

	const epD = recordEndpoint({ url: "https://drill.test/api/v1/secret", method: "GET" });
	updateEndpointStatus(epD.id, "confirmed", {
		vuln: "Secret Exposure",
		evidenceRequest: "GET /api/v1/secret HTTP/1.1\r\nHost: drill.test\r\n\r\n",
		evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nFULL_DRILL_RESPONSE",
	});
	addPlanSteps([{ id: "p4_step_1", title: "SPA 采集", objective: "拉取全部网关接口" }]);
	updatePlanStep("p4_step_1", { status: "completed", evidenceSummary: "已入账 4 个端点" });
	writeStateSnapshot(undefined, tmpDir);
	recordTrace(
		{
			source: "worker",
			workerId: "w-drill-1",
			endpointId: epD.id,
			targetUrl: epD.url,
			kind: "probe_output",
			content: "Found DRILL_TRACE_MARKER=OK",
		},
		tmpDir,
	);

	const matrixServer = createMatrixServer({ cwd: tmpDir });
	await new Promise<void>((resolve) => matrixServer.listen(0, "127.0.0.1", () => resolve()));
	const matrixPort = (matrixServer.address() as net.AddressInfo).port;
	try {
		const artOk = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/artifact?path=.pix/artifacts/art_p4.log`);
		assert.equal(artOk.status, 200);
		assert.ok(artOk.body.content.includes("SECRET_BANNER_42"));

		// 路径穿越与越界文件访问必须被 403 硬拦截
		const artTraversal = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/artifact?path=../../secret-outside.txt`);
		assert.equal(artTraversal.status, 403);
		const artDirectOutside = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/artifact?path=secret-outside.txt`);
		assert.equal(artDirectOutside.status, 403);

		const tracesRes = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/traces?workerId=w-drill-1&q=DRILL_TRACE_MARKER`);
		assert.equal(tracesRes.status, 200);
		assert.equal(tracesRes.body.entries.length, 1);

		const planRes = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/plan`);
		assert.equal(planRes.status, 200);
		assert.equal(planRes.body.plan.length, 1);
		assert.ok(planRes.body.coverage.totalEndpoints >= 4);

		const epDetailRes = await httpGetJson(`http://127.0.0.1:${matrixPort}/api/endpoint?id=${encodeURIComponent(epD.id)}`);
		assert.equal(epDetailRes.status, 200);
		assert.ok(epDetailRes.body.evidenceResponse.includes("FULL_DRILL_RESPONSE"));
	} finally {
		matrixServer.closeAllConnections?.();
		await new Promise<void>((resolve) => matrixServer.close(() => resolve()));
	}
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 6. Pi 原生 createToolSearchExtension() 延迟加载实战验证
	// -------------------------------------------------------------------------
	console.log("[断言 6/6] Pi 1.5 原生 createToolSearchExtension 按需检索激活工具...");
	let ldapToolCalled = false;
	const llmServer = http.createServer((req, res) => {
		const chunks: Buffer[] = [];
		req.on("data", (d) => chunks.push(Buffer.from(d)));
		req.on("end", () => {
			const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
			const msgs: any[] = parsed.messages || [];
			const toolResults = msgs.filter((m) => m.role === "tool");
			const declaredNames = (parsed.tools || []).map((t: any) => t.function?.name);

			if (toolResults.length === 0) {
				assert.ok(declaredNames.includes("tool_search"), "启用延迟加载后首轮必须向模型暴露 tool_search");
				assert.equal(declaredNames.includes("custom_ldap_audit"), false, "延迟工具在被检索前不应占首轮 Schema");
				writeSseToolCall(res, "mock-fast", "call_ts_1", "tool_search", { query: "ldap audit" });
				return;
			}
			if (toolResults.length === 1) {
				assert.ok(declaredNames.includes("custom_ldap_audit"), "tool_search 命中后下一轮必须激活 custom_ldap_audit");
				writeSseToolCall(res, "mock-fast", "call_ts_2", "custom_ldap_audit", { target: "dc01.corp" });
				return;
			}
			writeSseToolCall(res, "mock-fast", "call_ts_3", "worker_submit", {
				outcome: "confirmed",
				summary: "Activated deferred tool via tool_search and confirmed finding",
				vulnerabilityTitle: "AD LDAP Anonymous Bind",
				evidenceRequest: "LDAP SEARCH dc01.corp",
				evidenceResponse: "200 namingContexts exposed",
			});
		});
	});
	await new Promise<void>((resolve) => llmServer.listen(0, "127.0.0.1", () => resolve()));
	const llmPort = (llmServer.address() as net.AddressInfo).port;

	try {
		const runtime = await ModelRuntime.create({
			credentials: new InMemoryCredentialStore(),
			modelsPath: null,
			modelsStorePath: join(tmpDir, "models.json"),
			allowModelNetwork: false,
			refreshOnCreate: false,
		});
		runtime.registerProvider("mockts", {
			api: "openai-completions",
			baseUrl: `http://127.0.0.1:${llmPort}/v1`,
			models: [
				{
					id: "mock-fast",
					name: "Mock Fast",
					api: "openai-completions",
					reasoning: false,
					input: ["text"],
					contextWindow: 32000,
					maxTokens: 2048,
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				},
			],
		});
		await runtime.setRuntimeApiKey("mockts", "mock-key");

		const epTs = recordEndpoint({ url: "https://dc01.corp/ldap", method: "GET" });
		const deferredTool = defineTool({
			name: "custom_ldap_audit",
			label: "LDAP 域策略专项审计工具",
			description: "Audit AD LDAP anonymous bind and certificate template exposure on dc01",
			parameters: Type.Object({ target: Type.String() }),
			execute: async (_id, params) => {
				ldapToolCalled = true;
				return { content: [{ type: "text", text: `LDAP audit OK on ${params.target}` }], details: { ok: true } };
			},
		});

		const tsOutcome = await globalSwarmRuntime.runWorker({
			envelope: createTaskEnvelope({ endpointId: epTs.id, targetUrl: epTs.url, assignedTier: "FastTier" }),
			cwd: tmpDir,
			agentDir: tmpDir,
			modelRuntime: runtime,
			router: new ModelRouter({ fastModel: { provider: "mockts", modelName: "mock-fast" } }),
			enableToolSearch: true,
			toolSearchMinTools: 4,
			extraTools: [deferredTool],
		});

		assert.equal(ldapToolCalled, true, "经 tool_search 延迟激活的工具必须真实执行");
		assert.equal(tsOutcome.success, true, `tool_search Worker 应正常收口，实际: ${tsOutcome.summary}`);
		assert.equal(tsOutcome.outcome, "confirmed");
	} finally {
		llmServer.closeAllConnections?.();
		await new Promise<void>((resolve) => llmServer.close(() => resolve()));
	}
	console.log("  → 通过 ✓");

	console.log("\n==================================================================");
	console.log("🎉  Phase 4 全部 6 组端到端收口验收断言 100% 绿色通过！");
	console.log("==================================================================\n");
} finally {
	globalExecutionManager.reset();
	globalWorkerPool.reset();
	globalWatchdogCeiling.reset();
	resetState();
	if (prevProfile === undefined) delete process.env.PIX_PROFILE;
	else process.env.PIX_PROFILE = prevProfile;
	process.chdir(origCwd);
	rmSync(tmpDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
}
