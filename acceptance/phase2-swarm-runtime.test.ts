/**
 * phase2-swarm-runtime.test.ts — Phase 2 真实隔离 Pi SDK Swarm Worker 调度与自动升档验收套件
 */

import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryCredentialStore } from "../extension/node_modules/@earendil-works/pi-ai/dist/index.js";
import { ModelRuntime } from "../extension/node_modules/@earendil-works/pi-coding-agent/dist/index.js";
import { globalSwarmRuntime } from "../extension/swarm-runtime.ts";
import { createTaskEnvelope } from "../extension/task-envelope.ts";
import { ModelRouter, resolvePiModelForTier } from "../extension/model-tiering.ts";
import { globalEscalationPromoter } from "../extension/escalation.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { globalWatchdogCeiling } from "../extension/watchdog.ts";
import { globalHostMutex } from "../extension/concurrency.ts";
import { globalAdaptiveThrottler } from "../extension/throttler.ts";
import { globalExecutionManager } from "../extension/execution-manager.ts";
import { getEndpointById, recordEndpoint, setMode } from "../extension/state.ts";
import { resetSensors } from "../extension/sensor.ts";

console.log("==================================================================");
console.log("🐝  PiX Phase 2: 真实隔离 Pi SDK Swarm Worker 运行时验收套件");
console.log("==================================================================\n");

interface CapturedLLMCall {
	model: string;
	systemPrompt: string;
	toolResultCount: number;
	rawMessagesText: string;
}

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
	const chunk1 = {
		id: `chatcmpl-${callId}`,
		object: "chat.completion.chunk",
		created: Math.floor(Date.now() / 1000),
		model,
		choices: [
			{
				index: 0,
				delta: {
					role: "assistant",
					tool_calls: [
						{
							index: 0,
							id: callId,
							type: "function",
							function: { name, arguments: JSON.stringify(argsObj) },
						},
					],
				},
				finish_reason: null,
			},
		],
	};
	const chunk2 = {
		id: `chatcmpl-${callId}`,
		object: "chat.completion.chunk",
		created: Math.floor(Date.now() / 1000),
		model,
		choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
		usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 },
	};
	res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
	res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
	res.write("data: [DONE]\n\n");
	res.end();
}

function writeSseText(res: http.ServerResponse, model: string, text: string): void {
	res.writeHead(200, {
		"Content-Type": "text/event-stream",
		"Cache-Control": "no-cache",
		Connection: "keep-alive",
	});
	const chunk1 = {
		id: "chatcmpl-text",
		object: "chat.completion.chunk",
		created: Math.floor(Date.now() / 1000),
		model,
		choices: [{ index: 0, delta: { role: "assistant", content: text }, finish_reason: null }],
	};
	const chunk2 = {
		id: "chatcmpl-text",
		object: "chat.completion.chunk",
		created: Math.floor(Date.now() / 1000),
		model,
		choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
		usage: { prompt_tokens: 100, completion_tokens: 10, total_tokens: 110 },
	};
	res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
	res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
	res.write("data: [DONE]\n\n");
	res.end();
}

const capturedCalls: CapturedLLMCall[] = [];
let callSeq = 0;
const shellType = process.platform === "win32" ? "powershell" : "bash";

const server = http.createServer((req, res) => {
	const chunks: Buffer[] = [];
	req.on("data", (c) => chunks.push(Buffer.from(c)));
	req.on("end", () => {
		const raw = Buffer.concat(chunks).toString("utf8");
		let parsed: any = {};
		try {
			parsed = JSON.parse(raw);
		} catch {
			res.writeHead(400);
			res.end("bad json");
			return;
		}
		const messages: any[] = Array.isArray(parsed.messages) ? parsed.messages : [];
		const sysMsg = messages.find((m) => m.role === "system")?.content ?? "";
		const sysText = typeof sysMsg === "string" ? sysMsg : JSON.stringify(sysMsg);
		const toolResults = messages.filter((m) => m.role === "tool");
		const step = toolResults.length;
		const model = String(parsed.model ?? "fast-model");
		const seq = ++callSeq;

		capturedCalls.push({
			model,
			systemPrompt: sysText,
			toolResultCount: step,
			rawMessagesText: raw,
		});

		// Route deterministically by endpoint target in isolated Worker system prompt
		if (sysText.includes("https://isolated-alpha.test/api/item")) {
			if (step === 0) {
				writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
					command: `node -e "console.log('alpha-probe-ok')"`,
					shell: shellType,
				});
				return;
			}
			writeSseToolCall(res, model, `call_${seq}`, "worker_submit", {
				outcome: "confirmed",
				summary: "Confirmed isolated SQLi finding",
				vulnerabilityTitle: "Isolated SQL Injection",
				evidenceRequest: "GET /api/item?id=1 HTTP/1.1\r\nHost: isolated-alpha.test\r\n\r\n",
				evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nalpha-probe-ok",
				extractedAssets: ["https://isolated-alpha.test/api/admin/export"],
			});
			return;
		}

		if (
			sysText.includes("http://batch-alpha.test/1") ||
			sysText.includes("http://batch-alpha.test/2") ||
			sysText.includes("http://batch-beta.test/1")
		) {
			if (step === 0) {
				writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
					command: `node -e "setTimeout(() => console.log('batch-done'), 220)"`,
					shell: shellType,
				});
				return;
			}
			writeSseToolCall(res, model, `call_${seq}`, "worker_submit", {
				outcome: "rejected",
				summary: "Batch target verified clean",
				probeHistory: [
					{ probeType: "baseline", action: "single quote", responseStatus: 200, diffObserved: false },
					{ probeType: "encoding_mutation", action: "double encode", responseStatus: 200, diffObserved: false },
					{ probeType: "syntax_variation", action: "boolean diff", responseStatus: 200, diffObserved: false },
				],
				falsificationSummary: "All 3 probe groups returned symmetric 200 OK",
			});
			return;
		}

		if (sysText.includes("http://runaway.test/loop")) {
			writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
				command: `node -e "console.log('runaway-step-${step}')"`,
				shell: shellType,
			});
			return;
		}

		if (sysText.includes("http://healthy.test/ok")) {
			if (step === 0) {
				writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
					command: `node -e "console.log('healthy-probe-ok')"`,
					shell: shellType,
				});
				return;
			}
			writeSseToolCall(res, model, `call_${seq}`, "worker_submit", {
				outcome: "confirmed",
				summary: "Healthy sibling confirmed despite runaway peer",
				vulnerabilityTitle: "Healthy Sibling Test Vuln",
				evidenceRequest: "GET /ok HTTP/1.1\r\nHost: healthy.test\r\n\r\n",
				evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nhealthy-probe-ok",
			});
			return;
		}

		if (sysText.includes("http://slow-timeout.test/hang")) {
			writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
				command: `node -e "setInterval(() => {}, 1000)"`,
				shell: shellType,
				waitSeconds: 20,
			});
			return;
		}

		if (sysText.includes("https://waf-escalate.test/login")) {
			if (model === "fast-model") {
				if (step === 0) {
					writeSseToolCall(res, model, `call_${seq}`, "mutate_payload", {
						rawPayload: "' OR 1=1--",
						category: "sqli",
						maxLevel: 3,
					});
					return;
				}
				writeSseToolCall(res, model, `call_${seq}`, "worker_submit", {
					outcome: "bypassing",
					summary: "FastTier blocked by WAF after mutations, escalating to SmartTier",
					wafSignature: "Cloudflare-WAF-403",
					blockReason: "403 Forbidden on SQL syntax",
					attemptsCount: 3,
				});
				return;
			}
			// smart-model stage
			if (step === 0) {
				writeSseToolCall(res, model, `call_${seq}`, "exec_probe", {
					command: `node -e "console.log('smart-waf-bypassed-ok')"`,
					shell: shellType,
				});
				return;
			}
			writeSseToolCall(res, model, `call_${seq}`, "worker_submit", {
				outcome: "confirmed",
				summary: "SmartTier bypassed WAF using advanced smuggling",
				vulnerabilityTitle: "WAF Bypassed SQL Injection",
				evidenceRequest: "POST /login HTTP/1.1\r\nHost: waf-escalate.test\r\n\r\nid=bypassed",
				evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nsmart-waf-bypassed-ok",
			});
			return;
		}

		writeSseText(res, model, "Unhandled test target");
	});
});

await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
const addr = server.address();
const port = typeof addr === "object" && addr ? addr.port : 0;
const tmpDir = mkdtempSync(join(tmpdir(), "pix-phase2-"));

function cleanupAllState(): void {
	globalWorkerPool.reset();
	globalWatchdogCeiling.reset();
	globalHostMutex.reset();
	globalAdaptiveThrottler.reset();
	globalEscalationPromoter.reset();
	globalExecutionManager.reset();
	resetSensors();
}

try {
	setMode("redt");
	const modelRuntime = await ModelRuntime.create({
		credentials: new InMemoryCredentialStore(),
		modelsPath: null,
		modelsStorePath: join(tmpDir, "models.json"),
		allowModelNetwork: false,
		refreshOnCreate: false,
	});

	modelRuntime.registerProvider("mock", {
		api: "openai-completions",
		baseUrl: `http://127.0.0.1:${port}/v1`,
		models: [
			{
				id: "fast-model",
				name: "Mock Fast Model",
				api: "openai-completions",
				reasoning: false,
				input: ["text"],
				contextWindow: 32000,
				maxTokens: 2048,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			},
			{
				id: "smart-model",
				name: "Mock Smart Model",
				api: "openai-completions",
				reasoning: false,
				input: ["text"],
				contextWindow: 64000,
				maxTokens: 4096,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			},
		],
	});
	await modelRuntime.setRuntimeApiKey("mock", "mock-test-key");

	const router = new ModelRouter({
		fastModel: { provider: "mock", modelName: "fast-model" },
		smartModel: { provider: "mock", modelName: "smart-model" },
	});

	const resolvedFast = resolvePiModelForTier("FastTier", { modelRuntime, router, agentDir: tmpDir });
	assert.equal(resolvedFast.model?.id, "fast-model", "FastTier 应解析到真实 fast-model");
	const resolvedSmart = resolvePiModelForTier("SmartTier", { modelRuntime, router, agentDir: tmpDir });
	assert.equal(resolvedSmart.model?.id, "smart-model", "SmartTier 应解析到真实 smart-model");

	// -------------------------------------------------------------------------
	// 1. 隔离会话上下文（无主控机密泄露）、AsyncLocalStorage 归属与超图对账
	// -------------------------------------------------------------------------
	console.log("[断言 1/4] 真实隔离子会话上下文 + AsyncLocalStorage 归属 + worker_submit 对账...");
	cleanupAllState();
	capturedCalls.length = 0;

	const plannerSecretMarker = "TOP_SECRET_PLANNER_CHAT_HISTORY_DO_NOT_LEAK";
	const epAlpha = recordEndpoint({
		url: "https://isolated-alpha.test/api/item",
		method: "GET",
		params: ["id"],
		discoveredFrom: plannerSecretMarker,
	});
	// 人为在 WorkerPool 中放入一个不相干的同池并发槽位，验证新 Worker 绝不串台
	globalWorkerPool.acquireSlot({
		workerId: "w-unrelated-sibling",
		endpointId: "ep_unrelated",
		taskEnvelopeId: "env_unrelated",
		targetHost: "unrelated.test",
		modelTier: "FastTier",
	});

	const envAlpha = createTaskEnvelope({
		endpointId: epAlpha.id,
		targetUrl: epAlpha.url,
		httpMethod: "GET",
		params: ["id"],
		assignedTier: "FastTier",
		contextFacts: ["仅传给 Worker 的公开线索"],
	});

	const resAlpha = await globalSwarmRuntime.runWorker({
		envelope: envAlpha,
		cwd: process.cwd(),
		agentDir: tmpDir,
		modelRuntime,
		router,
	});

	assert.equal(resAlpha.success, true, `隔离 Worker 应成功完成，实际: ${resAlpha.summary}`);
	assert.equal(resAlpha.outcome, "confirmed");
	assert.equal(resAlpha.modelId, "fast-model");
	assert.equal(resAlpha.turnCount, 1);
	assert.equal(getEndpointById(epAlpha.id)?.status, "confirmed", "worker_submit 必须同步更新端点台账状态");
	assert.ok(
		getEndpointById("https://isolated-alpha.test/api/admin/export") !== undefined,
		"级联提取的新资产应写入台账",
	);
	assert.equal(
		capturedCalls.some((c) => c.rawMessagesText.includes(plannerSecretMarker)),
		false,
		"主控机密对话标记绝不可泄露到 Worker LLM 请求上下文",
	);
	assert.equal(
		globalWorkerPool.getSlotByWorkerId("w-unrelated-sibling")?.turnCount ?? 0,
		0,
		"AsyncLocalStorage 必须精确归因到当前 Worker，不能污染兄弟槽位计数",
	);
	assert.equal(
		globalWorkerPool.getSlotByWorkerId(resAlpha.workerId),
		null,
		"结案后当前 Worker 槽位必须已释放",
	);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 2. 多域名并发批调度 vs 同域名 HostMutex 串行保护 (dispatchWorkers)
	// -------------------------------------------------------------------------
	console.log("[断言 2/4] dispatchWorkers 跨站点真实并行与同站点 HostMutex 互斥串行...");
	cleanupAllState();

	const epB1 = recordEndpoint({ url: "http://batch-alpha.test/1", method: "GET" });
	const epB2 = recordEndpoint({ url: "http://batch-alpha.test/2", method: "GET" });
	const epB3 = recordEndpoint({ url: "http://batch-beta.test/1", method: "GET" });

	const timeline = new Map<string, { start: number; end: number }>();
	const batchResults = await globalSwarmRuntime.dispatchWorkers({
		envelopes: [
			createTaskEnvelope({ endpointId: epB1.id, targetUrl: epB1.url, assignedTier: "FastTier" }),
			createTaskEnvelope({ endpointId: epB2.id, targetUrl: epB2.url, assignedTier: "FastTier" }),
			createTaskEnvelope({ endpointId: epB3.id, targetUrl: epB3.url, assignedTier: "FastTier" }),
		],
		maxConcurrency: 2,
		cwd: process.cwd(),
		agentDir: tmpDir,
		modelRuntime,
		router,
		onEvent: (ev) => {
			const rec = timeline.get(ev.endpointId) ?? { start: 0, end: 0 };
			if (ev.type === "started") rec.start = Date.now();
			if (ev.type === "completed" || ev.type === "failed") rec.end = Date.now();
			timeline.set(ev.endpointId, rec);
		},
	});

	assert.equal(batchResults.length, 3);
	assert.ok(
		batchResults.every((r) => r.success && r.outcome === "rejected"),
		`批调度 3 个端点均应完成充分证伪收口，实际: ${JSON.stringify(batchResults.map((r) => ({ id: r?.endpointId, ok: r?.success, outcome: r?.outcome, summary: r?.summary })))}`,
	);
	const tB1 = timeline.get(epB1.id)!;
	const tB2 = timeline.get(epB2.id)!;
	const tB3 = timeline.get(epB3.id)!;
	assert.ok(
		Math.min(tB1.end, tB3.end) > Math.max(tB1.start, tB3.start),
		`不同站点 batch-alpha(${tB1.start}~${tB1.end}) 与 batch-beta(${tB3.start}~${tB3.end}) 必须真实并发重叠执行`,
	);
	assert.ok(
		tB2.start >= tB1.end - 15,
		`同一站点 batch-alpha/2(${tB2.start}) 必须在 batch-alpha/1(${tB1.end}) 释放 HostMutex 后启动`,
	);
	assert.equal(globalWorkerPool.getActiveSlots().length, 0, "批调度结束后槽位应全部清空");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 3. 看门狗双硬顶隔离熔断 (maxTurns=2 失控Worker不阻断健康Worker + 墙钟超时熔断)
	// -------------------------------------------------------------------------
	console.log("[断言 3/4] WatchdogCeiling 轮次与墙钟单 Worker 精准熔断（不连坐兄弟 Worker）...");
	cleanupAllState();

	const epRunaway = recordEndpoint({ url: "http://runaway.test/loop", method: "GET" });
	const epHealthy = recordEndpoint({ url: "http://healthy.test/ok", method: "GET" });

	const [runawayRes, healthyRes] = await globalSwarmRuntime.dispatchWorkers({
		envelopes: [
			createTaskEnvelope({
				endpointId: epRunaway.id,
				targetUrl: epRunaway.url,
				assignedTier: "FastTier",
				probeQuota: { maxTurns: 2, timeoutMs: 20000, maxMutations: 2 },
			}),
			createTaskEnvelope({
				endpointId: epHealthy.id,
				targetUrl: epHealthy.url,
				assignedTier: "FastTier",
				probeQuota: { maxTurns: 4, timeoutMs: 20000, maxMutations: 2 },
			}),
		],
		maxConcurrency: 2,
		cwd: process.cwd(),
		agentDir: tmpDir,
		modelRuntime,
		router,
	});

	assert.equal(runawayRes.success, false);
	assert.equal(runawayRes.watchdogTripped, true, "超过 maxTurns=2 的失控 Worker 必须触发看门狗熔断");
	assert.equal(runawayRes.outcome, "watchdog_tripped");
	assert.equal(healthyRes.success, true, `同池健康 Worker 绝不可被失控 Worker 的看门狗连坐阻断，实际: ${healthyRes.summary}`);
	assert.equal(healthyRes.outcome, "confirmed");
	assert.equal(globalWorkerPool.getActiveSlots().length, 0);

	// 墙钟硬超时实测（命令睡眠 8s，看门狗 550ms 强制熔断且不泄露槽位）
	const epTimeout = recordEndpoint({ url: "http://slow-timeout.test/hang", method: "GET" });
	const tStart = Date.now();
	const timeoutRes = await globalSwarmRuntime.runWorker({
		envelope: createTaskEnvelope({
			endpointId: epTimeout.id,
			targetUrl: epTimeout.url,
			assignedTier: "FastTier",
			probeQuota: { maxTurns: 3, timeoutMs: 550, maxMutations: 1 },
		}),
		cwd: process.cwd(),
		agentDir: tmpDir,
		modelRuntime,
		router,
	});
	const tCost = Date.now() - tStart;
	assert.equal(timeoutRes.success, false);
	assert.equal(timeoutRes.watchdogTripped, true, "墙钟超限必须触发超时熔断");
	assert.equal(timeoutRes.outcome, "watchdog_tripped");
	assert.ok(tCost < 2500, `墙钟熔断应在 ~550ms 附近快速结束而非等满命令超时，实际耗时 ${tCost}ms`);
	assert.equal(globalWorkerPool.getActiveSlots().length, 0, "超时熔断后槽位必须物理回收");
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 4. FastTier (bypassing) -> EscalationPromotion -> SmartTier 自动升档攻坚验证
	// -------------------------------------------------------------------------
	console.log("[断言 4/4] FastTier 受挫 bypassing 自动升档 SmartTier 复测闭环...");
	cleanupAllState();
	capturedCalls.length = 0;

	const epWaf = recordEndpoint({ url: "https://waf-escalate.test/login", method: "POST", params: ["id"] });
	const wafOutcome = await globalSwarmRuntime.runWorker({
		envelope: createTaskEnvelope({
			endpointId: epWaf.id,
			targetUrl: epWaf.url,
			httpMethod: "POST",
			params: ["id"],
			boundary: { readOnly: false },
			assignedTier: "FastTier",
		}),
		cwd: process.cwd(),
		agentDir: tmpDir,
		modelRuntime,
		router,
		allowAutoEscalation: true,
	});

	assert.equal(wafOutcome.success, true, `自动升档后 SmartTier 应攻坚成功，实际: ${wafOutcome.summary}`);
	assert.equal(wafOutcome.tier, "SmartTier", "最终结局档位必须已切换为 SmartTier");
	assert.equal(wafOutcome.modelId, "smart-model", "Mock LLM 必须实际切换调用 smart-model");
	assert.equal(wafOutcome.outcome, "confirmed");
	assert.equal(wafOutcome.escalatedFrom?.modelId, "fast-model", "必须记录前序降级模型出处");
	assert.ok(globalEscalationPromoter.getRecord(epWaf.id) !== undefined, "全局升档台账必须留下因果记录");
	assert.equal(getEndpointById(epWaf.id)?.status, "confirmed");

	const wafModelsSeen = capturedCalls
		.filter((c) => c.systemPrompt.includes("https://waf-escalate.test/login"))
		.map((c) => c.model);
	assert.ok(wafModelsSeen.includes("fast-model") && wafModelsSeen.includes("smart-model"), "Mock LLM 请求日志必须先后命中 fast-model 与 smart-model");
	assert.ok(
		wafModelsSeen.indexOf("fast-model") < wafModelsSeen.indexOf("smart-model"),
		"必须先以 FastTier 执行，受挫后再升档调用 SmartTier",
	);
	console.log("  → 通过 ✓");

	console.log("\n==================================================================");
	console.log("🎉  Phase 2 真实隔离 Swarm Worker 运行时全部 4 组 E2E 断言 100% 绿色通过！");
	console.log("==================================================================\n");
} finally {
	cleanupAllState();
	server.closeAllConnections?.();
	server.close();
	rmSync(tmpDir, { recursive: true, force: true });
	for (const extra of [join(process.cwd(), ".pix", "state.json")]) {
		// clean up only if created cleanly by test if needed? Keep workspace .pix/artifacts clean
		void extra;
	}
}
