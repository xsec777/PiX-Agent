/**
 * tools/swarm-tools.ts — 内网横向推演与 Swarm 槽位调度/终结工具集
 */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { persist } from "../state.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";
import { createTaskEnvelope, type HttpMethod, type ModelTier } from "../task-envelope.ts";
import { handleWorkerSubmit } from "../termination.ts";
import { globalWatchdogCeiling } from "../watchdog.ts";
import { createWorkerResult, reconcileWorkerResult } from "../worker-result.ts";
import { globalSwarmRuntime, type SwarmWorkerOutcome } from "../swarm-runtime.ts";

function formatWorkerOutcomeSummary(r: SwarmWorkerOutcome): string {
	const escNote = r.escalatedFrom
		? ` (由 FastTier[${r.escalatedFrom.modelId ?? "fast"}] 自动升档至 SmartTier[${r.modelId ?? "smart"}])`
		: "";
	const modelNote = r.modelProvider && r.modelId ? `${r.modelProvider}/${r.modelId}` : r.tier;
	return [
		`- [${r.success ? "✅" : "⚠️"} ${r.outcome}] ${r.httpMethod ? `${r.httpMethod} ` : ""}${r.targetUrl} (Worker: ${r.workerId})`,
		`  模型: ${modelNote}${escNote} | 探测轮次: ${r.turnCount} | 耗时: ${r.elapsedMs}ms${r.watchdogTripped ? " | ⚡ 看门狗熔断" : ""}`,
		`  摘要: ${r.summary}`,
	].join("\n");
}

export function registerSwarmTools(pi: ExtensionAPI): void {
	pi.registerTool({
		name: "spawn_worker",
		exposure: "deferred",
		label: "派发隔离 Worker 渗透子会话",
		description:
			"【Planner 主控专用】针对特定待测端点生成不可变 TaskEnvelope 任务信封，派生真实隔离的 Pi 子会话 (无主控历史泄露、独立 WatchdogCeiling 与 AsyncLocalStorage 归属)，自动路由 FastTier/SmartTier 模型并可触发 bypassing 自动升档复测。",
		parameters: Type.Object({
			endpointId: Type.String({ description: "待测端点唯一 ID (如 ep_1)" }),
			targetUrl: Type.String({ description: "目标完整 URL" }),
			httpMethod: Type.Optional(Type.String({ description: "HTTP 方法 (默认 GET)" })),
			params: Type.Optional(Type.Array(Type.String(), { description: "已知请求参数列表" })),
			assignedTier: Type.Optional(Type.String({ description: "指派模型档位 (FastTier / SmartTier)" })),
			contextFacts: Type.Optional(Type.Array(Type.String(), { description: "背景已知线索与事实" })),
			maxTurns: Type.Optional(Type.Number({ minimum: 1, maximum: 20, description: "覆盖最大外部探测轮次配额（默认 6）" })),
			timeoutSeconds: Type.Optional(Type.Number({ minimum: 5, maximum: 600, description: "覆盖看门狗超时秒数（默认 180）" })),
			allowedHosts: Type.Optional(Type.Array(Type.String(), { description: "覆盖允许访问 Host 白名单" })),
			readOnly: Type.Optional(Type.Boolean({ description: "是否只读安全口令（默认 true）" })),
			allowAutoEscalation: Type.Optional(Type.Boolean({ description: "是否在 bypassing 时自动升档 SmartTier 重测（默认 true）" })),
			modelId: Type.Optional(Type.String({ description: "可选：显式指定 Worker 运行模型 ID" })),
			provider: Type.Optional(Type.String({ description: "可选：显式指定模型 Provider" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			try {
				const envelope = createTaskEnvelope({
					endpointId: params.endpointId,
					targetUrl: params.targetUrl,
					httpMethod: (params.httpMethod?.toUpperCase() as HttpMethod) || "GET",
					params: params.params,
					assignedTier: (params.assignedTier as ModelTier) || "FastTier",
					probeQuota: {
						...(params.maxTurns ? { maxTurns: params.maxTurns } : {}),
						...(params.timeoutSeconds ? { timeoutMs: params.timeoutSeconds * 1000 } : {}),
					},
					boundary: {
						...(params.allowedHosts ? { allowedHosts: params.allowedHosts } : {}),
						...(params.readOnly !== undefined ? { readOnly: params.readOnly } : {}),
					},
					contextFacts: params.contextFacts,
				});

				const outcome = await globalSwarmRuntime.runWorker({
					envelope,
					cwd: ctx.cwd,
					modelRegistry: ctx.modelRegistry,
					fallbackModel: ctx.model,
					overrideModelId: params.modelId,
					overrideProvider: params.provider,
					pi,
					allowAutoEscalation: params.allowAutoEscalation,
					signal,
				});

				return {
					content: [
						{
							type: "text",
							text: `🐝 [PiX-Swarm 隔离 Worker 执行完成]\n${formatWorkerOutcomeSummary(outcome)}`,
						},
					],
					details: outcome,
				};
			} catch (e: any) {
				return {
					content: [{ type: "text", text: `[spawn_worker 错误] ${e.message}` }],
					details: { success: false, error: e.message },
				};
			}
		},
	});

	pi.registerTool({
		name: "dispatch_workers",
		exposure: "deferred",
		label: "批量并发调度隔离 Worker",
		description:
			"【Planner 主控专用】批量派发多个端点的隔离 Worker 子会话，自动受 WorkerPool 并发窗口、AdaptiveThrottler 动态降级与同站点 HostMutex 互斥锁协调调度。",
		parameters: Type.Object({
			tasks: Type.Array(
				Type.Object({
					endpointId: Type.String(),
					targetUrl: Type.String(),
					httpMethod: Type.Optional(Type.String()),
					params: Type.Optional(Type.Array(Type.String())),
					assignedTier: Type.Optional(Type.String()),
					contextFacts: Type.Optional(Type.Array(Type.String())),
					maxTurns: Type.Optional(Type.Number({ minimum: 1, maximum: 20 })),
					timeoutSeconds: Type.Optional(Type.Number({ minimum: 5, maximum: 600 })),
					allowedHosts: Type.Optional(Type.Array(Type.String())),
					readOnly: Type.Optional(Type.Boolean()),
				}),
				{ minItems: 1, maxItems: 20, description: "待并发探测的端点任务队列" },
			),
			maxConcurrency: Type.Optional(Type.Number({ minimum: 1, maximum: 8, description: "覆盖并发上限" })),
			allowAutoEscalation: Type.Optional(Type.Boolean({ description: "是否开启 bypassing 自动升档重测（默认 true）" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			try {
				const envelopes = params.tasks.map((t) =>
					createTaskEnvelope({
						endpointId: t.endpointId,
						targetUrl: t.targetUrl,
						httpMethod: (t.httpMethod?.toUpperCase() as HttpMethod) || "GET",
						params: t.params,
						assignedTier: (t.assignedTier as ModelTier) || "FastTier",
						probeQuota: {
							...(t.maxTurns ? { maxTurns: t.maxTurns } : {}),
							...(t.timeoutSeconds ? { timeoutMs: t.timeoutSeconds * 1000 } : {}),
						},
						boundary: {
							...(t.allowedHosts ? { allowedHosts: t.allowedHosts } : {}),
							...(t.readOnly !== undefined ? { readOnly: t.readOnly } : {}),
						},
						contextFacts: t.contextFacts,
					}),
				);

				const results = await globalSwarmRuntime.dispatchWorkers({
					envelopes,
					maxConcurrency: params.maxConcurrency,
					cwd: ctx.cwd,
					modelRegistry: ctx.modelRegistry,
					fallbackModel: ctx.model,
					pi,
					allowAutoEscalation: params.allowAutoEscalation,
					signal,
				});

				const okCount = results.filter((r) => r.success).length;
				const escalatedCount = results.filter((r) => Boolean(r.escalatedFrom)).length;
				const lines = [
					`🐝 [PiX-Swarm 批量并发调度完成] 共 ${results.length} 项（成功收口 ${okCount}，触发自动升档 ${escalatedCount}）`,
					...results.map((r) => formatWorkerOutcomeSummary(r)),
				];

				return {
					content: [{ type: "text", text: lines.join("\n") }],
					details: { total: results.length, completed: okCount, escalated: escalatedCount, results },
				};
			} catch (e: any) {
				return {
					content: [{ type: "text", text: `[dispatch_workers 错误] ${e.message}` }],
					details: { success: false, error: e.message },
				};
			}
		},
	});

	pi.registerTool({
		name: "worker_submit",
		exposure: "deferred",
		label: "Worker 强制终结与状态对账",
		description:
			"【Worker 子会话专用】Worker 终结测试时必须调用的专用收口工具。严格按照 confirmed / escalating / bypassing / rejected 四态契约校验成果，将结构化结果回写主控端点台账，级联水合新资产并释放槽位资源。",
		parameters: Type.Object({
			workerId: Type.String({ description: "当前 Worker 会话 ID" }),
			taskEnvelopeId: Type.String({ description: "当前任务信封 ID" }),
			endpointId: Type.String({ description: "目标端点 ID" }),
			outcome: Type.Union(
				[
					Type.Literal("confirmed"),
					Type.Literal("escalating"),
					Type.Literal("bypassing"),
					Type.Literal("rejected"),
				],
				{ description: "终结结局: confirmed | escalating | bypassing | rejected" },
			),
			summary: Type.String({ description: "终结动作总结" }),
			vulnerabilityTitle: Type.Optional(Type.String({ description: "漏洞标题 (confirmed 必填)" })),
			evidenceRequest: Type.Optional(Type.String({ description: "原始 HTTP 请求包 (confirmed 必填)" })),
			evidenceResponse: Type.Optional(Type.String({ description: "原始响应差分切片 (confirmed 必填)" })),
			footholdEvidence: Type.Optional(Type.String({ description: "立足点执行证据 (escalating 必填)" })),
			extractedAssets: Type.Optional(Type.Array(Type.String(), { description: "提取的新资产/URL" })),
			wafSignature: Type.Optional(Type.String({ description: "WAF 拦截特征 (bypassing 必填)" })),
			blockReason: Type.Optional(Type.String({ description: "拦截原因说明 (bypassing 必填)" })),
			attemptsCount: Type.Optional(Type.Number({ description: "变异尝试次数 (bypassing 必须 >= 2)" })),
			probeHistory: Type.Optional(
				Type.Array(
					Type.Object({
						probeType: Type.Union([
							Type.Literal("baseline"),
							Type.Literal("encoding_mutation"),
							Type.Literal("syntax_variation"),
							Type.Literal("smuggling_chunked"),
							Type.Literal("parameter_pollution"),
						]),
						action: Type.String(),
						responseStatus: Type.Number(),
						diffObserved: Type.Boolean(),
					}),
					{ description: "多维证伪探针实测记录 (rejected 必填且至少 3 条)" },
				),
			),
			falsificationSummary: Type.Optional(Type.String({ description: "多维证伪依据 (rejected 必填)" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			try {
				const receipt = handleWorkerSubmit({
					workerId: params.workerId,
					taskEnvelopeId: params.taskEnvelopeId,
					endpointId: params.endpointId,
					outcome: params.outcome,
					summary: params.summary,
					vulnerabilityTitle: params.vulnerabilityTitle,
					evidenceRequest: params.evidenceRequest,
					evidenceResponse: params.evidenceResponse,
					footholdEvidence: params.footholdEvidence,
					extractedAssets: params.extractedAssets,
					wafSignature: params.wafSignature,
					blockReason: params.blockReason,
					attemptsCount: params.attemptsCount,
					probeHistory: params.probeHistory,
					falsificationSummary: params.falsificationSummary,
				});
				if (!receipt.accepted) {
					return {
						content: [{ type: "text", text: `❌ [worker_submit 终结契约拒收]\n${receipt.message}` }],
						details: { success: false, error: receipt.message, receipt },
					};
				}

				const watchdogEntry = globalWatchdogCeiling.getEntry(params.workerId);
				const workerResult = createWorkerResult({
					workerId: params.workerId,
					taskEnvelopeId: params.taskEnvelopeId,
					endpointId: params.endpointId,
					status: params.outcome === "confirmed" ? "confirmed" : params.outcome === "rejected" ? "rejected" : params.outcome === "bypassing" ? "bypassing" : "escalating",
					action: params.summary,
					vulnerabilityTitle: params.vulnerabilityTitle,
					evidenceRequest: params.evidenceRequest,
					evidenceResponse: params.evidenceResponse,
					probeHistory: params.probeHistory,
					falsificationSummary: params.falsificationSummary,
					extractedAssets: params.extractedAssets,
					turnCount: watchdogEntry?.turnCount ?? 1,
					elapsedMs: watchdogEntry ? Date.now() - watchdogEntry.startTime : 0,
				});

				const recon = reconcileWorkerResult(workerResult);
				persist(pi);
				emitMatrixUpdate("worker_submit");

				return {
					content: [
						{
							type: "text",
							text: `🛡️ [worker_submit 终结对账成功]\n- 回执 ID: ${receipt.receiptId}\n- 终态结局: ${receipt.outcome}\n- 下一步动作: ${receipt.nextAction}\n- 端点台账流转: ${recon.originalStatus || "discovered"} ➔ ${recon.newStatus}\n- 级联入账新资产: ${recon.newAssetsAdded} 条\n- 槽位状态: 已释放\n- 看门狗: 已解除\n\n${receipt.message}`,
						},
					],
					details: { success: true, receipt, reconciliation: recon },
				};
			} catch (e: any) {
				return {
					content: [
						{
							type: "text",
							text: `❌ [worker_submit 终结契约拒收]\n${e.message}\n\n请补充缺失证据或完成规定探针后再行调用！`,
						},
					],
					details: { success: false, error: e.message },
				};
			}
		},
	});
}
