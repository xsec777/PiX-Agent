/**
 * swarm-runtime.ts — PiX 真实隔离 Swarm Worker 调度与子会话运行时 (Phase 2)
 *
 * 核心职责：
 * 1. 基于 `@earendil-works/pi-coding-agent` 1.5.0 `createAgentSession` 启动物理隔离的内存子会话 (`SessionManager.inMemory`)，
 *    自定义 `ResourceLoader` 仅注入单端点的 `TaskEnvelope` 指令与约束，彻底隔离 Planner 主会话历史与全局扩展重载；
 * 2. 结合 `AsyncLocalStorage` (`worker-context.ts`) 与独立 `AbortController`，确保 `WatchdogCeiling`、并发槽位与命令门禁精确到单个 Worker；
 * 3. 通过 `resolvePiModelForTier()` 将 `FastTier` / `SmartTier` 映射为真实可调用的 Pi `Model`，并在 `bypassing` 受挫时自动触发
 *    `EscalationPromotion` 换将至 `SmartTier` 复测攻坚；
 * 4. 暴露批量并发 `dispatchWorkers()`，同时尊重 `WorkerPool` 滑动窗口、`AdaptiveThrottler` 与同站点 `HostMutex` 互斥锁。
 */

import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { Type } from "typebox";
import type { Api, Model } from "@earendil-works/pi-ai";
import {
	createAgentSession,
	createExtensionRuntime,
	defineTool,
	getAgentDir,
	ModelRuntime,
	SessionManager,
	SettingsManager,
	type AgentSession,
	type AgentToolResult,
	type ExtensionAPI,
	type ModelRegistry,
	type ResourceLoader,
	type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import type { TaskEnvelope, ModelTier, HttpMethod } from "./task-envelope.ts";
import { globalModelRouter, resolvePiModelForTier, type ModelRouter } from "./model-tiering.ts";
import { globalEscalationPromoter } from "./escalation.ts";
import { globalWorkerPool } from "./worker-pool.ts";
import { globalWatchdogCeiling } from "./watchdog.ts";
import { globalAdaptiveThrottler } from "./throttler.ts";
import { globalHostMutex } from "./concurrency.ts";
import { handleWorkerSubmit, type TerminationOutcome, type TerminationReceipt, type WorkerSubmitPayload } from "./termination.ts";
import { createWorkerResult, reconcileWorkerResult, type ReconciliationReport, type WorkerResult } from "./worker-result.ts";
import { getEndpointById, persist } from "./state.ts";
import { emitMatrixUpdate } from "./live-matrix.ts";
import { currentDelayMs, sleep } from "./pacing.ts";
import { countExternalAction } from "./sensor.ts";
import { globalExecutionManager } from "./execution-manager.ts";
import { extractTargetCandidates } from "./guard.ts";
import { evaluateShellPreExecution, finalizeShellOutput, reportThrottlerSignal } from "./hooks/tool-pipeline.ts";
import { executeStructuredCli } from "./cli-runner.ts";
import { executeToolboxQuery } from "./toolbox.ts";
import { executeDifferentialProbe } from "./verifier.ts";
import { generateMutations, type MutationCategory } from "./mutator.ts";
import { readArtifactSlice } from "./artifacts.ts";
import { registerWorkerAbort, runInWorkerContext, unregisterWorkerAbort } from "./worker-context.ts";
import { getEndpointDetail } from "./state.ts";
import { recordTrace, searchTraces } from "./trace-store.ts";
import { prepareWorkerToolSearch } from "./tool-search-helper.ts";
import type { ProbeHttpMethod } from "./verifier.ts";

export interface SwarmWorkerProgressEvent {
	workerId: string;
	endpointId: string;
	tier: ModelTier;
	type: "started" | "turn_probe" | "submitted" | "watchdog_tripped" | "escalating" | "completed" | "failed";
	detail?: string;
}

export interface RunWorkerOptions {
	envelope: TaskEnvelope;
	workerId?: string;
	cwd?: string;
	agentDir?: string;
	modelRuntime?: ModelRuntime;
	modelRegistry?: ModelRegistry;
	fallbackModel?: Model<Api>;
	overrideProvider?: string;
	overrideModelId?: string;
	router?: ModelRouter;
	pi?: ExtensionAPI;
	allowAutoEscalation?: boolean;
	enableToolSearch?: boolean;
	toolSearchMinTools?: number;
	extraTools?: ToolDefinition<any, any>[];
	maxWaitForSlotMs?: number;
	signal?: AbortSignal;
	onEvent?: (event: SwarmWorkerProgressEvent) => void;
}

export interface DispatchWorkersOptions extends Omit<RunWorkerOptions, "envelope" | "workerId"> {
	envelopes: readonly TaskEnvelope[];
	maxConcurrency?: number;
}

export type SwarmWorkerTerminalOutcome =
	| TerminationOutcome
	| "watchdog_tripped"
	| "aborted"
	| "incomplete"
	| "slot_unavailable"
	| "no_model"
	| "error";

export interface SwarmWorkerOutcome {
	readonly success: boolean;
	readonly workerId: string;
	readonly slotId?: string;
	readonly envelopeId: string;
	readonly endpointId: string;
	readonly httpMethod?: HttpMethod;
	readonly targetUrl: string;
	readonly targetHost: string;
	readonly tier: ModelTier;
	readonly modelId?: string;
	readonly modelProvider?: string;
	readonly outcome: SwarmWorkerTerminalOutcome;
	readonly summary: string;
	readonly turnCount: number;
	readonly elapsedMs: number;
	readonly watchdogTripped: boolean;
	readonly watchdogReason?: string;
	readonly submission?: {
		payload: WorkerSubmitPayload;
		receipt: TerminationReceipt;
		result: WorkerResult;
		reconciliation: ReconciliationReport;
	};
	readonly escalatedFrom?: {
		workerId: string;
		envelopeId: string;
		modelId?: string;
		reason: string;
	};
	readonly lastAssistantText: string;
}

function buildWorkerOutcome(
	envelope: TaskEnvelope,
	workerId: string,
	overrides: Partial<SwarmWorkerOutcome> & Pick<SwarmWorkerOutcome, "success" | "outcome" | "summary">,
): SwarmWorkerOutcome {
	return {
		workerId,
		envelopeId: envelope.id,
		endpointId: envelope.endpointId,
		httpMethod: envelope.httpMethod,
		targetUrl: envelope.targetUrl,
		targetHost: envelope.targetHost,
		tier: envelope.assignedTier,
		turnCount: 0,
		elapsedMs: 0,
		watchdogTripped: false,
		lastAssistantText: "",
		...overrides,
	};
}

function createIsolatedResourceLoader(systemPrompt: string): ResourceLoader {
	return {
		getExtensions: () => ({ extensions: [], errors: [], runtime: createExtensionRuntime() }),
		getSkills: () => ({ skills: [], diagnostics: [] }),
		getPrompts: () => ({ prompts: [], diagnostics: [] }),
		getThemes: () => ({ themes: [], diagnostics: [] }),
		getAgentsFiles: () => ({ agentsFiles: [] }),
		getSystemPrompt: () => systemPrompt,
		getSystemPromptSource: () => undefined,
		getAppendSystemPrompt: () => [],
		getAppendSystemPromptSources: () => [],
		extendResources: () => {},
		reload: async () => {},
	};
}

function buildWorkerSystemPrompt(workerId: string, envelope: TaskEnvelope): string {
	const facts =
		envelope.contextFacts.length > 0
			? envelope.contextFacts.map((f, idx) => `  ${idx + 1}. ${f}`).join("\n")
			: "  （无前置现场事实，请先轻探后再定性）";
	const allowedHosts =
		envelope.boundary.allowedHosts.length > 0 ? envelope.boundary.allowedHosts.join(", ") : envelope.targetHost || "*";
	const forbiddenPaths =
		envelope.boundary.forbiddenPaths.length > 0 ? envelope.boundary.forbiddenPaths.join(", ") : "无额外禁用路径";

	return [
		"你是 PiX-Swarm 隔离执行的渗透探测 Worker 子会话。你的视野严格限定于下方 TaskEnvelope 任务信封，不持有主控聊天历史。",
		"",
		"## 任务信封 (TaskEnvelope)",
		`- Worker ID: ${workerId}`,
		`- Envelope ID: ${envelope.id}`,
		`- Endpoint ID: ${envelope.endpointId}`,
		`- 目标端点: ${envelope.httpMethod} ${envelope.targetUrl}`,
		`- 目标 Host: ${envelope.targetHost || "(local)"}`,
		`- 待测参数: ${envelope.params.length > 0 ? envelope.params.join(", ") : "(自动识别)"}`,
		`- 模型档位: ${envelope.assignedTier}`,
		`- 物理硬顶配额: 外部探测 <= ${envelope.probeQuota.maxTurns} 轮, 墙钟超时 <= ${Math.round(envelope.probeQuota.timeoutMs / 1000)} 秒, 变异配额 <= ${envelope.probeQuota.maxMutations} 次`,
		"",
		"## 安全边界 (SecurityBoundary)",
		`- 允许作用域 Host: ${allowedHosts}`,
		`- 禁止触碰路径: ${forbiddenPaths}`,
		`- 只读口令: ${envelope.boundary.readOnly ? "true (严禁写库/删改/破坏性载荷)" : "false"}`,
		"",
		"## 现场已知事实",
		facts,
		"",
		"## 可用工具与收口铁律",
		"1. 调用注册 CLI 武器（sqlmap/nuclei/fscan/httpx/veo/certipy 等）优先直接调用 cli_exec(tool, args)，无需先调 toolbox(howto)，底层自动路由解释器、跳板代理、GBK 解码与护栏；仅在复合管道或自定义命令时用 exec_probe；",
		"2. verify_finding 做双组真假差分实证，mutate_payload 生成 WAF 绕过变异；",
		"3. 若 exec_probe 返回石碑归档路径 (.pix/artifacts/...)，用 get_artifact 按行切片查阅；需检索其他 Worker 遗留的过程日志或报错指纹时调用 search_traces；按需用 get_endpoint_detail 查阅历史完整抓包；",
		"4. 探测结束必须调用 worker_submit 提交结论与证据（confirmed / escalating / bypassing / rejected），否则无法释放并发槽位；",
		"   - confirmed: 必须提供 vulnerabilityTitle + evidenceRequest + evidenceResponse 原始抓包文本；",
		"   - bypassing: 若遭遇 WAF/403 强阻抗且 attemptsCount >= 2，提交 bypassing 以便平台自动升档 SmartTier 复测；",
		"   - rejected: 必须至少完成 >= 3 组不同向量/编码探测并提交 probeHistory 与 falsificationSummary；",
		"   - 严格禁止凭空编造未实际观察到的响应或抓包证据。",
	].join("\n");
}

function buildWorkerUserPrompt(envelope: TaskEnvelope): string {
	return [
		`请针对端点 ${envelope.httpMethod} ${envelope.targetUrl}（参数：${envelope.params.join(", ") || "默认"}）开展隔离安全探测。`,
		`完成后立即调用 worker_submit(workerId/outcome/evidence...) 提交结案回执并结束任务。`,
	].join("\n");
}

function normalizeBoundaryHost(raw: string): string {
	const lower = raw.trim().toLowerCase();
	if (lower.startsWith("[")) {
		const end = lower.indexOf("]");
		return end > 0 ? lower.slice(1, end) : lower;
	}
	const colon = lower.indexOf(":");
	return colon > 0 ? lower.slice(0, colon) : lower;
}

export function validateCommandBoundary(command: string, envelope: TaskEnvelope): string | undefined {
	for (const forbidden of envelope.boundary.forbiddenPaths) {
		if (forbidden && command.includes(forbidden)) {
			return `命令触及 TaskEnvelope 禁用路径「${forbidden}」，已被安全边界拦截`;
		}
	}
	if (envelope.boundary.allowedHosts.length > 0) {
		const allowed = new Set<string>();
		for (const h of envelope.boundary.allowedHosts) {
			allowed.add(h.toLowerCase());
			allowed.add(normalizeBoundaryHost(h));
		}
		const { hosts } = extractTargetCandidates(command, { includeLoopback: true });
		for (const host of hosts) {
			if (!allowed.has(host) && !allowed.has(normalizeBoundaryHost(host))) {
				return `命令目标 Host「${host}」超出 TaskEnvelope 授权白名单 [${envelope.boundary.allowedHosts.join(", ")}]，已被拦截`;
			}
		}
	}
	return undefined;
}

function isUrlWithinAllowedHosts(targetUrl: string, envelope: TaskEnvelope): string | undefined {
	if (envelope.boundary.allowedHosts.length === 0) return undefined;
	try {
		const u = new URL(targetUrl);
		const allowed = new Set(envelope.boundary.allowedHosts.map((h) => h.toLowerCase()));
		if (!allowed.has(u.hostname.toLowerCase())) {
			return `验证 URL Host「${u.hostname}」不在授权范围 [${envelope.boundary.allowedHosts.join(", ")}] 内`;
		}
	} catch {
		return `无效的目标 URL: ${targetUrl}`;
	}
	return undefined;
}

async function resolveModelRuntime(options: RunWorkerOptions, agentDir: string): Promise<ModelRuntime> {
	if (options.modelRuntime) return options.modelRuntime;
	const registryWithRuntime = options.modelRegistry as { runtime?: ModelRuntime } | undefined;
	if (registryWithRuntime?.runtime) return registryWithRuntime.runtime;
	return await ModelRuntime.create({
		authPath: join(agentDir, "auth.json"),
		modelsPath: join(agentDir, "models.json"),
		allowModelNetwork: false,
		refreshOnCreate: false,
	});
}

function cancelRemainingAbortRace<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
	if (signal.aborted) {
		return Promise.reject(new Error(typeof signal.reason === "string" ? signal.reason : "Worker aborted"));
	}
	return new Promise<T>((resolve, reject) => {
		const onAbort = () => {
			reject(new Error(typeof signal.reason === "string" ? signal.reason : "Worker aborted"));
		};
		signal.addEventListener("abort", onAbort, { once: true });
		promise.then(
			(val) => {
				signal.removeEventListener("abort", onAbort);
				resolve(val);
			},
			(err) => {
				signal.removeEventListener("abort", onAbort);
				reject(err);
			},
		);
	});
}

export class SwarmRuntime {
	/**
	 * 执行单个物理隔离 Worker（支持 FastTier -> SmartTier 受挫自动升档接管）
	 */
	public async runWorker(options: RunWorkerOptions): Promise<SwarmWorkerOutcome> {
		const initialOutcome = await this.runSingleWorkerAttempt(options);
		const shouldEscalate =
			options.allowAutoEscalation !== false &&
			options.envelope.assignedTier === "FastTier" &&
			initialOutcome.outcome === "bypassing";

		if (!shouldEscalate) {
			return initialOutcome;
		}

		const endpointSnapshot = getEndpointById(options.envelope.endpointId) ?? {
			id: options.envelope.endpointId,
			status: "bypassing" as const,
			failureStreak: 2,
			escalationLevel: 1,
		};
		const decision = globalEscalationPromoter.evaluateEscalation(
			endpointSnapshot,
			initialOutcome.submission?.result,
		);
		if (!decision.shouldEscalate) {
			return initialOutcome;
		}

		const reason = decision.reason ?? "FastTier 探测遭遇 bypassing 强阻抗";
		options.onEvent?.({
			workerId: initialOutcome.workerId,
			endpointId: options.envelope.endpointId,
			tier: "SmartTier",
			type: "escalating",
			detail: reason,
		});

		const promotedEnvelope = globalEscalationPromoter.promoteTaskEnvelope(options.envelope, reason);
		const promotedOutcome = await this.runSingleWorkerAttempt({
			...options,
			workerId: undefined,
			envelope: promotedEnvelope,
			allowAutoEscalation: false,
			maxWaitForSlotMs: options.maxWaitForSlotMs ?? 10_000,
		});

		return {
			...promotedOutcome,
			escalatedFrom: {
				workerId: initialOutcome.workerId,
				envelopeId: initialOutcome.envelopeId,
				modelId: initialOutcome.modelId,
				reason,
			},
		};
	}

	/**
	 * 并发批量调度多个独立端点 Worker，尊重 WorkerPool 并发窗口、AdaptiveThrottler 与同站点 HostMutex
	 */
	public async dispatchWorkers(options: DispatchWorkersOptions): Promise<SwarmWorkerOutcome[]> {
		const envelopes = [...options.envelopes];
		if (envelopes.length === 0) return [];

		const getEffectiveConcurrency = (): number => {
			const poolWindow = globalWorkerPool.getMaxConcurrency();
			const throttledWindow = globalAdaptiveThrottler.getCurrentWindow();
			return Math.max(1, Math.min(options.maxConcurrency ?? poolWindow, poolWindow, throttledWindow));
		};

		const results = new Array<SwarmWorkerOutcome>(envelopes.length);
		const pendingIndices = envelopes.map((_, idx) => idx);
		const inFlight = new Map<Promise<void>, number>();
		const reservedHosts = new Set<string>();
		let externalBlockedSince: number | null = null;
		const externalWaitBudgetMs = Math.max(0, options.maxWaitForSlotMs ?? 15_000);

		const canStartNow = (envelope: TaskEnvelope): boolean => {
			if (inFlight.size >= getEffectiveConcurrency()) return false;
			const host = envelope.targetHost.trim().toLowerCase();
			if (host && (reservedHosts.has(host) || globalHostMutex.isLocked(host))) return false;
			const metrics = globalWorkerPool.getMetrics();
			return metrics.maxConcurrency - metrics.activeSlots > 0;
		};

		while (pendingIndices.length > 0 || inFlight.size > 0) {
			if (options.signal?.aborted) {
				// 将尚未派发的任务标记为中止，等待已运行中的完成退出
				while (pendingIndices.length > 0) {
					const idx = pendingIndices.shift()!;
					const env = envelopes[idx];
					results[idx] = buildWorkerOutcome(env, `worker_canceled_${idx}`, {
						success: false,
						outcome: "aborted",
						summary: "调度批任务已收到中止信号，未派发执行。",
					});
				}
			}

			let launched = false;
			for (let i = 0; i < pendingIndices.length; ) {
				const idx = pendingIndices[i];
				const env = envelopes[idx];
				if (!canStartNow(env)) {
					i++;
					continue;
				}
				pendingIndices.splice(i, 1);
				launched = true;
				externalBlockedSince = null;
				const normHost = env.targetHost.trim().toLowerCase();
				if (normHost) reservedHosts.add(normHost);
				const taskPromise = this.runWorker({
					...options,
					envelope: env,
				})
					.then((outcome) => {
						results[idx] = outcome;
					})
					.catch((err) => {
						results[idx] = buildWorkerOutcome(env, `worker_err_${idx}`, {
							success: false,
							outcome: "error",
							summary: err instanceof Error ? err.message : String(err),
						});
					});
				const tracked = taskPromise.finally(() => {
					if (normHost) reservedHosts.delete(normHost);
					inFlight.delete(tracked);
				});
				inFlight.set(tracked, idx);
			}

			if (inFlight.size > 0 && (!launched || pendingIndices.length > 0)) {
				externalBlockedSince = null;
				await Promise.race(inFlight.keys());
			} else if (!launched && pendingIndices.length > 0) {
				if (externalBlockedSince === null) externalBlockedSince = Date.now();
				const elapsedWait = Date.now() - externalBlockedSince;
				if (elapsedWait < externalWaitBudgetMs && !options.signal?.aborted) {
					await sleep(Math.min(100, externalWaitBudgetMs - elapsedWait), options.signal);
					if (!options.signal?.aborted && pendingIndices.some((idx) => canStartNow(envelopes[idx]))) {
						externalBlockedSince = null;
						continue;
					}
					if (Date.now() - externalBlockedSince < externalWaitBudgetMs && !options.signal?.aborted) {
						continue;
					}
				}
				// 等待预算耗尽或被取消后仍全阻塞，统一标记 slot_unavailable
				if (pendingIndices.every((idx) => !canStartNow(envelopes[idx]))) {
					while (pendingIndices.length > 0) {
						const idx = pendingIndices.shift()!;
						const env = envelopes[idx];
						results[idx] = buildWorkerOutcome(env, `worker_blocked_${idx}`, {
							success: false,
							outcome: "slot_unavailable",
							summary: `无法获取 WorkerPool 槽位或 HostMutex(${env.targetHost}) 被外部持续锁定。`,
						});
					}
				}
			}
		}

		return results;
	}

	private async acquireSlotWithWait(
		workerId: string,
		envelope: TaskEnvelope,
		maxWaitMs: number,
		signal?: AbortSignal,
	) {
		const deadline = Date.now() + Math.max(0, maxWaitMs);
		while (true) {
			const slot = globalWorkerPool.acquireSlot({
				workerId,
				endpointId: envelope.endpointId,
				taskEnvelopeId: envelope.id,
				targetHost: envelope.targetHost,
				modelTier: envelope.assignedTier,
			});
			if (slot) return slot;
			if (Date.now() >= deadline || signal?.aborted) return null;
			await sleep(Math.min(100, deadline - Date.now()), signal);
		}
	}

	private async runSingleWorkerAttempt(options: RunWorkerOptions): Promise<SwarmWorkerOutcome> {
		const { envelope } = options;
		const startedAt = Date.now();
		const workerId = options.workerId ?? `worker_${Date.now().toString(36)}_${randomUUID().slice(0, 4)}`;
		const cwd = options.cwd ?? process.cwd();
		const agentDir = options.agentDir ?? getAgentDir();

		const modelRuntime = await resolveModelRuntime(options, agentDir);
		const modelSelection = resolvePiModelForTier(envelope.assignedTier, {
			modelRuntime,
			modelRegistry: options.modelRegistry,
			fallbackModel: options.fallbackModel,
			agentDir,
			overrideProvider: options.overrideProvider,
			overrideModelId: options.overrideModelId,
			router: options.router ?? globalModelRouter,
		});

		if (!modelSelection.model) {
			return buildWorkerOutcome(envelope, workerId, {
				success: false,
				outcome: "no_model",
				summary: modelSelection.reason,
				elapsedMs: Date.now() - startedAt,
			});
		}

		const slot = await this.acquireSlotWithWait(workerId, envelope, options.maxWaitForSlotMs ?? 0, options.signal);
		if (!slot) {
			return buildWorkerOutcome(envelope, workerId, {
				success: false,
				modelId: modelSelection.model.id,
				modelProvider: modelSelection.model.provider,
				outcome: "slot_unavailable",
				summary: `WorkerPool 并发槽位已满或同站点 HostMutex(${envelope.targetHost}) 正在互斥锁定中，跳过本次派发。`,
				elapsedMs: Date.now() - startedAt,
			});
		}

		globalWatchdogCeiling.register({
			workerId,
			taskEnvelopeId: envelope.id,
			endpointId: envelope.endpointId,
			maxTurns: envelope.probeQuota.maxTurns,
			timeoutMs: envelope.probeQuota.timeoutMs,
		});
		emitMatrixUpdate("worker_spawn");
		options.onEvent?.({
			workerId,
			endpointId: envelope.endpointId,
			tier: envelope.assignedTier,
			type: "started",
			detail: `${modelSelection.model.provider}/${modelSelection.model.id}`,
		});

		const abortController = new AbortController();
		const activeExecIds = new Set<string>();
		let session: AgentSession | undefined;
		let unsubscribe: (() => void) | undefined;
		let abortReason: string | undefined;
		let watchdogTrippedReason: string | undefined;
		let fatalErrorMsg: string | undefined;
		let capturedLastText = "";
		let turnCount = 0;
		let mutationCount = 0;
		let llmTurns = 0;
		let nudgedForSubmit = false;
		let submission: SwarmWorkerOutcome["submission"];

		const triggerAbort = (reason: string) => {
			if (abortController.signal.aborted) return;
			abortReason = reason;
			abortController.abort(reason);
			for (const execId of activeExecIds) {
				void globalExecutionManager.cancelExecution(execId);
			}
			void session?.abort();
		};

		const onParentAbort = () => {
			triggerAbort("父会话或上层控制面取消了当前 Worker 执行");
		};
		recordTrace(
			{
				source: "worker",
				workerId,
				endpointId: envelope.endpointId,
				targetUrl: envelope.targetUrl,
				kind: "started",
				content: `Worker 启动 (${modelSelection.model.provider}/${modelSelection.model.id}) 目标 ${envelope.httpMethod} ${envelope.targetUrl}`,
			},
			cwd,
		);
		if (options.signal) {
			if (options.signal.aborted) {
				onParentAbort();
			} else {
				options.signal.addEventListener("abort", onParentAbort, { once: true });
			}
		}

		registerWorkerAbort(workerId, (reason) => {
			watchdogTrippedReason = watchdogTrippedReason ?? reason;
			triggerAbort(reason);
		});

		const wallClockTimer = setTimeout(() => {
			const wd = globalWatchdogCeiling.check(workerId);
			watchdogTrippedReason =
				wd.reason ?? `【看门狗时间硬顶物理熔断】Worker ${workerId} 超出最大运行时长 (${envelope.probeQuota.timeoutMs}ms)`;
			options.onEvent?.({
				workerId,
				endpointId: envelope.endpointId,
				tier: envelope.assignedTier,
				type: "watchdog_tripped",
				detail: watchdogTrippedReason,
			});
			triggerAbort(watchdogTrippedReason);
		}, envelope.probeQuota.timeoutMs);
		wallClockTimer.unref?.();

		const recordProbeTurn = (actionLabel: string): string | undefined => {
			if (abortController.signal.aborted) {
				return abortReason ?? "Worker 已被中止";
			}
			const timeCheck = globalWatchdogCeiling.check(workerId);
			if (timeCheck.tripped) {
				watchdogTrippedReason = timeCheck.reason;
				options.onEvent?.({
					workerId,
					endpointId: envelope.endpointId,
					tier: envelope.assignedTier,
					type: "watchdog_tripped",
					detail: watchdogTrippedReason,
				});
				return `【PiX 看门狗熔断】${timeCheck.reason}。请立即调用 worker_submit 收口。`;
			}
			countExternalAction();
			const wd = globalWatchdogCeiling.recordTurn(workerId);
			turnCount = wd.turnCount;
			globalWorkerPool.updateSlot(workerId, { turnCount: wd.turnCount, currentAction: actionLabel });
			options.onEvent?.({
				workerId,
				endpointId: envelope.endpointId,
				tier: envelope.assignedTier,
				type: "turn_probe",
				detail: `${actionLabel} (#${wd.turnCount}/${envelope.probeQuota.maxTurns})`,
			});
			if (wd.tripped) {
				watchdogTrippedReason = wd.reason;
				options.onEvent?.({
					workerId,
					endpointId: envelope.endpointId,
					tier: envelope.assignedTier,
					type: "watchdog_tripped",
					detail: watchdogTrippedReason,
				});
				return `【PiX 看门狗熔断】${wd.reason}。禁止继续探测，请立即调用 worker_submit 收口。`;
			}
			return undefined;
		};

		const waitPacingBounded = async (): Promise<void> => {
			const delay = currentDelayMs();
			if (delay <= 0) return;
			const remainingMs = Math.max(0, envelope.probeQuota.timeoutMs - (Date.now() - startedAt));
			const boundedDelay = Math.min(delay, remainingMs);
			if (boundedDelay > 0) {
				await sleep(boundedDelay, abortController.signal);
			}
		};

		const workerTools = this.buildWorkerTools({
			workerId,
			envelope,
			cwd,
			startedAt,
			pi: options.pi,
			abortSignal: abortController.signal,
			recordProbeTurn,
			waitPacingBounded,
			onExecStarted: (id) => activeExecIds.add(id),
			onExecFinished: (id) => activeExecIds.delete(id),
			onMutateAttempt: () => {
				if (mutationCount >= envelope.probeQuota.maxMutations) {
					return false;
				}
				mutationCount++;
				return true;
			},
			getTurnCount: () => turnCount,
			onSubmitted: (data) => {
				submission = data;
				recordTrace(
					{
						source: "worker",
						workerId,
						endpointId: envelope.endpointId,
						targetUrl: envelope.targetUrl,
						toolName: "worker_submit",
						kind: "submitted",
						content: `${data.payload.outcome}: ${data.payload.summary}`,
					},
					cwd,
				);
				options.onEvent?.({
					workerId,
					endpointId: envelope.endpointId,
					tier: envelope.assignedTier,
					type: "submitted",
					detail: data.payload.outcome,
				});
			},
		});

		try {
			const combinedTools = options.extraTools?.length
				? [...workerTools, ...options.extraTools]
				: workerTools;
			const toolSearchPrep = await prepareWorkerToolSearch({
				cwd,
				agentDir,
				tools: combinedTools,
				enableToolSearch: options.enableToolSearch,
				minToolsThreshold: options.toolSearchMinTools ?? 20,
			});
			const systemPrompt =
				buildWorkerSystemPrompt(workerId, envelope) +
				(toolSearchPrep.enabled
					? "\n\n【按需工具发现】除核心探测工具外，扩展工具处于延迟加载态；如需调用更多专项工具，请先调用 tool_search 关键词激活。"
					: "");
			const loader = createIsolatedResourceLoader(systemPrompt);
			toolSearchPrep.attachToLoader(loader);
			const workerContextWindow = modelSelection.model.contextWindow || 64000;
			const workerMaxTokens = modelSelection.model.maxTokens || 4096;
			const reserveTokens = Math.max(1024, Math.min(16384, Math.floor(workerContextWindow * 0.2)));

			const created = await createAgentSession({
				cwd,
				agentDir,
				modelRuntime,
				model: modelSelection.model,
				thinkingLevel: "off",
				sessionManager: SessionManager.inMemory(cwd),
				settingsManager: SettingsManager.inMemory({
					retry: { enabled: true, maxRetries: 1 },
					compaction: {
						enabled: true,
						reserveTokens: Math.min(reserveTokens, Math.max(1024, workerContextWindow - workerMaxTokens)),
						keepRecentTokens: 12000,
					},
				}),
				noTools: "builtin",
				tools: toolSearchPrep.initialToolNames,
				customTools: toolSearchPrep.tools,
				resourceLoader: loader,
			});
			session = created.session;
			if (toolSearchPrep.enabled) {
				await session.bindExtensions({});
			}
			session.agent.toolExecution = "sequential";

			const prevFinishTurn = session.agent.finishTurn;
			const maxLlmTurns = Math.max(envelope.probeQuota.maxTurns * 2 + 2, 8);
			session.agent.finishTurn = async (turn, signal) => {
				llmTurns++;
				if (submission || watchdogTrippedReason || abortController.signal.aborted) {
					return { action: "end" };
				}
				const timeCheck = globalWatchdogCeiling.check(workerId);
				if (timeCheck.tripped) {
					watchdogTrippedReason = timeCheck.reason;
					return { action: "end" };
				}
				if (llmTurns >= maxLlmTurns) {
					watchdogTrippedReason =
						watchdogTrippedReason ??
						`【看门狗总对话轮次硬顶熔断】Worker ${workerId} 对话轮次达 ${llmTurns}，强制终止。`;
					return { action: "end" };
				}
				// 若模型仅输出文本而忘记调用 worker_submit，提醒一次再放行退出
				if (turn.toolResults.length === 0 && !nudgedForSubmit) {
					nudgedForSubmit = true;
					await session?.steer(
						"你尚未调用 worker_submit 提交结论与证据。请立即调用 worker_submit(outcome, summary, ...) 完成结案，否则槽位无法释放。",
					);
					return { action: "continue" };
				}
				return (await prevFinishTurn?.(turn, signal)) || undefined;
			};

			unsubscribe = session.subscribe(() => {
				// 保持订阅占位，便于扩展遥测或避免未监听警告
			});

			if (!abortController.signal.aborted) {
				await runInWorkerContext(
					{
						workerId,
						taskEnvelopeId: envelope.id,
						endpointId: envelope.endpointId,
						modelTier: envelope.assignedTier,
						targetHost: envelope.targetHost,
						cwd,
					},
					() => session!.prompt(buildWorkerUserPrompt(envelope), { expandPromptTemplates: false }),
				);
			}
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			if (!abortReason && !watchdogTrippedReason) {
				fatalErrorMsg = msg;
			}
		} finally {
			clearTimeout(wallClockTimer);
			options.signal?.removeEventListener("abort", onParentAbort);
			unregisterWorkerAbort(workerId);
			if (activeExecIds.size > 0) {
				await Promise.allSettled(
					Array.from(activeExecIds, (execId) => globalExecutionManager.cancelExecution(execId)),
				);
			}
			activeExecIds.clear();
			capturedLastText = session?.getLastAssistantText() ?? "";
			unsubscribe?.();
			session?.dispose();

			// 若未通过 worker_submit 正常释放，必须物理兜底释放 WorkerPool 槽位与 HostMutex
			if (!submission) {
				globalWorkerPool.releaseSlot(
					workerId,
					watchdogTrippedReason || abortReason ? "terminated" : "failed",
				);
				if (!watchdogTrippedReason) {
					const wdEntry = globalWatchdogCeiling.getEntry(workerId);
					if (wdEntry?.status === "active") {
						globalWatchdogCeiling.clear(workerId);
					}
				}
				emitMatrixUpdate("worker_cleanup");
			}

			if (submission) {
				recordTrace(
					{
						source: "worker",
						workerId,
						endpointId: envelope.endpointId,
						targetUrl: envelope.targetUrl,
						kind: "completed",
						content: `Worker 结束 (${submission.payload.outcome}): ${submission.payload.summary}`,
					},
					cwd,
				);
				options.onEvent?.({
					workerId,
					endpointId: envelope.endpointId,
					tier: envelope.assignedTier,
					type: "completed",
					detail: submission.payload.outcome,
				});
			} else {
				const failDetail = watchdogTrippedReason ?? abortReason ?? fatalErrorMsg ?? "incomplete";
				recordTrace(
					{
						source: "worker",
						workerId,
						endpointId: envelope.endpointId,
						targetUrl: envelope.targetUrl,
						kind: watchdogTrippedReason ? "watchdog" : "error",
						content: `Worker 非正常退出: ${failDetail}`,
					},
					cwd,
				);
				options.onEvent?.({
					workerId,
					endpointId: envelope.endpointId,
					tier: envelope.assignedTier,
					type: "failed",
					detail: failDetail,
				});
			}
		}

		const elapsedMs = Date.now() - startedAt;

		if (submission) {
			return buildWorkerOutcome(envelope, workerId, {
				success: true,
				slotId: slot.id,
				modelId: modelSelection.model.id,
				modelProvider: modelSelection.model.provider,
				outcome: submission.payload.outcome,
				summary: submission.payload.summary,
				turnCount,
				elapsedMs,
				submission,
				lastAssistantText: capturedLastText,
			});
		}

		if (fatalErrorMsg) {
			return buildWorkerOutcome(envelope, workerId, {
				success: false,
				slotId: slot.id,
				modelId: modelSelection.model.id,
				modelProvider: modelSelection.model.provider,
				outcome: "error",
				summary: `Worker 子会话执行异常: ${fatalErrorMsg}`,
				turnCount,
				elapsedMs,
				lastAssistantText: capturedLastText,
			});
		}

		const wdEntry = globalWatchdogCeiling.getEntry(workerId);
		const wdCheck = globalWatchdogCeiling.check(workerId);
		const wdTripped =
			Boolean(watchdogTrippedReason) ||
			wdCheck.tripped ||
			wdEntry?.status === "tripped_turns" ||
			wdEntry?.status === "tripped_timeout";
		const resolvedOutcome: SwarmWorkerTerminalOutcome = wdTripped
			? "watchdog_tripped"
			: abortReason
				? "aborted"
				: "incomplete";
		const summary =
			watchdogTrippedReason ??
			wdCheck.reason ??
			abortReason ??
			`Worker ${workerId} 未调用 worker_submit 即退出对话（已完成 ${turnCount} 轮探测）。`;

		return buildWorkerOutcome(envelope, workerId, {
			success: false,
			slotId: slot.id,
			modelId: modelSelection.model.id,
			modelProvider: modelSelection.model.provider,
			outcome: resolvedOutcome,
			summary,
			turnCount,
			elapsedMs,
			watchdogTripped: wdTripped,
			watchdogReason: watchdogTrippedReason ?? wdCheck.reason,
			lastAssistantText: capturedLastText,
		});
	}

	private buildWorkerTools(ctx: {
		workerId: string;
		envelope: TaskEnvelope;
		cwd: string;
		startedAt: number;
		pi?: ExtensionAPI;
		abortSignal: AbortSignal;
		recordProbeTurn: (label: string) => string | undefined;
		waitPacingBounded: () => Promise<void>;
		onExecStarted: (id: string) => void;
		onExecFinished: (id: string) => void;
		onMutateAttempt: () => boolean;
		getTurnCount: () => number;
		onSubmitted: (data: NonNullable<SwarmWorkerOutcome["submission"]>) => void;
	}): ToolDefinition<any, any>[] {
		const toolboxTool = defineTool({
			name: "toolbox",
			label: "渗透工具箱",
			description: "查询已纳管纯 CLI 渗透工具（list/howto/search）。推荐直接通过 cli_exec(tool, args) 调用，无需强制预先读卡。",
			parameters: Type.Object({
				action: Type.Union([Type.Literal("list"), Type.Literal("howto"), Type.Literal("search")]),
				tool: Type.Optional(Type.String()),
				task: Type.Optional(Type.String()),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const res = executeToolboxQuery(params);
				return { content: [{ type: "text", text: res.text }], details: res.details };
			},
		});

		const cliExecTool = defineTool({
			name: "cli_exec",
			label: "结构化纯 CLI 探测执行",
			description:
				"在当前 Worker 安全边界和限速控制内结构化调用已纳管 CLI 工具（shell=false 直传 args[]，自动选解释器、隔离 cwd、GBK/UTF-8 解码与跳板注入）。",
			parameters: Type.Object({
				tool: Type.String({ description: "工具名/ID/别名（如 httpx, sqlmap, nuclei, fscan）" }),
				args: Type.Optional(Type.Array(Type.String(), { description: "结构化参数数组" })),
				targetIp: Type.Optional(Type.String({ description: "可选目标 IP" })),
				waitSeconds: Type.Optional(Type.Number({ minimum: 1, maximum: 60 })),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const rawArgs = Array.isArray(params.args) ? params.args.map(String) : [];
				const preBoundaryErr = validateCommandBoundary([params.tool, ...rawArgs].join(" "), ctx.envelope);
				if (preBoundaryErr) {
					return { content: [{ type: "text", text: `【TaskEnvelope 边界拦截】${preBoundaryErr}` }], details: { blocked: true } };
				}
				const turnErr = ctx.recordProbeTurn("cli_exec");
				if (turnErr) {
					return { content: [{ type: "text", text: turnErr }], details: { watchdogTripped: true } };
				}
				await ctx.waitPacingBounded();
				if (ctx.abortSignal.aborted) {
					throw new Error("Worker aborted");
				}
				const remainingS = Math.max(1, Math.floor((ctx.envelope.probeQuota.timeoutMs - (Date.now() - ctx.startedAt)) / 1000));
				const res = await executeStructuredCli({
					tool: params.tool,
					args: rawArgs,
					targetIp: params.targetIp,
					waitSeconds: Math.min(params.waitSeconds ?? 15, remainingS),
					timeoutSeconds: remainingS,
					cwd: ctx.cwd,
					pi: ctx.pi,
					signal: ctx.abortSignal,
					boundaryCheck: (_card, _finalArgs, displayCmd) => validateCommandBoundary(displayCmd, ctx.envelope),
					onExecStarted: (id) => ctx.onExecStarted(id),
					onExecFinished: (id) => ctx.onExecFinished(id),
				});
				return {
					content: [{ type: "text", text: res.text }],
					details: res.details,
				};
			},
		});

		const execProbeTool = defineTool({
			name: "exec_probe",
			label: "隔离探测命令行",
			description:
				"在当前 Worker 安全边界和限速控制内执行探测命令（自动应用读卡门禁、跳板路由注入、敏感词嗅探水合与大输出石碑归档）。",
			parameters: Type.Object({
				command: Type.String({ description: "要执行的命令行" }),
				shell: Type.Optional(Type.Union([Type.Literal("bash"), Type.Literal("powershell")])),
				waitSeconds: Type.Optional(Type.Number({ minimum: 1, maximum: 60 })),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const rawCmd = String(params.command ?? "").trim();
				if (!rawCmd) {
					return { content: [{ type: "text", text: "command 不能为空。" }], details: { blocked: true } };
				}

				const boundaryErr = validateCommandBoundary(rawCmd, ctx.envelope);
				if (boundaryErr) {
					return { content: [{ type: "text", text: `【TaskEnvelope 边界拦截】${boundaryErr}` }], details: { blocked: true } };
				}

				const turnErr = ctx.recordProbeTurn("exec_probe");
				if (turnErr) {
					return { content: [{ type: "text", text: turnErr }], details: { watchdogTripped: true } };
				}

				const shellType: "bash" | "powershell" =
					params.shell ?? (process.platform === "win32" ? "powershell" : "bash");

				const preCheck = await evaluateShellPreExecution({
					toolName: shellType,
					cmd: rawCmd,
					workerId: ctx.workerId,
				});
				if (preCheck.block) {
					return { content: [{ type: "text", text: preCheck.reason }], details: { blocked: true } };
				}

				await ctx.waitPacingBounded();
				if (ctx.abortSignal.aborted) {
					throw new Error("Worker aborted");
				}

				const remainingMs = Math.max(500, ctx.envelope.probeQuota.timeoutMs - (Date.now() - ctx.startedAt));
				const waitMs = Math.min((params.waitSeconds ?? 15) * 1000, remainingMs);
				let rawCompleteOutput = "";

				const execResult = await cancelRemainingAbortRace(
					globalExecutionManager.submitAndWait({
						command: preCheck.command,
						shellType,
						cwd: ctx.cwd,
						waitMs,
						hardTimeoutMs: remainingMs,
						signal: ctx.abortSignal,
						onStarted: (id) => ctx.onExecStarted(id),
						onComplete: (doneRec, rawText) => {
							rawCompleteOutput = rawText;
							ctx.onExecFinished(doneRec.executionId);
						},
					}),
					ctx.abortSignal,
				);

				const snap = execResult.snapshot;
				if (snap.status === "running") {
					ctx.onExecStarted(snap.executionId);
				}

				const timedOut = snap.status === "hard_timeout";
				const bodyOutput = rawCompleteOutput || snap.canonicalOutput || "";
				const execDurationMs = Math.max(0, (snap.endedAt ?? Date.now()) - snap.startedAt);
				const combinedText = [
					timedOut ? `[EXEC TIMEOUT after ${execDurationMs}ms]` : "",
					bodyOutput,
					snap.status === "running"
						? `[EXEC STILL RUNNING: executionId=${snap.executionId}]`
						: "",
				]
					.filter(Boolean)
					.join("\n");

				const isErr =
					timedOut ||
					snap.status === "failed" ||
					snap.status === "cancelled" ||
					(snap.exitCode !== null && snap.exitCode !== undefined && snap.exitCode !== 0);
				const finalized = finalizeShellOutput({
					toolName: "exec_probe",
					cmd: preCheck.command,
					text: combinedText || `(exitCode=${snap.exitCode ?? "unknown"})`,
					isError: isErr,
					pi: ctx.pi,
					cwd: ctx.cwd,
				});

				return {
					content: [{ type: "text", text: finalized.finalText }],
					details: {
						executionId: snap.executionId,
						exitCode: snap.exitCode,
						timedOut,
						status: snap.status,
					},
				};
			},
		});

		const verifyFindingTool = defineTool({
			name: "verify_finding",
			label: "主动 HTTP 差分实证探针",
			description: "向目标 URL 发送 True/False 对比探针（支持 Header/Body {{PAYLOAD}} 占位符与 SOCKS5 跳板透传），基于状态码/正文差分确认漏洞是否成立。",
			parameters: Type.Object({
				targetUrl: Type.String(),
				method: Type.Optional(
					Type.Union([
						Type.Literal("GET"),
						Type.Literal("POST"),
						Type.Literal("PUT"),
						Type.Literal("PATCH"),
						Type.Literal("DELETE"),
						Type.Literal("HEAD"),
					]),
				),
				vulnType: Type.Optional(Type.String()),
				truePayload: Type.String(),
				falsePayload: Type.Optional(Type.String()),
				headers: Type.Optional(Type.Record(Type.String(), Type.String())),
				bodyTemplate: Type.Optional(Type.String()),
				socksProxy: Type.Optional(Type.String()),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const urlErr = isUrlWithinAllowedHosts(params.targetUrl, ctx.envelope);
				if (urlErr) {
					return { content: [{ type: "text", text: `【TaskEnvelope 边界拦截】${urlErr}` }], details: { blocked: true } };
				}
				const turnErr = ctx.recordProbeTurn("verify_finding");
				if (turnErr) {
					return { content: [{ type: "text", text: turnErr }], details: { watchdogTripped: true } };
				}
				await ctx.waitPacingBounded();
				const verdict = await executeDifferentialProbe({
					targetUrl: params.targetUrl,
					method: (params.method as ProbeHttpMethod | undefined) ?? "GET",
					vulnType: (params.vulnType as any) ?? "generic",
					truePayload: params.truePayload,
					falsePayload: params.falsePayload,
					headers: params.headers,
					bodyTemplate: params.bodyTemplate,
					socksProxy: params.socksProxy,
				});
				const trueStatus = verdict.statusCode ?? 0;
				const isTimeout = verdict.diffSignature === "ProbeError" && /timeout|timed out|abort/i.test(verdict.summary);
				reportThrottlerSignal({
					statusCode: trueStatus,
					isWafBlock: Boolean(verdict.blockedByWaf),
					isTimeout,
					isError: verdict.diffSignature === "ProbeError" || Boolean(verdict.blockedByWaf) || trueStatus === 429,
				});
				recordTrace(
					{
						source: "worker",
						workerId: ctx.workerId,
						endpointId: ctx.envelope.endpointId,
						targetUrl: params.targetUrl,
						toolName: "verify_finding",
						kind: "probe_output",
						command: `${(params.method as string | undefined) ?? "GET"} ${params.targetUrl}`,
						content: `[verdict=${verdict.verdict} sig=${verdict.diffSignature}] ${verdict.summary}`,
					},
					ctx.cwd,
				);
				return {
					content: [{ type: "text", text: JSON.stringify(verdict, null, 2) }],
					details: verdict,
				};
			},
		});

		const mutatePayloadTool = defineTool({
			name: "mutate_payload",
			label: "自适应 WAF 绕过变异生成器",
			description: "遇 403/WAF 拦截时按 5 级编码/语法/协议维度生成绕过载荷（受 TaskEnvelope.probeQuota.maxMutations 配额约束）。",
			parameters: Type.Object({
				rawPayload: Type.String(),
				category: Type.Optional(
					Type.Union([
						Type.Literal("sqli"),
						Type.Literal("cmdi"),
						Type.Literal("path_traversal"),
						Type.Literal("auth_bypass"),
						Type.Literal("generic"),
					]),
				),
				maxLevel: Type.Optional(Type.Number({ minimum: 1, maximum: 5 })),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				if (!ctx.onMutateAttempt()) {
					return {
						content: [
							{
								type: "text",
								text: `已达本 Worker 信封变异配额上限 (${ctx.envelope.probeQuota.maxMutations} 次)。若持续受 WAF 阻断，请调用 worker_submit(outcome="bypassing") 申请 SmartTier 旗舰升档。`,
							},
						],
						details: { quotaExceeded: true },
					};
				}
				const list = generateMutations(
					params.rawPayload,
					(params.category as MutationCategory) ?? "generic",
					params.maxLevel ?? 5,
				);
				return {
					content: [{ type: "text", text: JSON.stringify(list, null, 2) }],
					details: { count: list.length },
				};
			},
		});

		const getArtifactTool = defineTool({
			name: "get_artifact",
			label: "石碑产物按行切片读取",
			description: "读取 exec_probe 下沉至 .pix/artifacts/ 的完整原始输出片段。",
			parameters: Type.Object({
				artifactPath: Type.String(),
				offset: Type.Optional(Type.Number({ minimum: 0 })),
				limit: Type.Optional(Type.Number({ minimum: 1, maximum: 200 })),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const slice = readArtifactSlice(params.artifactPath, params.offset ?? 0, Math.min(params.limit ?? 50, 200), ctx.cwd);
				return {
					content: [
						{
							type: "text",
							text: `文件: ${slice.filePath} (${slice.offset}~${slice.offset + slice.limit}/${slice.totalLines})\n\n${slice.content}`,
						},
					],
					details: slice,
				};
			},
		});

		const searchTracesTool = defineTool({
			name: "search_traces",
			label: "检索全集群 Worker 轨迹与产物",
			description: "在 .pix/traces/ 与 .pix/artifacts/ 中按关键词/正则跨文件检索历史探测过程日志、响应头与报错指纹（只读，不占探测轮次）。",
			parameters: Type.Object({
				query: Type.String({ description: "关键词或正则表达式" }),
				scope: Type.Optional(Type.Union([Type.Literal("all"), Type.Literal("workers"), Type.Literal("artifacts")])),
				workerId: Type.Optional(Type.String()),
				regex: Type.Optional(Type.Boolean()),
				limit: Type.Optional(Type.Number({ minimum: 1, maximum: 50 })),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const res = searchTraces({
					query: params.query,
					scope: params.scope,
					workerId: params.workerId,
					regex: params.regex,
					limit: params.limit,
					cwd: ctx.cwd,
				});
				const lines = [
					`search_traces("${res.query}", scope=${res.scope}) 扫描 ${res.filesScanned} 个文件，命中 ${res.totalMatches} 处：`,
					...res.hits.map(
						(h, i) =>
							`${i + 1}. [${h.sourceType}] ${h.file}:${h.lineNumber}${h.workerId ? ` (worker=${h.workerId})` : ""}\n   ${h.matchedLine}`,
					),
				];
				return { content: [{ type: "text", text: lines.join("\n") }], details: res };
			},
		});

		const getEndpointDetailTool = defineTool({
			name: "get_endpoint_detail",
			label: "按需读取端点完整证据详情",
			description: "按端点 ID 或 URL 从 .pix/evidence/ 按需加载完整 HTTP 请求/响应包与测试履历。",
			parameters: Type.Object({
				idOrUrl: Type.String(),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const detail = getEndpointDetail(params.idOrUrl, ctx.cwd);
				if (!detail) {
					return { content: [{ type: "text", text: `未找到端点「${params.idOrUrl}」的完整记录。` }], details: { found: false } };
				}
				return { content: [{ type: "text", text: JSON.stringify(detail, null, 2) }], details: { found: true, detail } };
			},
		});

		const workerSubmitTool = defineTool({
			name: "worker_submit",
			label: "Worker 强制终结提交工具",
			description:
				"提交当前端点的四态最终判定并立即释放 WorkerPool 槽位。confirmed 需原始请求/响应抓包；bypassing 需 attemptsCount>=2；rejected 需 >=3 条 probeHistory 与 falsificationSummary。",
			parameters: Type.Object({
				outcome: Type.Union([
					Type.Literal("confirmed"),
					Type.Literal("escalating"),
					Type.Literal("bypassing"),
					Type.Literal("rejected"),
				]),
				summary: Type.String(),
				vulnerabilityTitle: Type.Optional(Type.String()),
				evidenceRequest: Type.Optional(Type.String()),
				evidenceResponse: Type.Optional(Type.String()),
				footholdEvidence: Type.Optional(Type.String()),
				wafSignature: Type.Optional(Type.String()),
				blockReason: Type.Optional(Type.String()),
				attemptsCount: Type.Optional(Type.Number()),
				extractedAssets: Type.Optional(Type.Array(Type.String())),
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
					),
				),
				falsificationSummary: Type.Optional(Type.String()),
			}),
			executionMode: "sequential",
			execute: async (_id, params): Promise<AgentToolResult<any>> => {
				const payload: WorkerSubmitPayload = {
					workerId: ctx.workerId,
					taskEnvelopeId: ctx.envelope.id,
					endpointId: ctx.envelope.endpointId,
					outcome: params.outcome,
					summary: params.summary,
					vulnerabilityTitle: params.vulnerabilityTitle,
					evidenceRequest: params.evidenceRequest,
					evidenceResponse: params.evidenceResponse,
					footholdEvidence: params.footholdEvidence,
					wafSignature: params.wafSignature,
					blockReason: params.blockReason,
					attemptsCount: params.attemptsCount,
					extractedAssets: params.extractedAssets,
					probeHistory: params.probeHistory,
					falsificationSummary: params.falsificationSummary,
				};

				const receipt = handleWorkerSubmit(payload);
				if (!receipt.accepted) {
					return {
						content: [{ type: "text", text: receipt.message }],
						details: { accepted: false, receipt },
					};
				}

				const result = createWorkerResult({
					workerId: ctx.workerId,
					taskEnvelopeId: ctx.envelope.id,
					endpointId: envelopeIdOrUrl(ctx.envelope),
					status: params.outcome,
					action: params.summary,
					vulnerabilityTitle: params.vulnerabilityTitle,
					evidenceRequest: params.evidenceRequest,
					evidenceResponse: params.evidenceResponse,
					probeHistory: params.probeHistory,
					falsificationSummary: params.falsificationSummary,
					extractedAssets: params.extractedAssets,
					turnCount: ctx.getTurnCount(),
					elapsedMs: Date.now() - ctx.startedAt,
				});
				const reconciliation = reconcileWorkerResult(result);
				if (ctx.pi) persist(ctx.pi);
				emitMatrixUpdate("worker_submit");

				ctx.onSubmitted({ payload, receipt, result, reconciliation });

				return {
					content: [
						{
							type: "text",
							text: `✅ worker_submit 受理成功 (${params.outcome})：状态机已更新为 ${reconciliation.newStatus}，新增资产 ${reconciliation.newAssetsAdded} 条，槽位与看门狗已清理。`,
						},
					],
					details: { accepted: true, receipt, result, reconciliation },
				};
			},
		});

		return [
			toolboxTool,
			cliExecTool,
			execProbeTool,
			verifyFindingTool,
			mutatePayloadTool,
			getArtifactTool,
			searchTracesTool,
			getEndpointDetailTool,
			workerSubmitTool,
		];
	}
}

function envelopeIdOrUrl(envelope: TaskEnvelope): string {
	return envelope.endpointId || envelope.targetUrl;
}

export const globalSwarmRuntime = new SwarmRuntime();
