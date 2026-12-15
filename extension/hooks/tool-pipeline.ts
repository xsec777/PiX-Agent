/**
 * hooks/tool-pipeline.ts — 工具调用控制面管线（节奏、看门狗、防锁号、读卡门禁、跳板注参、水合与石碑归档）
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { persist } from "../state.ts";
import { currentDelayMs, sleep } from "../pacing.ts";
import { detectDangerous } from "../guard.ts";
import { detectTunnelCommand } from "../tunnel-gate.ts";
import { ensureTimeout } from "../gate.ts";
import { countExternalAction, noteLedger, noteResult } from "../sensor.ts";
import { mirrorPentrackCall } from "../mirror.ts";
import { wrapCommandWithPivot } from "../pivot-router.ts";
import { sniffAndHydrate } from "../sniffer.ts";
import { saveArtifact } from "../artifacts.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";
import { globalWorkerPool } from "../worker-pool.ts";
import { globalWatchdogCeiling } from "../watchdog.ts";
import { globalAdaptiveThrottler } from "../throttler.ts";
import { globalADSafetyGate } from "../ad-safety.ts";
import { abortWorkerExecution, getCurrentWorkerContext } from "../worker-context.ts";
import { recordTrace } from "../trace-store.ts";

/** 状态簿记工具集合：不占节奏、不进护栏 */
export const STATE_TOOL_NAMES = new Set([
	"record_fact",
	"record_capability",
	"record_failure",
	"get_state",
	"get_task",
	"export_map",
	"update_node",
	"toolbox",
	"record_host",
	"record_pivot",
	"record_cred",
	"record_endpoint",
	"update_endpoint",
	"consult_tactics",
	"pivot_exec",
	"export_facts",
	"get_artifact",
	"get_endpoint_detail",
	"inherit_assets",
	"search_traces",
	"manage_plan",
	"import_api_recon",
	"worker_submit",
	"spawn_worker",
	"dispatch_workers",
	"exec_status",
	"exec_wait",
	"exec_kill",
	"exec_list",
]);

/** 本地文件类工具：不碰目标，不占节奏（动静结合的"静"不睡） */
export const LOCAL_FILE_TOOLS = new Set(["read", "write", "edit", "grep", "find", "ls"]);

export function resolveActiveWorkerId(input: unknown): string | undefined {
	// 1. 优先返回显式 AsyncLocalStorage 隔离上下文（多 Worker 并发绝对不串台）
	const scoped = getCurrentWorkerContext();
	if (scoped?.workerId) return scoped.workerId;

	// 2. 兼容非隔离单进程/历史回归路径
	const activeSlots = globalWorkerPool.getActiveSlots().filter((s) => Boolean(s.workerId));
	if (activeSlots.length === 0) return undefined;
	const rec = input as { workerId?: unknown; command?: unknown } | undefined;
	const explicitId = typeof rec?.workerId === "string" ? rec.workerId : "";
	if (explicitId && activeSlots.some((s) => s.workerId === explicitId)) {
		return explicitId;
	}
	if (activeSlots.length === 1) {
		return activeSlots[0].workerId!;
	}
	const cmd = typeof rec?.command === "string" ? rec.command : "";
	if (cmd) {
		const matched = activeSlots.find((s) => s.targetHost && cmd.includes(s.targetHost));
		if (matched?.workerId) return matched.workerId;
	}
	// 多 Worker 并发且命令未显式归属时，仅归因到最近分派的单个槽位，避免所有 Worker 轮次被连带加倍
	return activeSlots[activeSlots.length - 1].workerId!;
}

export interface ShellPreCheckOptions {
	toolName: "bash" | "powershell";
	cmd: string;
	workerId?: string;
	confirmDangerous?: (hit: string, cmd: string) => Promise<boolean>;
}

export type ShellPreCheckResult =
	| { block: true; reason: string }
	| { block: false; command: string };

/**
 * 执行 Shell 命令前置控制面检查（按单 Worker 精确看门狗隔离 + AD 防锁号 + 危险命令 + 读卡门禁 + 跳板路由注入）
 */
export async function evaluateShellPreExecution(options: ShellPreCheckOptions): Promise<ShellPreCheckResult> {
	const { toolName: gateToolName, cmd, workerId } = options;

	const tunnelTool = detectTunnelCommand(cmd);
	if (tunnelTool) {
		return { block: true, reason: `【PiX 平台管控·非目标防御】已拦截隧道命令（${tunnelTool}）。` };
	}

	// 0. 单 Worker 精准看门狗熔断拦截（不再连坐同池健康 Worker）
	const targetWorkerId = workerId ?? resolveActiveWorkerId({ command: cmd });
	if (targetWorkerId) {
		const entry = globalWatchdogCeiling.getEntry(targetWorkerId);
		if (entry && entry.status === "active") {
			const check = globalWatchdogCeiling.check(targetWorkerId);
			if (check.tripped) {
				abortWorkerExecution(targetWorkerId, check.reason ?? "Watchdog tripped");
				return {
					block: true,
					reason: `【PiX 平台管控·非目标防御】${check.reason}。请立即调用 worker_submit(workerId="${targetWorkerId}") 收口释放槽位。`,
				};
			}
		} else if (entry && (entry.status === "tripped_turns" || entry.status === "tripped_timeout")) {
			abortWorkerExecution(targetWorkerId, `Watchdog ${entry.status}`);
			return {
				block: true,
				reason: `【PiX 平台管控·非目标防御】Worker ${targetWorkerId} 已触发看门狗熔断（${entry.status}），请先调用 worker_submit 收口释放槽位。`,
			};
		}
	}

	// 0.5 域凭据喷洒防锁号门禁 (ADR 0009)
	if (/\b(?:nxc|netexec|kerbrute)\b/i.test(cmd) && /\s(?:-p|-H|--password)\s/i.test(cmd)) {
		const uMatch = cmd.match(/\s(?:-u|--user)\s+["']?([^\s"']+)["']?/i);
		const dMatch = cmd.match(/\s(?:-d|--domain)\s+["']?([^\s"']+)["']?/i);
		if (uMatch) {
			const rawUser = uMatch[1];
			const slashParts = rawUser.split("\\");
			const domain = dMatch?.[1] || (slashParts.length === 2 ? slashParts[0] : "");
			const user = slashParts.length === 2 ? slashParts[1] : rawUser;
			if (domain && user && !user.endsWith(".txt")) {
				const adCheck = globalADSafetyGate.canAttempt(domain, user);
				if (!adCheck.allowed) {
					return { block: true, reason: `【PiX 平台管控·非目标防御】${adCheck.reason}` };
				}
				globalADSafetyGate.recordAttempt(domain, user);
			}
		}
	}

	// ① 本机危险命令（环境防护）
	const hit = detectDangerous(gateToolName, cmd);
	if (hit) {
		const reason = `【PiX 平台管控·非目标防御】检测到本机危险命令「${hit}」，已拦截：${cmd}`;
		if (!options.confirmDangerous) return { block: true, reason };
		const ok = await options.confirmDangerous(hit, cmd);
		if (!ok) return { block: true, reason: `${reason}（用户拒绝）` };
	}

	// ② 读卡硬门禁已废止：优先鼓励结构化 cli_exec，bash/powershell 仅受护栏与跳板路由管控，不再阻断

	// ③ 跳板透明路由注入
	const pivotWrapped = wrapCommandWithPivot(cmd, undefined, gateToolName);
	return {
		block: false,
		command: pivotWrapped.viaPivot && pivotWrapped.command !== cmd ? pivotWrapped.command : cmd,
	};
}

/** 根据传感器分类/状态码统一反馈至 AdaptiveThrottler */
export function reportThrottlerSignal(params: {
	blockType?: string | null;
	statusCode?: number;
	isWafBlock?: boolean;
	isTimeout?: boolean;
	isError?: boolean;
}): void {
	if (params.blockType === "rate_limit" || params.statusCode === 429) {
		globalAdaptiveThrottler.recordFeedback({ statusCode: 429 });
		emitMatrixUpdate("throttler_429");
	} else if (params.blockType === "waf" || params.isWafBlock || params.statusCode === 403) {
		globalAdaptiveThrottler.recordFeedback({ statusCode: 403, isWafBlock: true });
		emitMatrixUpdate("throttler_waf");
	} else if (params.isTimeout) {
		globalAdaptiveThrottler.recordFeedback({ statusCode: 0, isTimeout: true });
		emitMatrixUpdate("throttler_timeout");
	} else if (!params.isError && !params.blockType) {
		globalAdaptiveThrottler.recordFeedback({ statusCode: params.statusCode ?? 200 });
	}
}

/** 统一执行信号感知、限流反馈、超图水合与执行轨迹落盘（供直连与后台命令复用） */
export function convergeShellExecution(options: {
	toolName: "bash" | "powershell" | "bg_exec" | "exec_probe";
	cmd: string;
	text: string;
	isError: boolean;
	pi?: ExtensionAPI;
	cwd?: string;
	artifactPath?: string;
}): {
	timeout: boolean;
	blockType: string | null;
	extraNotes: string[];
	targetCwd: string;
} {
	const { toolName, cmd, text, isError, pi, cwd, artifactPath } = options;
	const { timeout, blockType } = noteResult(isError, text);
	reportThrottlerSignal({ blockType, isTimeout: timeout, isError });

	const extraNotes: string[] = [];
	if (timeout) {
		extraNotes.push(
			"【PiX】命令超时被熔断：结果未知≠失败——先核实副作用（是否已打到目标/是否留下进程/文件），未核实前禁止原样重发同一命令。",
		);
	}

	const summary = sniffAndHydrate(cmd, text);
	if (
		summary.hosts > 0 ||
		summary.credentials > 0 ||
		summary.endpoints > 0 ||
		summary.compromisedHosts > 0
	) {
		noteLedger();
		if (pi) persist(pi);
		emitMatrixUpdate("sniffer_autohydrate");
		const notes: string[] = [];
		if (summary.hosts > 0) notes.push(`主机 ${summary.hosts} 台 (开放服务 ${summary.services} 个)`);
		if (summary.credentials > 0) notes.push(`凭据 ${summary.credentials} 项`);
		if (summary.endpoints > 0) notes.push(`接口端点 ${summary.endpoints} 个`);
		if (summary.compromisedHosts > 0) notes.push(`⚡ PWNED 主机 ${summary.compromisedHosts} 台`);
		extraNotes.push(`【PiX 超图机制自动水合】底层已自动提取并入账超图：${notes.join("、")}。`);
	}

	const scoped = getCurrentWorkerContext();
	const targetCwd = cwd ?? scoped?.cwd ?? process.cwd();
	recordTrace(
		{
			source: scoped ? "worker" : "planner",
			workerId: scoped?.workerId ?? "planner_shell",
			endpointId: scoped?.endpointId,
			targetUrl: scoped?.targetHost,
			toolName,
			kind: "probe_output",
			command: cmd,
			artifactPath: artifactPath || undefined,
			content: text,
		},
		targetCwd,
	);
	return { timeout, blockType, extraNotes, targetCwd };
}

/**
 * 统一完成 Shell 工具后置收敛：自适应限流反馈 + 超时提醒 + 自动嗅探水合 + 石碑产物落盘
 */
export function finalizeShellOutput(options: {
	toolName: "bash" | "powershell" | "bg_exec" | "exec_probe";
	cmd: string;
	text: string;
	isError: boolean;
	pi?: ExtensionAPI;
	cwd?: string;
}): {
	timeout: boolean;
	blockType: string | null;
	extraNotes: string[];
	artifact: ReturnType<typeof saveArtifact>;
	finalText: string;
} {
	const { toolName, cmd, text, isError, pi, cwd } = options;
	const targetCwd = cwd ?? getCurrentWorkerContext()?.cwd ?? process.cwd();
	const art = saveArtifact(toolName, cmd, text, targetCwd);
	const converged = convergeShellExecution({
		toolName,
		cmd,
		text,
		isError,
		pi,
		cwd: targetCwd,
		artifactPath: art.isSaved ? art.artifactPath : undefined,
	});
	const finalText = art.isSaved
		? [art.summaryText, ...converged.extraNotes].filter(Boolean).join("\n")
		: [text, ...converged.extraNotes].filter(Boolean).join("\n");

	return {
		timeout: converged.timeout,
		blockType: converged.blockType,
		extraNotes: converged.extraNotes,
		artifact: art,
		finalText,
	};
}

export function registerToolPipelineHooks(pi: ExtensionAPI): void {
	pi.on("tool_execution_start", async (event, ctx) => {
		if (STATE_TOOL_NAMES.has(event.toolName)) return;
		if (LOCAL_FILE_TOOLS.has(event.toolName)) return;
		countExternalAction();
		const targetWorkerId = resolveActiveWorkerId(event.args);
		if (targetWorkerId && globalWatchdogCeiling.getEntry(targetWorkerId)?.status === "active") {
			const wd = globalWatchdogCeiling.recordTurn(targetWorkerId);
			globalWorkerPool.updateSlot(targetWorkerId, {
				turnCount: wd.turnCount,
				currentAction: `执行 ${event.toolName}`,
			});
		}
		const delay = currentDelayMs();
		if (delay > 0) {
			await sleep(delay, ctx?.signal);
		}
	});

	pi.on("tool_call", async (event, ctx) => {
		const isDirectShell = event.toolName === "bash" || event.toolName === "powershell";
		const isAsyncShell = event.toolName === "bg_exec";
		if (!isDirectShell && !isAsyncShell) return;
		const cmd = String((event.input as { command?: unknown } | undefined)?.command ?? "");
		if (!cmd) return;
		const gateToolName: "bash" | "powershell" =
			event.toolName === "bg_exec"
				? ((event.input as { shell?: unknown } | undefined)?.shell === "bash"
						? "bash"
						: process.platform === "win32"
							? "powershell"
							: "bash")
				: (event.toolName as "bash" | "powershell");

		const preCheck = await evaluateShellPreExecution({
			toolName: gateToolName,
			cmd,
			confirmDangerous: ctx.hasUI
				? async (hit, targetCmd) =>
						await ctx.ui.confirm("危险命令", `检测到本机危险命令「${hit}」：\n${targetCmd}\n是否执行？`)
				: undefined,
		});
		if (preCheck.block) {
			return { block: true, reason: preCheck.reason };
		}

		// ④ 默认超时注入（仅直连 bash/powershell，bg_exec 自带 hardTimeoutSeconds）
		if (isDirectShell) {
			ensureTimeout(event.toolName, event.input as Record<string, unknown>);
		}

		// ⑤ 跳板透明路由回写
		if (preCheck.command !== cmd) {
			(event.input as Record<string, unknown>).command = preCheck.command;
		}

		// ⑥ pentrack 落库 → 画板镜像
		mirrorPentrackCall(pi, event.toolName, event.input as Record<string, unknown>);
	});

	pi.on("tool_result", async (event) => {
		if (event.toolName.startsWith("record_") || event.toolName === "update_node") {
			noteLedger();
			return;
		}
		if (STATE_TOOL_NAMES.has(event.toolName)) {
			return;
		}
		if (event.toolName.startsWith("mcp__pentrack__")) {
			noteLedger();
			return;
		}

		const text =
			event.content
				.map((c) => (c.type === "text" ? c.text : ""))
				.join("\n") + (event.isError ? " (error)" : "");

		if (event.toolName === "bash" || event.toolName === "powershell") {
			const cmd = String((event.input as { command?: unknown } | undefined)?.command ?? "");
			const res = finalizeShellOutput({
				toolName: event.toolName,
				cmd,
				text,
				isError: event.isError,
				pi,
			});
			for (const note of res.extraNotes) {
				(event.content as Array<{ type: string; text?: string }>).push({
					type: "text",
					text: note,
				});
			}
			if (res.artifact.isSaved) {
				event.content = [{ type: "text", text: res.finalText }];
			}
		} else if (event.toolName !== "bg_exec" && event.toolName !== "cli_exec") {
			const { timeout } = noteResult(event.isError, text);
			if (timeout) {
				(event.content as Array<{ type: string; text?: string }>).push({
					type: "text",
					text: "【PiX】命令超时被熔断：结果未知≠失败——先核实副作用（是否已打到目标/是否留下进程/文件），未核实前禁止原样重发同一命令。",
				});
			}
		}
	});
}
