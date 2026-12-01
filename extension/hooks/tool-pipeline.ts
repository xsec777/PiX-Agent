/**
 * hooks/tool-pipeline.ts — 工具调用控制面管线（隧道拦截、危险命令、读卡门禁、超时、跳板注参、流控、水合与归档）
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { persist } from "../state.ts";
import { currentDelayMs, sleep } from "../pacing.ts";
import { detectDangerous } from "../guard.ts";
import { detectTunnelCommand } from "../tunnel-gate.ts";
import { checkCardGate, ensureTimeout } from "../gate.ts";
import { countExternalAction, noteLedger, noteResult } from "../sensor.ts";
import { mirrorPentrackCall } from "../mirror.ts";
import { wrapCommandWithPivot } from "../pivot-router.ts";
import { sniffAndHydrate } from "../sniffer.ts";
import { saveArtifact } from "../artifacts.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";
import { globalAdaptiveThrottler } from "../throttler.ts";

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
]);

/** 本地文件类工具：不碰目标，不占节奏（动静结合的"静"不睡） */
export const LOCAL_FILE_TOOLS = new Set(["read", "write", "edit", "grep", "find", "ls"]);

export function registerToolPipelineHooks(pi: ExtensionAPI): void {
	pi.on("tool_execution_start", async (event, ctx) => {
		if (STATE_TOOL_NAMES.has(event.toolName)) return;
		if (LOCAL_FILE_TOOLS.has(event.toolName)) return;
		countExternalAction();
		const delay = currentDelayMs();
		if (delay > 0) {
			await sleep(delay, ctx?.signal);
		}
	});

	pi.on("tool_call", async (event, ctx) => {
		const isShell = event.toolName === "bash" || event.toolName === "powershell";
		if (!isShell) return;
		const cmd = String((event.input as { command?: unknown } | undefined)?.command ?? "");
		if (!cmd) return;

		const tunnelTool = detectTunnelCommand(cmd);
		if (tunnelTool) {
			return { block: true, reason: `【PiX 平台管控·非目标防御】已拦截隧道命令（${tunnelTool}）。` };
		}

		// ① 本机危险命令（环境防护）
		const hit = detectDangerous(event.toolName, cmd);
		if (hit) {
			const reason = `【PiX 平台管控·非目标防御】检测到本机危险命令「${hit}」，已拦截：${cmd}`;
			if (!ctx.hasUI) return { block: true, reason };
			const ok = await ctx.ui.confirm("危险命令", `检测到本机危险命令「${hit}」：\n${cmd}\n是否执行？`);
			if (!ok) return { block: true, reason: `${reason}（用户拒绝）` };
		}

		// ② 读卡门禁
		const gateHit = checkCardGate(event.toolName, cmd);
		if (gateHit && !hit) {
			return {
				block: true,
				reason:
					`【PiX 平台管控·非目标防御】命令涉及工具「${gateHit.name}」，但本会话未读工具卡。` +
					`先执行 toolbox({action:'howto', tool:'${gateHit.name}'}) 读卡（唯一姿势/硬约束/随包路径），再按卡拼命令。` +
					`原命令：${cmd}`,
			};
		}

		// ③ 默认超时注入
		ensureTimeout(event.toolName, event.input as Record<string, unknown>);

		// ④ 跳板透明路由注入
		const shellType = event.toolName === "powershell" ? "powershell" : "bash";
		const pivotWrapped = wrapCommandWithPivot(cmd, undefined, shellType);
		if (pivotWrapped.viaPivot && pivotWrapped.command !== cmd) {
			(event.input as Record<string, unknown>).command = pivotWrapped.command;
		}

		// ⑤ pentrack 落库 → 画板镜像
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
		const { timeout, blockType } = noteResult(event.isError, text);

		if (event.toolName === "bash" || event.toolName === "powershell") {
			if (blockType === "rate_limit") {
				globalAdaptiveThrottler.recordFeedback({ statusCode: 429 });
				emitMatrixUpdate("throttler_429");
			} else if (blockType === "waf") {
				globalAdaptiveThrottler.recordFeedback({ statusCode: 403, isWafBlock: true });
				emitMatrixUpdate("throttler_waf");
			} else if (timeout) {
				globalAdaptiveThrottler.recordFeedback({ statusCode: 0, isTimeout: true });
				emitMatrixUpdate("throttler_timeout");
			} else if (!event.isError && !blockType) {
				globalAdaptiveThrottler.recordFeedback({ statusCode: 200 });
			}
		}

		if (timeout) {
			(event.content as Array<{ type: string; text?: string }>).push({
				type: "text",
				text: "【PiX】命令超时被熔断：结果未知≠失败——先核实副作用（是否已打到目标/是否留下进程/文件），未核实前禁止原样重发同一命令。",
			});
		}

		if (event.toolName === "bash" || event.toolName === "powershell") {
			const cmd = String((event.input as { command?: unknown } | undefined)?.command ?? "");
			const summary = sniffAndHydrate(cmd, text);
			if (
				summary.hosts > 0 ||
				summary.credentials > 0 ||
				summary.endpoints > 0 ||
				summary.compromisedHosts > 0
			) {
				noteLedger();
				persist(pi);
				emitMatrixUpdate("sniffer_autohydrate");
				const notes: string[] = [];
				if (summary.hosts > 0) notes.push(`主机 ${summary.hosts} 台 (开放服务 ${summary.services} 个)`);
				if (summary.credentials > 0) notes.push(`凭据 ${summary.credentials} 项`);
				if (summary.endpoints > 0) notes.push(`接口端点 ${summary.endpoints} 个`);
				if (summary.compromisedHosts > 0) notes.push(`⚡ PWNED 主机 ${summary.compromisedHosts} 台`);
				(event.content as Array<{ type: string; text?: string }>).push({
					type: "text",
					text: `【PiX 超图机制自动水合】底层已自动提取并入账超图：${notes.join("、")}。`,
				});
			}

			const art = saveArtifact(event.toolName, cmd, text);
			if (art.isSaved) {
				event.content = [{ type: "text", text: art.summaryText }];
			}
		}
	});
}
