/**
 * tools/exec-tools.ts — 异步长任务工具族 (bg_exec / exec_status / exec_wait / exec_kill / exec_list)
 */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { globalExecutionManager, type ExecSnapshot } from "../execution-manager.ts";
import { convergeShellExecution } from "../hooks/tool-pipeline.ts";
import { executeStructuredCli } from "../cli-runner.ts";

function formatRunningView(snap: ExecSnapshot, includePartial = true): string {
	const lines = [
		`⏱️ [后台任务仍在运行] executionId: ${snap.executionId}`,
		`- 状态: ${snap.status} | Shell: ${snap.shellType} | PID: ${snap.pid ?? "未知"} | 已运行: ${(snap.elapsedMs / 1000).toFixed(1)}s`,
		`- 已采集输出: ${snap.totalOutputBytes} 字节`,
	];
	if (includePartial && snap.partialOutput.trim()) {
		lines.push("", "--- 实时尾部预览 (Partial Output) ---", snap.partialOutput.trim());
	}
	lines.push(
		"",
		`提示：本次等待达到窗口上限并非工具失败。你可以继续执行其他探测，或调用 exec_wait({ executionId: "${snap.executionId}" }) 继续等待 / exec_status 查看状态 / exec_kill 终止。`,
	);
	return lines.join("\n");
}

function formatCompletedView(snap: ExecSnapshot, hydrationNote = ""): string {
	const header = `[bg_exec 完成] executionId=${snap.executionId} | 状态=${snap.status} | exitCode=${snap.exitCode ?? "null"} | 耗时=${(snap.elapsedMs / 1000).toFixed(1)}s`;
	const body = snap.canonicalOutput ?? snap.partialOutput ?? "";
	return `${header}\n\n${body}${hydrationNote}`;
}

export function registerExecTools(pi: ExtensionAPI): void {
	const hydratedIds = new Set<string>();

	const ensureConverged = (snap: ExecSnapshot, rawOutput: string, cwdOverride?: string): string => {
		if (hydratedIds.has(snap.executionId)) return "";
		hydratedIds.add(snap.executionId);
		const isErr =
			snap.status === "hard_timeout" ||
			snap.status === "failed" ||
			snap.status === "cancelled" ||
			(snap.exitCode !== null && snap.exitCode !== undefined && snap.exitCode !== 0);
		const res = convergeShellExecution({
			toolName: "bg_exec",
			cmd: snap.command,
			text: rawOutput || snap.canonicalOutput || "",
			isError: isErr,
			pi,
			cwd: cwdOverride ?? snap.cwd,
			artifactPath: snap.artifactPath,
		});
		return res.extraNotes.length > 0 ? `\n\n${res.extraNotes.join("\n")}` : "";
	};

	pi.registerTool({
		name: "cli_exec",
		label: "结构化纯 CLI 工具执行",
		description:
			"结构化直接调用已纳管纯 CLI 渗透武器（内置工具与外部网关挂载工具，如 httpx/nuclei/fscan/sqlmap/veo/afrog/certipy/nxc/radare2/tshark 等）。" +
			"自动选择解释器（py310/py312/.venv/java8/java21）、自动注入跳板代理与 DLL PATH、隔离工作目录、自动补全 --batch 并处理 UTF-8/GBK 解码，无需先读卡也无需手拼 Shell 字符串。",
		parameters: Type.Object({
			tool: Type.String({ description: "工具 ID、名称或别名（如 httpx, sqlmap, fscan, veo, nuclei）" }),
			args: Type.Optional(Type.Array(Type.String(), { description: "结构化参数数组（直传 argv，严禁拼整行 Shell）" })),
			targetIp: Type.Optional(Type.String({ description: "可选目标 IP（用于精准匹配跳板路由）" })),
			waitSeconds: Type.Optional(Type.Number({ description: "本轮同步等待上限（秒，默认 25，范围 0~120）" })),
			timeoutSeconds: Type.Optional(Type.Number({ description: "后台硬超时上限（秒，默认 600，范围 1~3600）" })),
		}),
		async execute(_toolCallId, params, signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const res = await executeStructuredCli({
				tool: params.tool,
				args: params.args ?? [],
				targetIp: params.targetIp,
				waitSeconds: params.waitSeconds,
				timeoutSeconds: params.timeoutSeconds,
				cwd: ctx?.cwd,
				pi,
				signal,
			});
			return {
				content: [{ type: "text", text: res.text }],
				details: res.details,
			};
		},
	});

	pi.registerTool({
		name: "bg_exec",
		label: "异步有界等待命令执行",
		description:
			"执行可能耗时较长的 CLI 命令（如 nmap 全端口、OneForAll、sqlmap、dirsearch、nuclei 等）。" +
			"会先同步等待 waitSeconds（默认 25s）：若在窗口内结束则直接返回结果并自动水合超图；若超时仍在运行则返回 executionId，任务在后台继续执行不阻塞主流程。",
		parameters: Type.Object({
			command: Type.String({ description: "要执行的完整 CLI 命令" }),
			shell: Type.Optional(Type.Union([Type.Literal("powershell"), Type.Literal("bash")], { description: "指定 Shell（Windows 默认 powershell）" })),
			waitSeconds: Type.Optional(Type.Number({ description: "本轮同步等待上限（秒，默认 25，范围 0~120）" })),
			hardTimeoutSeconds: Type.Optional(Type.Number({ description: "后台任务硬超时上限（秒，默认 600，范围 1~3600）" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			let asyncNote = "";
			const res = await globalExecutionManager.submitAndWait({
				command: params.command,
				shellType: params.shell,
				cwd: ctx?.cwd,
				waitMs: params.waitSeconds !== undefined ? Math.round(params.waitSeconds * 1000) : undefined,
				hardTimeoutMs: params.hardTimeoutSeconds !== undefined ? Math.round(params.hardTimeoutSeconds * 1000) : undefined,
				onComplete: (snap, rawOutput) => {
					asyncNote = ensureConverged(snap, rawOutput, ctx?.cwd);
				},
			});

			if (res.completed) {
				const ok = res.snapshot.status === "completed";
				return {
					content: [{ type: "text", text: formatCompletedView(res.snapshot, asyncNote) }],
					details: { ...res.snapshot, ok },
				};
			}

			return {
				content: [{ type: "text", text: formatRunningView(res.snapshot, true) }],
				details: { ...res.snapshot, timedOutWaiting: true },
			};
		},
	});

	pi.registerTool({
		name: "exec_status",
		exposure: "deferred",
		label: "查询后台任务状态",
		description: "非阻塞查询指定 executionId 的当前运行状态、已耗时及实时尾部输出预览；若已完成则返回规范化结果。",
		parameters: Type.Object({
			executionId: Type.String({ description: "bg_exec 返回的 executionId" }),
			includePartialOutput: Type.Optional(Type.Boolean({ description: "是否包含尾部预览，默认 true" })),
			partialOutputMaxBytes: Type.Optional(Type.Integer({ description: "尾部预览最大字节数，默认 4096，最大 65536" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const snap = globalExecutionManager.getExecution(params.executionId, params.partialOutputMaxBytes ?? 4096);
			if (!snap) {
				return {
					content: [{ type: "text", text: `未找到后台任务: ${params.executionId}` }],
					details: { found: false },
				};
			}
			if (snap.status === "running" || snap.status === "queued") {
				return {
					content: [{ type: "text", text: formatRunningView(snap, params.includePartialOutput !== false) }],
					details: { ...snap, found: true },
				};
			}
			const raw = globalExecutionManager.getRawOutput(params.executionId) ?? snap.canonicalOutput ?? "";
			const note = ensureConverged(snap, raw, ctx?.cwd);
			return {
				content: [{ type: "text", text: formatCompletedView(snap, note) }],
				details: { ...snap, found: true },
			};
		},
	});

	pi.registerTool({
		name: "exec_wait",
		label: "继续等待后台任务",
		description: "对仍在运行的 executionId 继续等待指定秒数（默认 25s）；若仍未完成仍返回最新尾部输出而不报错。",
		parameters: Type.Object({
			executionId: Type.String({ description: "bg_exec 返回的 executionId" }),
			waitSeconds: Type.Optional(Type.Number({ description: "本轮等待秒数（默认 25，范围 1~120）" })),
			includePartialOutput: Type.Optional(Type.Boolean({ description: "是否包含尾部预览，默认 true" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const waitMs = params.waitSeconds !== undefined ? Math.round(params.waitSeconds * 1000) : undefined;
			const res = await globalExecutionManager.waitExecution(params.executionId, waitMs);
			if (!res) {
				return {
					content: [{ type: "text", text: `未找到后台任务: ${params.executionId}` }],
					details: { found: false },
				};
			}
			if (res.completed) {
				const raw = globalExecutionManager.getRawOutput(params.executionId) ?? res.snapshot.canonicalOutput ?? "";
				const note = ensureConverged(res.snapshot, raw, ctx?.cwd);
				return {
					content: [{ type: "text", text: formatCompletedView(res.snapshot, note) }],
					details: { ...res.snapshot, found: true },
				};
			}
			return {
				content: [{ type: "text", text: formatRunningView(res.snapshot, params.includePartialOutput !== false) }],
				details: { ...res.snapshot, found: true, timedOutWaiting: true },
			};
		},
	});

	pi.registerTool({
		name: "exec_kill",
		exposure: "deferred",
		label: "终止后台任务进程树",
		description: "强制终止指定 executionId 及其全部子进程树，防止挂死或多余流量。",
		parameters: Type.Object({
			executionId: Type.String({ description: "要终止的 executionId" }),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const snap = await globalExecutionManager.cancelExecution(params.executionId, "用户/Agent 主动调用 exec_kill 终止");
			if (!snap) {
				return {
					content: [{ type: "text", text: `未找到后台任务: ${params.executionId}` }],
					details: { found: false },
				};
			}
			return {
				content: [
					{
						type: "text",
						text: `[exec_kill 已执行] executionId=${snap.executionId} | 终态=${snap.status} | 进程树清理校验=${snap.cleanupVerified ? "已确认清除" : "需复核"}`,
					},
				],
				details: { ...snap, found: true },
			};
		},
	});

	pi.registerTool({
		name: "exec_list",
		exposure: "deferred",
		label: "列出近期后台任务",
		description: "查看当前会话中正在运行及近期完成的异步执行任务清单。",
		parameters: Type.Object({
			limit: Type.Optional(Type.Integer({ description: "返回条数上限，默认 20" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const items = globalExecutionManager.listExecutions(params.limit ?? 20);
			if (items.length === 0) {
				return { content: [{ type: "text", text: "当前会话暂无后台执行任务记录。" }], details: { count: 0 } };
			}
			const lines = items.map(
				(s) =>
					`- ${s.executionId} [${s.status}] (${(s.elapsedMs / 1000).toFixed(1)}s, ${s.totalOutputBytes}B) :: ${s.command.slice(0, 80)}`,
			);
			return {
				content: [{ type: "text", text: `【后台任务清单 (${items.length})】\n${lines.join("\n")}` }],
				details: { count: items.length, items },
			};
		},
	});
}
