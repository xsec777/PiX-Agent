/**
 * cli-runner.ts — PiX 结构化纯 CLI 执行器（供 Planner cli_exec 与 Swarm Worker cli_exec 共用）
 *
 * 核心能力：
 * 1. 按工具卡/外部注册表自动选择解释器 (direct / py310 / onefox_py312 / tool_venv / java8_jar / java8_cp / java21_jar)；
 * 2. 以 shell=false 参数数组直启（Zero PowerShell/Bash 引号拼串陷阱）；
 * 3. 自动注入强制非交互参数（如 sqlmap --batch）、隔离工作目录 (防 Rscan 污染)、extraPath DLL 挂载、
 *    跳板感知代理注入（单跳原生参数优先，多跳自动切换修复后的 proxychains_win32_x64.exe）；
 * 4. 全量接入 ExecutionManager (GBK/UTF-8 解码 + 进程树清理 + 合法退出码) 与 convergeShellExecution (超图水合 + 石碑落盘 + 轨迹)。
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { checkADSafetyInvocation, globalADSafetyGate } from "./ad-safety.ts";
import { globalExecutionManager } from "./execution-manager.ts";
import { detectDangerous, extractTargetCandidates, validateCliGuardrails } from "./guard.ts";
import { convergeShellExecution } from "./hooks/tool-pipeline.ts";
import { ensureMultiHopProxychainsConfig, ensureProxychainsConfig, resolveProxychainsExecutable } from "./pivot-router.ts";
import { findRouteForTarget, getAllSessions, type PivotSessionNode } from "./state.ts";
import { PY310, TOOLS_ROOT, type ToolCard } from "./toolbox-data.ts";
import { availability, loadRegistry } from "./toolbox.ts";

export interface StructuredCliRequest {
	tool: string;
	args?: string[];
	targetIp?: string;
	waitSeconds?: number;
	timeoutSeconds?: number;
	cwd?: string;
	pi?: ExtensionAPI;
	signal?: AbortSignal;
	boundaryCheck?: (toolCard: ToolCard, finalArgs: string[], displayCmd: string) => string | undefined;
	onExecStarted?: (executionId: string) => void;
	onExecFinished?: (executionId: string) => void;
}

export interface StructuredCliResult {
	ok: boolean;
	blocked?: boolean;
	completed: boolean;
	executionId?: string;
	exitCode?: number | null;
	status?: string;
	text: string;
	details: Record<string, unknown>;
}

function findCard(toolQuery: string): ToolCard | undefined {
	const needle = toolQuery.trim().toLowerCase();
	const cards = loadRegistry();
	return (
		cards.find((c) => (c.id ?? c.name).toLowerCase() === needle) ??
		cards.find((c) => c.name.toLowerCase() === needle) ??
		cards.find((c) => c.aliases.some((a) => a.toLowerCase() === needle))
	);
}

function resolvePivotRoute(explicitTargetIp: string | undefined, args: string[]): PivotSessionNode | null {
	if (explicitTargetIp) {
		return findRouteForTarget(explicitTargetIp);
	}
	const extracted = extractTargetCandidates(args, { includeLoopback: false });
	for (const candidate of [...extracted.ips, ...extracted.hosts]) {
		const hit = findRouteForTarget(candidate);
		if (hit) return hit;
	}
	return null;
}

function applyNativeProxyArg(
	card: ToolCard,
	args: string[],
	proxyUrl: string,
	port: number,
): { handled: boolean; envPatch?: Record<string, string> } {
	const key = (card.id ?? card.name).toLowerCase();
	const hasFlag = (flags: string[]) => args.some((a) => flags.includes(a.split("=")[0].toLowerCase()));

	if (key === "fscan") {
		if (!hasFlag(["-socks5", "-proxy"])) args.push("-socks5", `127.0.0.1:${port}`);
		return { handled: true };
	}
	if (key === "netexec" || key === "nxc" || key === "sqlmap" || key === "dirsearch" || key === "dirsearch_py") {
		if (!hasFlag(["--proxy"])) args.push("--proxy", proxyUrl);
		return { handled: true };
	}
	if (key === "nuclei" || key === "katana" || key === "afrog" || key === "subfinder") {
		if (!hasFlag(["-proxy", "-p"])) args.push("-proxy", proxyUrl);
		return { handled: true };
	}
	if (key === "httpx") {
		if (!hasFlag(["-http-proxy", "-proxy"])) args.push("-http-proxy", proxyUrl);
		return { handled: true };
	}
	if (key === "ffuf") {
		if (!hasFlag(["-x"])) args.push("-x", proxyUrl);
		return { handled: true };
	}
	if (key === "certipy" || key === "bloodhound" || key.startsWith("impacket") || key === "pypykatz") {
		return { handled: true, envPatch: { ALL_PROXY: proxyUrl } };
	}
	return { handled: false };
}

function buildDirectExecSpec(card: ToolCard, userArgs: string[]): { executable: string; args: string[] } {
	const args = [...userArgs];
	for (const forced of card.forcedAppendArgs ?? []) {
		if (!args.includes(forced)) {
			args.push(forced);
		}
	}

	const toolPath = card.path ?? "";
	const rt = card.runtime;
	if (rt === "direct") {
		return { executable: toolPath, args };
	}
	if (rt === "python" || rt === "onefox_py312" || rt === "tool_venv") {
		return { executable: card.runtimePath ?? PY310, args: [toolPath, ...args] };
	}
	if (rt === "java" || rt === "java8_jar" || rt === "java21_jar") {
		return { executable: card.runtimePath ?? "java", args: ["-jar", toolPath, ...args] };
	}
	if (rt === "java8_cp") {
		return {
			executable: card.runtimePath ?? "java",
			args: ["-cp", toolPath, card.mainClass ?? "", ...args],
		};
	}
	return { executable: toolPath, args };
}

export async function executeStructuredCli(req: StructuredCliRequest): Promise<StructuredCliResult> {
	const toolName = String(req.tool ?? "").trim();
	const rawArgs = Array.isArray(req.args) ? req.args.map(String) : [];
	if (!toolName) {
		return { ok: false, blocked: true, completed: true, text: "tool 参数不能为空。", details: { blocked: true } };
	}

	const card = findCard(toolName);
	if (!card) {
		return {
			ok: false,
			blocked: true,
			completed: true,
			text: `未找到 CLI 工具「${toolName}」（请先调用 toolbox action=list|search 查询已纳管纯 CLI 工具）。`,
			details: { blocked: true },
		};
	}

	const av = availability(card);
	if (!av.available || !card.path) {
		return {
			ok: false,
			blocked: true,
			completed: true,
			text: `工具「${card.name}」当前不可用：${av.reason}`,
			details: { blocked: true, reason: av.reason },
		};
	}

	const toolIdKey = card.id ?? card.name;
	const adCheck = checkADSafetyInvocation(globalADSafetyGate, toolIdKey, rawArgs);
	if (adCheck.block) {
		return { ok: false, blocked: true, completed: true, text: adCheck.reason!, details: { blocked: true } };
	}

	const guardHit = validateCliGuardrails(toolIdKey, rawArgs, { guardProfile: card.guardProfile });
	if (guardHit) {
		return { ok: false, blocked: true, completed: true, text: guardHit, details: { blocked: true } };
	}

	let spec = buildDirectExecSpec(card, rawArgs);
	let displayCmd = [spec.executable, ...spec.args].join(" ");

	const dangerHit = detectDangerous("direct", displayCmd);
	if (dangerHit) {
		return {
			ok: false,
			blocked: true,
			completed: true,
			text: `【PiX 平台管控】检测到受控高危特征（${dangerHit}），已拦截：${displayCmd}`,
			details: { blocked: true, hit: dangerHit },
		};
	}

	if (req.boundaryCheck) {
		const bErr = req.boundaryCheck(card, spec.args, displayCmd);
		if (bErr) {
			return {
				ok: false,
				blocked: true,
				completed: true,
				text: `【TaskEnvelope 边界拦截】${bErr}`,
				details: { blocked: true },
			};
		}
	}

	// 跳板透明路由（结构化参数直接注入，支持 IPv4 与超图主机名映射）
	const route = resolvePivotRoute(req.targetIp, rawArgs);
	const envPatch: Record<string, string> = {};
	let clearProxy = Boolean(card.clearProxy);

	if (route && route.status === "active") {
			const activeSessions = getAllSessions().filter((s) => s.status === "active");
			const hopsCount = activeSessions.length > 1 ? activeSessions.length : 1;
			const proxyUrl = `socks5://127.0.0.1:${route.localListenPort}`;
			let injected = false;

			if (hopsCount === 1) {
				const native = applyNativeProxyArg(card, spec.args, proxyUrl, route.localListenPort);
				if (native.handled) {
					injected = true;
					clearProxy = false;
					if (native.envPatch) Object.assign(envPatch, native.envPatch);
				}
			}
			if (!injected) {
				const pcExe = resolveProxychainsExecutable(TOOLS_ROOT);
				if (existsSync(pcExe)) {
					const confPath =
						hopsCount > 1 ? ensureMultiHopProxychainsConfig(activeSessions) : ensureProxychainsConfig(route);
					spec = {
						executable: pcExe,
						args: ["-q", "-f", confPath, spec.executable, ...spec.args],
					};
				} else {
					envPatch.ALL_PROXY = proxyUrl;
					clearProxy = false;
				}
			}
			displayCmd = [spec.executable, ...spec.args].join(" ");
	}

	const baseCwd = req.cwd ?? process.cwd();
	let execCwd = baseCwd;
	if (card.cwdPolicy === "tool_dir" || card.workdir) {
		execCwd = card.workdir ?? dirname(card.path);
	} else {
		const scratch = join(baseCwd, ".pix", "scratch", `cli-${Date.now().toString(36)}`);
		try {
			mkdirSync(scratch, { recursive: true });
			execCwd = scratch;
		} catch {
			execCwd = baseCwd;
		}
	}

	const waitMs = req.waitSeconds !== undefined ? Math.round(req.waitSeconds * 1000) : undefined;
	const hardTimeoutMs = req.timeoutSeconds !== undefined ? Math.round(req.timeoutSeconds * 1000) : undefined;

	let rawCompleteOutput = "";
	const execRes = await globalExecutionManager.submitAndWait({
		command: displayCmd,
		cwd: execCwd,
		artifactCwd: baseCwd,
		waitMs,
		hardTimeoutMs,
		env: Object.keys(envPatch).length > 0 ? envPatch : undefined,
		extraPath: card.extraPath,
		clearProxy,
		allowedExitCodes: card.allowedExitCodes ?? [0],
		directExec: spec,
		signal: req.signal,
		onStarted: req.onExecStarted,
		onComplete: (doneRec, rawText) => {
			rawCompleteOutput = rawText;
			req.onExecFinished?.(doneRec.executionId);
		},
	});

	const snap = execRes.snapshot;
	if (!execRes.completed) {
		return {
			ok: true,
			completed: false,
			executionId: snap.executionId,
			status: snap.status,
			text:
				`⏱️ [cli_exec 后台运行中] tool=${card.id ?? card.name} | executionId=${snap.executionId} | PID=${snap.pid ?? "未知"} | 已耗时 ${(snap.elapsedMs / 1000).toFixed(1)}s\n` +
				(snap.partialOutput.trim() ? `\n--- 尾部输出预览 ---\n${snap.partialOutput.trim()}\n` : "") +
				`\n提示：可用 exec_wait({ executionId: "${snap.executionId}" }) 继续等待，或 exec_status / exec_kill 控制。`,
			details: { ...snap, timedOutWaiting: true, tool: card.id ?? card.name },
		};
	}

	const allowed = new Set(card.allowedExitCodes ?? [0]);
	const exitOk = snap.exitCode !== null && allowed.has(snap.exitCode);
	const isErr =
		snap.status === "hard_timeout" || snap.status === "failed" || snap.status === "cancelled" || !exitOk;
	const bodyText = rawCompleteOutput || snap.canonicalOutput || snap.partialOutput || `(exitCode=${snap.exitCode ?? "null"})`;
	const converged = convergeShellExecution({
		toolName: "bg_exec",
		cmd: displayCmd,
		text: bodyText,
		isError: isErr,
		pi: req.pi,
		cwd: baseCwd,
		artifactPath: snap.artifactPath,
	});

	const header = `[cli_exec 完成] tool=${card.id ?? card.name} | executionId=${snap.executionId} | status=${snap.status} | exitCode=${snap.exitCode ?? "null"} | 耗时=${(snap.elapsedMs / 1000).toFixed(1)}s`;
	const displayBody = snap.canonicalOutput ?? bodyText;
	const notes = converged.extraNotes.length > 0 ? `\n\n${converged.extraNotes.join("\n")}` : "";

	return {
		ok: !isErr,
		completed: true,
		executionId: snap.executionId,
		exitCode: snap.exitCode,
		status: snap.status,
		text: `${header}\n\n${displayBody}${notes}`,
		details: { ...snap, ok: !isErr, tool: card.id ?? card.name },
	};
}
