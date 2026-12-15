/**
 * execution-manager.ts — 异步长任务与进程树生命周期治理引擎 (RunLease + Bounded Wait + Spill)
 *
 * 设计目标（吸收 CyberStrikeAI ExecutionService + RunLease 理念，适配 PiX Windows/POSIX 实战）：
 * 1. 有限等待不卡死推理：长耗时工具（nmap/sqlmap/OneForAll/dirsearch 等）先等待有限窗口（默认 25s），
 *    未结束即返回 executionId 与尾部实时预览，由后台继续运行；
 * 2. 一致性输出落盘：完成时统一通过 artifacts.ts 进行大输出归档，Agent、Wait、Status 读取同一份 canonicalOutput；
 * 3. RunLease 轮次封闭：会话收口/退出时立即封锁新提交并级联杀灭进程树（Windows taskkill /T /F；POSIX -pid）；
 * 4. 内存上限防护：使用头尾有界缓冲（默认 2MB），严防失控输出撑爆 Node 进程内存。
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { saveArtifact } from "./artifacts.ts";
import { globalProcessCleanupRegistry, killProcessTree } from "./cleanup-watchdog.ts";
import { getRuntimeConfig } from "./runtime-config.ts";

export type ExecStatus = "queued" | "running" | "completed" | "failed" | "cancelled" | "hard_timeout";

export interface ExecSnapshot {
	readonly executionId: string;
	readonly command: string;
	readonly shellType: "bash" | "powershell";
	readonly cwd: string;
	readonly status: ExecStatus;
	readonly pid?: number;
	readonly exitCode: number | null;
	readonly signal: string | null;
	readonly startedAt: number;
	readonly endedAt?: number;
	readonly elapsedMs: number;
	readonly totalOutputBytes: number;
	readonly partialOutput: string;
	readonly canonicalOutput?: string;
	readonly artifactPath?: string;
	readonly error?: string;
	readonly cleanupVerified?: boolean;
}

export interface SubmitExecOptions {
	command: string;
	shellType?: "bash" | "powershell";
	cwd?: string;
	artifactCwd?: string;
	waitMs?: number;
	hardTimeoutMs?: number;
	env?: Record<string, string>;
	extraPath?: string[];
	clearProxy?: boolean;
	allowedExitCodes?: number[];
	directExec?: {
		executable: string;
		args: string[];
	};
	signal?: AbortSignal;
	onStarted?: (executionId: string) => void;
	onComplete?: (snapshot: ExecSnapshot, rawOutput: string) => void;
}

export interface WaitExecResult {
	readonly completed: boolean;
	readonly timedOutWaiting: boolean;
	readonly snapshot: ExecSnapshot;
}

const HEAD_KEEP_BYTES = 32 * 1024;
const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });
let cachedGbkDecoder: TextDecoder | null | undefined;

function getGbkDecoder(): TextDecoder | null {
	if (cachedGbkDecoder !== undefined) return cachedGbkDecoder;
	try {
		cachedGbkDecoder = new TextDecoder("gbk", { fatal: true });
	} catch {
		cachedGbkDecoder = null;
	}
	return cachedGbkDecoder;
}

/** 先按严格 UTF-8 解码，遇到中文 Windows CLI（fscan/ysoserial 等）GBK 字节时无损回退 GBK */
export function decodeProcessBytes(raw: Buffer): string {
	if (!raw || raw.length === 0) return "";
	try {
		return UTF8_FATAL_DECODER.decode(raw);
	} catch {
		const gbk = getGbkDecoder();
		if (gbk) {
			try {
				return gbk.decode(raw);
			} catch {}
		}
		return raw.toString("utf8");
	}
}

class BoundedOutputCollector {
	private headBuf = Buffer.alloc(0);
	private tailBuf = Buffer.alloc(0);
	private overflowed = false;
	public totalBytes = 0;
	private readonly maxBytes: number;
	private readonly tailCap: number;

	constructor(maxBytes: number) {
		this.maxBytes = Math.max(8192, maxBytes);
		this.tailCap = Math.max(4096, this.maxBytes - HEAD_KEEP_BYTES);
	}

	append(chunk: Buffer): void {
		if (!chunk || chunk.length === 0) return;
		this.totalBytes += chunk.length;

		if (!this.overflowed && this.headBuf.length < HEAD_KEEP_BYTES) {
			const room = HEAD_KEEP_BYTES - this.headBuf.length;
			const take = Math.min(room, chunk.length);
			this.headBuf = Buffer.concat([this.headBuf, chunk.subarray(0, take)]);
			const rest = chunk.subarray(take);
			if (rest.length > 0) {
				this.appendTail(rest);
			}
			return;
		}
		this.appendTail(chunk);
	}

	private appendTail(chunk: Buffer): void {
		const combined = Buffer.concat([this.tailBuf, chunk]);
		if (combined.length > this.tailCap) {
			this.overflowed = true;
			this.tailBuf = combined.subarray(combined.length - this.tailCap);
		} else {
			this.tailBuf = combined;
		}
	}

	getTail(maxBytes = 4096): string {
		const limit = Math.max(256, Math.min(maxBytes, 65536));
		const combined = this.overflowed ? this.tailBuf : Buffer.concat([this.headBuf, this.tailBuf]);
		if (combined.length <= limit) return decodeProcessBytes(combined);
		return decodeProcessBytes(combined.subarray(combined.length - limit));
	}

	buildFullText(): string {
		if (!this.overflowed) {
			return decodeProcessBytes(Buffer.concat([this.headBuf, this.tailBuf]));
		}
		const headStr = decodeProcessBytes(this.headBuf);
		const tailStr = decodeProcessBytes(this.tailBuf);
		return `${headStr}\n\n... [PiX ExecutionManager 内存保护截断: 总输出 ${this.totalBytes} 字节，仅保留头部与尾部有界切片] ...\n\n${tailStr}`;
	}
}

interface ExecEntry {
	executionId: string;
	generation: number;
	command: string;
	shellType: "bash" | "powershell";
	cwd: string;
	artifactCwd: string;
	status: ExecStatus;
	pid?: number;
	exitCode: number | null;
	allowedExitCodes: number[];
	signal: string | null;
	startedAt: number;
	endedAt?: number;
	collector: BoundedOutputCollector;
	canonicalOutput?: string;
	artifactPath?: string;
	error?: string;
	cleanupId?: string;
	cleanupVerified?: boolean;
	terminalIntent?: "cancelled" | "hard_timeout";
	child?: ChildProcess;
	hardTimer?: NodeJS.Timeout;
	donePromise: Promise<void>;
	resolveDone: () => void;
	onComplete?: (snapshot: ExecSnapshot, rawOutput: string) => void;
}

let cachedBashPath: string | null = null;

/** 解析当前宿主可用的 bash 可执行文件路径（Windows 优先使用 Git Bash，避开未初始化的 WSL bash） */
export function resolveBashExecutable(): string {
	if (process.platform !== "win32") return "bash";
	if (cachedBashPath && existsSync(cachedBashPath)) return cachedBashPath;

	const candidates = [
		"C:\\Program Files\\Git\\bin\\bash.exe",
		"C:\\Program Files (x86)\\Git\\bin\\bash.exe",
	];
	try {
		const whereGit = spawnSync("where.exe", ["git"], { encoding: "utf8", windowsHide: true, timeout: 1500 });
		if (whereGit.status === 0 && whereGit.stdout) {
			for (const line of whereGit.stdout.split(/\r?\n/)) {
				const trimmed = line.trim();
				if (!trimmed) continue;
				const gitRoot = dirname(dirname(trimmed));
				candidates.unshift(join(gitRoot, "bin", "bash.exe"));
			}
		}
	} catch {}

	for (const p of candidates) {
		if (existsSync(p)) {
			cachedBashPath = p;
			return p;
		}
	}
	return "bash";
}

function isTerminalStatus(status: ExecStatus): boolean {
	return status === "completed" || status === "failed" || status === "cancelled" || status === "hard_timeout";
}

export class ExecutionManager {
	private entries = new Map<string, ExecEntry>();
	private order: string[] = [];
	private seq = 0;
	private generation = 0;
	private leaseSealed = false;
	private readonly maxEntries: number;
	private readonly maxOutputBytes: number;

	constructor(options?: { maxEntries?: number; maxOutputBytes?: number }) {
		const cfg = getRuntimeConfig();
		this.maxEntries = Math.max(10, options?.maxEntries ?? 200);
		this.maxOutputBytes = Math.max(8192, options?.maxOutputBytes ?? cfg.maxBgOutputBytes);
	}

	public isLeaseSealed(): boolean {
		return this.leaseSealed;
	}

	public sealLease(): void {
		this.leaseSealed = true;
	}

	public async submitAndWait(opts: SubmitExecOptions): Promise<WaitExecResult> {
		if (this.leaseSealed) {
			throw new Error("当前会话 RunLease 已封口，禁止创建新的后台执行任务。");
		}
		const cmd = (opts.command || "").trim();
		if (!cmd) {
			throw new Error("command 不能为空");
		}

		const cfg = getRuntimeConfig();
		const shellType: "bash" | "powershell" =
			opts.shellType || (process.platform === "win32" ? "powershell" : "bash");
		const cwd = opts.cwd || process.cwd();
		const waitMs = Math.max(0, Math.min(opts.waitMs ?? cfg.defaultBgWaitMs, 120_000));
		const minHardTimeoutMs = opts.hardTimeoutMs !== undefined ? 100 : 1000;
		const hardTimeoutMs = Math.max(minHardTimeoutMs, Math.min(opts.hardTimeoutMs ?? cfg.bgHardTimeoutMs, 3_600_000));

		const executionId = `exec-${Date.now().toString(36)}-${(++this.seq).toString(36)}`;
		let resolveDone!: () => void;
		const donePromise = new Promise<void>((res) => {
			resolveDone = res;
		});

		const entry: ExecEntry = {
			executionId,
			generation: this.generation,
			command: cmd,
			shellType,
			cwd,
			artifactCwd: opts.artifactCwd || cwd,
			status: "queued",
			exitCode: null,
			allowedExitCodes: opts.allowedExitCodes?.length ? opts.allowedExitCodes : [0],
			signal: null,
			startedAt: Date.now(),
			collector: new BoundedOutputCollector(this.maxOutputBytes),
			donePromise,
			resolveDone,
			onComplete: opts.onComplete,
		};

		this.entries.set(executionId, entry);
		this.order.push(executionId);
		this.pruneOldEntries();

		this.spawnEntry(entry, hardTimeoutMs, opts);
		opts.onStarted?.(executionId);
		if (opts.signal) {
			const onAbort = () => {
				void this.cancelExecution(executionId, "外部信号已中止");
			};
			if (opts.signal.aborted) {
				onAbort();
			} else {
				opts.signal.addEventListener("abort", onAbort, { once: true });
				void entry.donePromise.then(() => {
					opts.signal?.removeEventListener("abort", onAbort);
				});
			}
		}
		return this.waitEntry(entry, waitMs);
	}

	private spawnEntry(entry: ExecEntry, hardTimeoutMs: number, opts: SubmitExecOptions): void {
		const env: NodeJS.ProcessEnv = { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" };
		if (opts.clearProxy) {
			for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
				delete env[k];
			}
			env.NO_PROXY = "127.0.0.1,localhost";
		}
		if (opts.env) {
			Object.assign(env, opts.env);
		}
		if (opts.extraPath && opts.extraPath.length > 0) {
			const delim = process.platform === "win32" ? ";" : ":";
			env.PATH = `${opts.extraPath.join(delim)}${env.PATH ? `${delim}${env.PATH}` : ""}`;
		}
		let child: ChildProcess;
		try {
			if (opts.directExec) {
				child = spawn(opts.directExec.executable, opts.directExec.args, {
					cwd: entry.cwd,
					env,
					shell: false,
					detached: process.platform !== "win32",
					windowsHide: true,
					stdio: ["ignore", "pipe", "pipe"],
				});
			} else if (entry.shellType === "powershell") {
				child = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", entry.command], {
					cwd: entry.cwd,
					env,
					windowsHide: true,
					stdio: ["ignore", "pipe", "pipe"],
				});
			} else {
				const bashBin = resolveBashExecutable();
				child = spawn(bashBin, ["-lc", entry.command], {
					cwd: entry.cwd,
					env,
					detached: process.platform !== "win32",
					windowsHide: true,
					stdio: ["ignore", "pipe", "pipe"],
				});
			}
		} catch (err: any) {
			this.finishEntry(entry, "failed", null, null, err?.message || String(err));
			return;
		}

		entry.child = child;
		entry.pid = child.pid;
		entry.status = "running";
		if (typeof child.pid === "number" && child.pid > 0) {
			entry.cleanupId = globalProcessCleanupRegistry.registerProcess(
				child.pid,
				`bg_exec(${entry.executionId}): ${entry.command.slice(0, 60)}`,
			);
		}

		child.stdout?.on("data", (chunk: Buffer) => entry.collector.append(chunk));
		child.stderr?.on("data", (chunk: Buffer) => entry.collector.append(chunk));

		entry.hardTimer = setTimeout(() => {
			if (isTerminalStatus(entry.status)) return;
			entry.terminalIntent = "hard_timeout";
			if (entry.pid) {
				const verdict = killProcessTree(entry.pid);
				entry.cleanupVerified = verdict.ok;
			}
			try {
				child.kill("SIGKILL");
			} catch {}
		}, hardTimeoutMs);
		entry.hardTimer.unref?.();

		child.once("error", (err) => {
			this.finishEntry(entry, "failed", null, null, err.message);
		});

		const resolveStatusAndReason = (code: number | null, sig: NodeJS.Signals | null) => {
			const okExit = code !== null && entry.allowedExitCodes.includes(code);
			const status: ExecStatus =
				entry.terminalIntent === "cancelled"
					? "cancelled"
					: entry.terminalIntent === "hard_timeout"
						? "hard_timeout"
						: okExit
							? "completed"
							: "failed";
			const errMsg =
				status === "cancelled"
					? entry.error || "执行已被用户或会话取消"
					: status === "hard_timeout"
						? `超过硬超时上限 (${Math.round(hardTimeoutMs / 1000)}s)，已终止进程树`
						: status === "failed"
							? `命令退出码非零: ${code ?? "null"}${sig ? ` (signal=${sig})` : ""}`
							: undefined;
			return { status, errMsg };
		};

		let exitFallbackTimer: NodeJS.Timeout | undefined;
		child.once("exit", (code, sig) => {
			// Windows 下强杀进程树后，偶发孙进程/conhost 延迟释放管道导致 close 迟迟不触发；
			// 主动取消/硬超时给 150ms 排空，正常退出给 500ms 排空，避免截断缓冲输出。
			const delayMs = entry.terminalIntent ? 150 : 500;
			exitFallbackTimer = setTimeout(() => {
				if (isTerminalStatus(entry.status)) return;
				const { status, errMsg } = resolveStatusAndReason(code, sig);
				this.finishEntry(entry, status, code, sig, errMsg);
			}, delayMs);
			exitFallbackTimer.unref?.();
		});

		child.once("close", (code, sig) => {
			if (exitFallbackTimer) {
				clearTimeout(exitFallbackTimer);
				exitFallbackTimer = undefined;
			}
			const { status, errMsg } = resolveStatusAndReason(code, sig);
			this.finishEntry(entry, status, code, sig, errMsg);
		});
	}

	private finishEntry(
		entry: ExecEntry,
		status: ExecStatus,
		exitCode: number | null,
		signal: NodeJS.Signals | null,
		error?: string,
	): void {
		if (isTerminalStatus(entry.status)) return;
		if (entry.hardTimer) {
			clearTimeout(entry.hardTimer);
			entry.hardTimer = undefined;
		}
		if (entry.child) {
			try {
				entry.child.stdout?.destroy();
				entry.child.stderr?.destroy();
				entry.child.unref();
			} catch {}
		}
		entry.status = status;
		entry.exitCode = exitCode;
		entry.signal = signal;
		entry.endedAt = Date.now();
		if (error && !entry.error) entry.error = error;

		if (entry.cleanupId) {
			if (entry.cleanupVerified === false) {
				// 保留失败告警状态，避免掩盖未杀死的残留进程
			} else {
				globalProcessCleanupRegistry.markCleaned(entry.cleanupId);
				entry.cleanupVerified = true;
			}
		}

		let rawText = entry.collector.buildFullText();
		if (status === "hard_timeout" || status === "cancelled") {
			const note = `[PiX ExecutionManager] 状态=${status}${entry.error ? ` · ${entry.error}` : ""}`;
			rawText = rawText ? `${rawText}\n\n${note}` : note;
		} else if (status === "failed" && exitCode !== 0 && !rawText.trim()) {
			rawText = entry.error || `命令失败 (exit=${exitCode})`;
		}

		const art = saveArtifact("bg_exec", entry.command, rawText, entry.artifactCwd);
		if (art.isSaved) {
			entry.artifactPath = art.artifactPath;
			entry.canonicalOutput = art.summaryText;
		} else {
			entry.canonicalOutput = rawText;
		}

		const snap = this.toSnapshot(entry);
		if (entry.onComplete && entry.generation === this.generation && !this.leaseSealed) {
			try {
				entry.onComplete(snap, rawText);
			} catch {}
		}
		entry.resolveDone();
	}

	private async waitEntry(entry: ExecEntry, waitMs: number): Promise<WaitExecResult> {
		if (isTerminalStatus(entry.status)) {
			return { completed: true, timedOutWaiting: false, snapshot: this.toSnapshot(entry) };
		}
		if (waitMs <= 0) {
			return { completed: false, timedOutWaiting: true, snapshot: this.toSnapshot(entry) };
		}

		let timer: NodeJS.Timeout | undefined;
		const waited = await Promise.race([
			entry.donePromise.then(() => "done" as const),
			new Promise<"timeout">((res) => {
				timer = setTimeout(() => res("timeout"), waitMs);
				timer.unref?.();
			}),
		]);
		if (timer) clearTimeout(timer);

		const completed = waited === "done" || isTerminalStatus(entry.status);
		return {
			completed,
			timedOutWaiting: !completed,
			snapshot: this.toSnapshot(entry),
		};
	}

	public async waitExecution(executionId: string, waitMs?: number): Promise<WaitExecResult | null> {
		const entry = this.entries.get(executionId);
		if (!entry) return null;
		const cfg = getRuntimeConfig();
		const bounded = Math.max(0, Math.min(waitMs ?? cfg.defaultBgWaitMs, 120_000));
		return this.waitEntry(entry, bounded);
	}

	public getExecution(executionId: string, partialMaxBytes = 4096): ExecSnapshot | null {
		const entry = this.entries.get(executionId);
		if (!entry) return null;
		return this.toSnapshot(entry, partialMaxBytes);
	}

	/** 读取仍在内存缓冲区保留的完整有界原始输出（供延迟 wait/status 补水合） */
	public getRawOutput(executionId: string): string | undefined {
		const entry = this.entries.get(executionId);
		if (!entry) return undefined;
		return entry.collector.buildFullText();
	}

	public async cancelExecution(executionId: string, reason = "已被主动取消"): Promise<ExecSnapshot | null> {
		const entry = this.entries.get(executionId);
		if (!entry) return null;
		if (isTerminalStatus(entry.status)) {
			return this.toSnapshot(entry);
		}
		entry.terminalIntent = "cancelled";
		entry.error = reason;

		if (entry.pid) {
			const verdict = killProcessTree(entry.pid);
			entry.cleanupVerified = verdict.ok;
			if (!verdict.ok && verdict.errorMessage) {
				entry.error = `${reason} (${verdict.errorMessage})`;
			}
		} else {
			entry.cleanupVerified = true;
		}
		try {
			entry.child?.kill("SIGKILL");
		} catch {}

		// 最多等待 1.5s 让 close 事件自然收尾；否则强制终结记录
		let timer: NodeJS.Timeout | undefined;
		await Promise.race([
			entry.donePromise,
			new Promise<void>((res) => {
				timer = setTimeout(res, 1500);
				timer.unref?.();
			}),
		]);
		if (timer) clearTimeout(timer);

		if (!isTerminalStatus(entry.status)) {
			this.finishEntry(entry, "cancelled", null, null, entry.error);
		}
		return this.toSnapshot(entry);
	}

	public getActiveExecutions(): ExecSnapshot[] {
		return Array.from(this.entries.values())
			.filter((e) => !isTerminalStatus(e.status))
			.map((e) => this.toSnapshot(e));
	}

	public listExecutions(limit = 20): ExecSnapshot[] {
		const ids = this.order.slice(-Math.max(1, limit)).reverse();
		return ids
			.map((id) => this.entries.get(id))
			.filter((e): e is ExecEntry => Boolean(e))
			.map((e) => this.toSnapshot(e));
	}

	/** 封口当前轮次租约，取消全部在途任务并等待回收 */
	public async sealAndWaitAll(graceMs = 3000): Promise<{ cancelledIds: string[]; remainingIds: string[] }> {
		this.sealLease();
		const active = Array.from(this.entries.values()).filter((e) => !isTerminalStatus(e.status));
		const cancelledIds: string[] = [];
		if (active.length === 0) return { cancelledIds, remainingIds: [] };

		let timer: NodeJS.Timeout | undefined;
		await Promise.race([
			Promise.all(
				active.map(async (e) => {
					cancelledIds.push(e.executionId);
					await this.cancelExecution(e.executionId, "会话收口自动取消在途后台任务");
				}),
			),
			new Promise<void>((res) => {
				timer = setTimeout(res, Math.max(200, graceMs));
				timer.unref?.();
			}),
		]);
		if (timer) clearTimeout(timer);

		const remainingIds = Array.from(this.entries.values())
			.filter((e) => !isTerminalStatus(e.status))
			.map((e) => e.executionId);
		return { cancelledIds, remainingIds };
	}

	/** 重置管理器状态（新会话启动或测试重置时调用） */
	public reset(): void {
		this.generation += 1;
		this.leaseSealed = true;
		for (const entry of this.entries.values()) {
			if (entry.hardTimer) clearTimeout(entry.hardTimer);
			if (!isTerminalStatus(entry.status)) {
				entry.terminalIntent = "cancelled";
				if (entry.pid) killProcessTree(entry.pid);
				try {
					entry.child?.kill("SIGKILL");
					entry.child?.stdout?.destroy();
					entry.child?.stderr?.destroy();
					entry.child?.unref();
				} catch {}
				entry.status = "cancelled";
				entry.endedAt = Date.now();
				if (entry.cleanupId) globalProcessCleanupRegistry.markCleaned(entry.cleanupId);
				entry.resolveDone();
			}
		}
		this.entries.clear();
		this.order = [];
		this.seq = 0;
		this.leaseSealed = false;
	}

	private toSnapshot(entry: ExecEntry, partialMaxBytes = 4096): ExecSnapshot {
		const now = entry.endedAt ?? Date.now();
		return {
			executionId: entry.executionId,
			command: entry.command,
			shellType: entry.shellType,
			cwd: entry.cwd,
			status: entry.status,
			pid: entry.pid,
			exitCode: entry.exitCode,
			signal: entry.signal,
			startedAt: entry.startedAt,
			endedAt: entry.endedAt,
			elapsedMs: Math.max(0, now - entry.startedAt),
			totalOutputBytes: entry.collector.totalBytes,
			partialOutput: entry.collector.getTail(partialMaxBytes),
			canonicalOutput: entry.canonicalOutput,
			artifactPath: entry.artifactPath,
			error: entry.error,
			cleanupVerified: entry.cleanupVerified,
		};
	}

	private pruneOldEntries(): void {
		while (this.order.length > this.maxEntries) {
			const idx = this.order.findIndex((id) => {
				const e = this.entries.get(id);
				return !e || isTerminalStatus(e.status);
			});
			if (idx === -1) break;
			const [oldId] = this.order.splice(idx, 1);
			this.entries.delete(oldId);
		}
	}
}

export const globalExecutionManager = new ExecutionManager();
