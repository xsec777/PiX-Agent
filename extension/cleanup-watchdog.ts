/** Explicit local-resource cleanup. No remote operations or automatic exit hooks. */
import { existsSync, lstatSync, readFileSync, realpathSync, unlinkSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { spawnSync, type ChildProcess } from "node:child_process";

export type CleanupItemType = "file" | "process" | "port_forward" | "temp_config";
export type CleanupItemStatus = "registered" | "cleaned" | "failed" | "skipped";

export interface CleanupItem {
	readonly id: string;
	readonly type: CleanupItemType;
	readonly target: string;
	readonly description: string;
	readonly registeredAt: number;
	status: CleanupItemStatus;
	cleanedAt?: number;
	errorMessage?: string;
}

export interface CleanupSummary {
	readonly totalItems: number;
	readonly cleanedCount: number;
	readonly failedCount: number;
	readonly skippedCount: number;
	readonly successRate: number;
	readonly records: readonly CleanupItem[];
}

type FileIdentity = { dev: number; ino: number; size: number; mtimeMs: number };

export class CleanupRegistry {
	private readonly root: string;
	private readonly items = new Map<string, CleanupItem>();
	private readonly files = new Map<string, FileIdentity>();
	private readonly children = new Map<string, ChildProcess>();
	private counter = 0;
	private running = false;

	constructor(root: string) {
		if (!isAbsolute(root)) throw new Error("cleanup root must be absolute");
		this.root = realpathSync(root);
		if (!lstatSync(this.root).isDirectory()) throw new Error("cleanup root must be a directory");
	}

	private add(type: CleanupItemType, target: string, description: string): string {
		if (this.running) throw new Error("cleanup already running");
		const id = `clean-${type}-${++this.counter}`;
		this.items.set(id, { id, type, target, description, registeredAt: Date.now(), status: "registered" });
		return id;
	}

	private checkFile(path: string): void {
		const rel = relative(this.root, path);
		if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
			throw new Error("file must be inside the cleanup root");
		}
		const actual = realpathSync(path);
		if (actual !== path || lstatSync(path).isSymbolicLink() || !lstatSync(path).isFile()) {
			throw new Error("only ordinary files without symlink components may be registered");
		}
	}

	public registerFile(filePath: string, description = "owned temporary file", type: "file" | "temp_config" = "file"): string {
		const path = resolve(this.root, filePath);
		this.checkFile(path);
		const stat = lstatSync(path);
		const id = this.add(type, path, description);
		this.files.set(id, { dev: stat.dev, ino: stat.ino, size: stat.size, mtimeMs: stat.mtimeMs });
		return id;
	}

	/** Caller must pass the actual ChildProcess it created, never a numeric PID. */
	public registerProcess(child: ChildProcess, description = "owned child process"): string {
		if (!child || typeof child.kill !== "function" || typeof child.once !== "function" || child.pid === undefined || child.pid === process.pid) {
			throw new Error("an owned ChildProcess handle is required");
		}
		if ([...this.children.values()].includes(child)) throw new Error("child already registered");
		const id = this.add("process", String(child.pid), description);
		this.children.set(id, child);
		return id;
	}

	public registerPortForward(port: number, description = "port requiring manual cleanup"): string {
		if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError("invalid port");
		return this.add("port_forward", String(port), description);
	}

	public getAllItems(): CleanupItem[] {
		return [...this.items.values()].map((item) => ({ ...item }));
	}

	public getPendingItems(): CleanupItem[] {
		return this.getAllItems().filter((item) => item.status === "registered");
	}

	private async stopChild(child: ChildProcess, timeoutMs: number): Promise<void> {
		if (child.exitCode !== null || child.signalCode !== null) return;
		await new Promise<void>((done, fail) => {
			let timer: ReturnType<typeof setTimeout> | undefined;
			const finish = (error?: Error) => {
				if (timer) clearTimeout(timer);
				child.removeListener("exit", onExit);
				child.removeListener("error", onError);
				if (error) fail(error); else done();
			};
			const onExit = () => finish();
			const onError = (error: Error) => finish(error);
			child.once("exit", onExit);
			child.once("error", onError);
			timer = setTimeout(() => finish(new Error("child exit was not confirmed before timeout")), timeoutMs);
			try {
				if (!child.kill("SIGTERM")) finish(new Error("child termination request was rejected"));
			} catch (error) {
				finish(error instanceof Error ? error : new Error(String(error)));
			}
		});
	}

	/** Explicitly invoke and await. Failed/skipped items remain visible and may be retried. */
	public async executeAllCleanup(timeoutMs = 2000): Promise<CleanupSummary> {
		if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) throw new RangeError("invalid cleanup timeout");
		if (this.running) throw new Error("cleanup already running");
		this.running = true;
		try {
			for (const item of [...this.items.values()].reverse()) {
				if (item.status === "cleaned") continue;
				item.errorMessage = undefined;
				try {
					if (item.type === "file" || item.type === "temp_config") {
						try {
							this.checkFile(item.target);
							const current = lstatSync(item.target);
							const original = this.files.get(item.id)!;
							if (current.dev !== original.dev || current.ino !== original.ino || current.size !== original.size || current.mtimeMs !== original.mtimeMs) {
								throw new Error("registered file changed; refusing deletion");
							}
							unlinkSync(item.target);
						} catch (error) {
							if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
						}
					} else if (item.type === "process") {
						await this.stopChild(this.children.get(item.id)!, timeoutMs);
					} else {
						item.status = "skipped";
						item.errorMessage = "port forwarding removal is not implemented";
						continue;
					}
					item.status = "cleaned";
					item.cleanedAt = Date.now();
				} catch (error) {
					item.status = "failed";
					item.errorMessage = error instanceof Error ? error.message : String(error);
				}
			}
		} finally {
			this.running = false;
		}
		const records = this.getAllItems();
		const cleanedCount = records.filter((item) => item.status === "cleaned").length;
		return {
			totalItems: records.length,
			cleanedCount,
			failedCount: records.filter((item) => item.status === "failed").length,
			skippedCount: records.filter((item) => item.status === "skipped").length,
			successRate: records.length ? Math.round(cleanedCount / records.length * 100) : 100,
			records,
		};
	}
}

const POSIX_SLEEP_SAB = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
	if (ms <= 0) return;
	try {
		Atomics.wait(POSIX_SLEEP_SAB, 0, 0, ms);
	} catch {
		const until = Date.now() + ms;
		while (Date.now() < until) {
			// Fallback when Atomics.wait is disallowed on the active thread
		}
	}
}

/**
 * Direct children killed by SIGKILL enter POSIX zombie ('Z') state until Node's async
 * SIGCHLD handler calls waitpid(), during which raw process.kill(pid, 0) still returns 0.
 */
function isPosixZombieOrGone(pid: number): boolean {
	if (process.platform === "linux") {
		try {
			const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
			const closeParen = stat.lastIndexOf(")");
			if (closeParen === -1) return false;
			const state = stat.slice(closeParen + 1).trimStart().charAt(0);
			return state === "Z" || state === "X" || state === "x";
		} catch (err: any) {
			return err?.code === "ENOENT" || err?.code === "ESRCH";
		}
	}
	try {
		const res = spawnSync("ps", ["-o", "stat=", "-p", String(pid)], {
			encoding: "utf8",
			timeout: 1000,
		});
		if (res.error) return false;
		const state = (res.stdout ?? "").trim();
		if (res.status !== 0 && !state) return true;
		return state.startsWith("Z") || state.startsWith("X");
	} catch {
		return false;
	}
}

export function isProcessAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
	} catch (err: any) {
		return err?.code === "EPERM";
	}
	if (process.platform !== "win32" && isPosixZombieOrGone(pid)) {
		return false;
	}
	return true;
}

/** 跨平台强制终结进程树（Windows 使用 taskkill /T /F，POSIX 优先杀死进程组 -pid） */
export function killProcessTree(pid: number): { ok: boolean; errorMessage?: string } {
	if (!isProcessAlive(pid)) {
		return { ok: true };
	}
	if (pid === process.pid) {
		return { ok: false, errorMessage: "refusing to terminate current process" };
	}

	if (process.platform === "win32") {
		try {
			const res = spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
				windowsHide: true,
				stdio: "ignore",
				timeout: 5000,
			});
			if (!isProcessAlive(pid)) return { ok: true };
			try {
				process.kill(pid, "SIGKILL");
			} catch {}
			if (!isProcessAlive(pid)) return { ok: true };
			const errText = res.error ? res.error.message : `taskkill exited with status ${res.status ?? "unknown"}`;
			return { ok: false, errorMessage: `进程树 ${pid} 终止失败: ${errText}` };
		} catch (e: any) {
			return { ok: false, errorMessage: e?.message || String(e) };
		}
	}

	let lastErr: any;
	const sendKillSignals = () => {
		try {
			process.kill(-pid, "SIGKILL");
		} catch {}
		try {
			process.kill(pid, "SIGKILL");
			lastErr = undefined;
		} catch (e: any) {
			if (e?.code !== "ESRCH") lastErr = e;
		}
	};

	sendKillSignals();
	if (!isProcessAlive(pid)) return { ok: true };
	if (lastErr?.code === "EPERM") {
		return { ok: false, errorMessage: lastErr.message || "EPERM" };
	}

	// POSIX SIGKILL delivery and kernel thread teardown finish asynchronously; wait briefly
	const deadline = Date.now() + 1500;
	let lastRetry = Date.now();
	while (isProcessAlive(pid) && Date.now() < deadline) {
		sleepSyncMs(15);
		if (Date.now() - lastRetry >= 200) {
			sendKillSignals();
			lastRetry = Date.now();
		}
	}

	if (!isProcessAlive(pid)) return { ok: true };
	const errMsg = lastErr?.message ? `: ${lastErr.message}` : "";
	return { ok: false, errorMessage: `进程 ${pid} 仍存活${errMsg}` };
}

/** 运行时后台执行进程树清理账本（供 ExecutionManager RunLease 使用） */
export class ProcessTreeCleanupRegistry {
	private items = new Map<string, CleanupItem>();
	private counter = 0;

	public registerFile(filePath: string, description = "临时落地文件"): string {
		const id = `clean-file-${++this.counter}`;
		this.items.set(id, { id, type: "file", target: filePath, description, registeredAt: Date.now(), status: "registered" });
		return id;
	}

	public registerProcess(pid: number | string, description = "后台命令进程树"): string {
		const id = `clean-proc-${++this.counter}`;
		this.items.set(id, { id, type: "process", target: String(pid), description, registeredAt: Date.now(), status: "registered" });
		return id;
	}

	public getPendingItems(): CleanupItem[] {
		return Array.from(this.items.values()).filter((i) => i.status === "registered");
	}

	public getAllItems(): CleanupItem[] {
		return Array.from(this.items.values()).map((i) => ({ ...i }));
	}

	public markCleaned(id: string): boolean {
		const item = this.items.get(id);
		if (!item) return false;
		item.status = "cleaned";
		item.cleanedAt = Date.now();
		return true;
	}

	public executeAllCleanup(): CleanupSummary {
		const all = Array.from(this.items.values());
		for (const item of [...all].reverse()) {
			if (item.status === "cleaned") continue;
			try {
				if (item.type === "file") {
					if (existsSync(item.target)) unlinkSync(item.target);
					item.status = "cleaned";
					item.cleanedAt = Date.now();
				} else if (item.type === "process") {
					const pidNum = Number.parseInt(item.target, 10);
					if (!Number.isNaN(pidNum) && pidNum > 0) {
						const verdict = killProcessTree(pidNum);
						if (verdict.ok) {
							item.status = "cleaned";
							item.cleanedAt = Date.now();
						} else {
							item.status = "failed";
							item.errorMessage = verdict.errorMessage;
						}
					} else {
						item.status = "cleaned";
						item.cleanedAt = Date.now();
					}
				} else {
					item.status = "cleaned";
					item.cleanedAt = Date.now();
				}
			} catch (e: any) {
				item.status = "failed";
				item.errorMessage = e?.message || String(e);
			}
		}
		const cleaned = all.filter((i) => i.status === "cleaned").length;
		const failed = all.filter((i) => i.status === "failed").length;
		const skipped = all.filter((i) => i.status === "skipped").length;
		return {
			totalItems: all.length,
			cleanedCount: cleaned,
			failedCount: failed,
			skippedCount: skipped,
			successRate: all.length === 0 ? 100 : Math.round((cleaned / all.length) * 100),
			records: all.map((i) => ({ ...i })),
		};
	}

	public reset(): void {
		this.items.clear();
		this.counter = 0;
	}
}

export const globalProcessCleanupRegistry = new ProcessTreeCleanupRegistry();
