/**
 * worker-context.ts — Worker 执行期显式上下文隔离 (AsyncLocalStorage)
 *
 * 职责：
 * 1. 通过 Node AsyncLocalStorage 将真实子会话绑定到明确的 workerId，彻底取代并发启发式猜测；
 * 2. 注册并协调单 Worker 级中断控制器 (AbortController)，确保单个 Worker 触发看门狗熔断时仅精确终止自身，不连坐兄弟 Worker 或 Planner 主控；
 * 3. 兼容无显式上下文时的历史单元测试/单进程回归路径。
 */

import { AsyncLocalStorage } from "node:async_hooks";

export interface WorkerExecutionContext {
	readonly workerId: string;
	readonly taskEnvelopeId: string;
	readonly endpointId: string;
	readonly modelTier: string;
	readonly targetHost: string;
	readonly cwd?: string;
}

type AbortCallback = (reason: string) => void;

const workerStorage = new AsyncLocalStorage<WorkerExecutionContext>();
const activeWorkerAborts = new Map<string, AbortCallback>();

/** 获取当前异步调用链绑定的显式 Worker 上下文 */
export function getCurrentWorkerContext(): WorkerExecutionContext | undefined {
	return workerStorage.getStore();
}

/** 在隔离的 Worker AsyncLocalStorage 上下文中执行回调 */
export function runInWorkerContext<T>(ctx: WorkerExecutionContext, fn: () => T): T {
	return workerStorage.run(ctx, fn);
}

/** 注册 Worker 的主动中断回调（供看门狗或 session_shutdown 精准熔断单 Worker） */
export function registerWorkerAbort(workerId: string, onAbort: AbortCallback): void {
	if (!workerId) return;
	activeWorkerAborts.set(workerId, onAbort);
}

/** 注销 Worker 的中断回调 */
export function unregisterWorkerAbort(workerId: string): void {
	if (!workerId) return;
	activeWorkerAborts.delete(workerId);
}

/** 仅中断指定的 Worker 子会话，不影响同池其他健康 Worker */
export function abortWorkerExecution(workerId: string, reason: string): boolean {
	const cb = activeWorkerAborts.get(workerId);
	if (!cb) return false;
	try {
		cb(reason);
		return true;
	} catch {
		return false;
	}
}

/** 中断当前全部运行中的 Worker 子会话（通常仅用于 session_shutdown） */
export function abortAllWorkerExecutions(reason: string): number {
	let aborted = 0;
	for (const [workerId, cb] of Array.from(activeWorkerAborts.entries())) {
		try {
			cb(reason);
			aborted++;
		} catch {
			// best effort
		}
		activeWorkerAborts.delete(workerId);
	}
	return aborted;
}

/** 获取当前托管运行中的 Worker ID 列表 */
export function getRunningManagedWorkerIds(): string[] {
	return Array.from(activeWorkerAborts.keys());
}
