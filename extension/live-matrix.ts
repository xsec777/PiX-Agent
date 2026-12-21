/**
 * live-matrix.ts — 实时攻防矩阵总线与快照原子双写引擎 (Live Matrix Bus)
 *
 * 核心功能：
 * 1. 内存 500ms 防抖更新队列：避免高频扫描工具（dirsearch/ffuf）触发大量磁盘写 I/O；
 * 2. 原子防撕裂落盘：写入 cwd/pix-live-matrix.json.tmp 并原子重命名至 cwd/pix-live-matrix.json；
 * 3. 统计指标与当前测试焦点聚合，供外部 Web UI、SSE 服务与终端看板消费；
 * 4. 导出 readLiveMatrixSnapshot / emitMatrixUpdate / flushLiveMatrix。
 */

import { writeFileSync, renameSync, readFileSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
	getAllHosts,
	getAllEndpoints,
	getMatrixMetrics,
	getPendingEndpointsQueue,
	getWorkspaceCwd,
	type HostNode,
	type EndpointNode,
	type MatrixMetrics,
} from "./state.ts";
import { globalWorkerPool, type WorkerSlot } from "./worker-pool.ts";
import { globalHostMutex, type HostLock } from "./concurrency.ts";
import { globalAdaptiveThrottler, type ThrottleReport } from "./throttler.ts";
import { sanitizeUrl } from "./redaction.ts";
import { runResponseHygieneGate, sanitizeEvidenceText } from "./pii-masker.ts";
import { computeWorkspaceCoverage, type WorkspaceCoverageReport } from "./asset-store.ts";
import { listTraceSummaries, type TraceFileSummary } from "./trace-store.ts";
import { getAllPlanSteps, type AttackPlanStep } from "./plan-store.ts";
import { shouldMaskByDefault } from "./runtime-config.ts";

export interface SwarmTelemetrySnapshot {
	maxConcurrency: number;
	activeSlots: number;
	totalSlots: number;
	slots: WorkerSlot[];
	hostLocks: HostLock[];
	throttle: ThrottleReport;
}

export interface LiveMatrixSnapshot {
	version: string;
	updatedAt: string;
	lastSource: string;
	metrics: MatrixMetrics;
	coverage?: WorkspaceCoverageReport;
	swarm: SwarmTelemetrySnapshot;
	currentFocus: EndpointNode | null;
	hosts: HostNode[];
	endpoints: EndpointNode[];
	plan?: AttackPlanStep[];
	traces?: TraceFileSummary[];
}

let debounceTimer: NodeJS.Timeout | null = null;
let pendingSource = "initial";

function sanitizeEndpointSnapshot(ep: EndpointNode, mask = shouldMaskByDefault()): EndpointNode {
	if (!mask) return ep;
	return {
		...ep,
		url: sanitizeUrl(ep.url),
		diffSignature: ep.diffSignature ? sanitizeEvidenceText(ep.diffSignature) : undefined,
		evidenceRequest: ep.evidenceRequest ? sanitizeEvidenceText(ep.evidenceRequest) : undefined,
		evidenceResponse: ep.evidenceResponse ? runResponseHygieneGate(ep.evidenceResponse).sanitized : undefined,
		testHistory: (ep.testHistory || []).map((rec) => ({
			...rec,
			action: sanitizeEvidenceText(rec.action),
			diffCharacteristic: rec.diffCharacteristic ? sanitizeEvidenceText(rec.diffCharacteristic) : undefined,
			requestSnippet: rec.requestSnippet ? sanitizeEvidenceText(rec.requestSnippet) : undefined,
			responseSnippet: rec.responseSnippet ? runResponseHygieneGate(rec.responseSnippet).sanitized : undefined,
		})),
	};
}

function buildLiveMatrixSnapshot(source: string): LiveMatrixSnapshot {
	const mask = shouldMaskByDefault();
	const metrics = getMatrixMetrics();
	const pendingQueue = getPendingEndpointsQueue(1);
	const currentFocus = pendingQueue.length > 0 ? sanitizeEndpointSnapshot(pendingQueue[0], mask) : null;
	const poolMetrics = globalWorkerPool.getMetrics();
	const hosts = getAllHosts().map((h) => ({
		...h,
		compromiseVector: mask && h.compromiseVector ? sanitizeEvidenceText(h.compromiseVector) : h.compromiseVector,
	}));
	const endpoints = getAllEndpoints().map((ep) => sanitizeEndpointSnapshot(ep, mask));

	return {
		version: "2.1.0",
		updatedAt: new Date().toISOString(),
		lastSource: source,
		metrics,
		coverage: computeWorkspaceCoverage(hosts, endpoints),
		swarm: {
			maxConcurrency: poolMetrics.maxConcurrency,
			activeSlots: poolMetrics.activeSlots,
			totalSlots: poolMetrics.totalSlots,
			slots: globalWorkerPool.getAllSlots(),
			hostLocks: globalHostMutex.getAllLocks(),
			throttle: globalAdaptiveThrottler.getReport(),
		},
		currentFocus,
		hosts,
		endpoints,
		plan: getAllPlanSteps(),
		traces: listTraceSummaries(getWorkspaceCwd(), 20),
	};
}

export function emitMatrixUpdate(source = "state_change"): void {
	pendingSource = source;
	if (debounceTimer) return;
	debounceTimer = setTimeout(() => {
		debounceTimer = null;
		flushLiveMatrix(pendingSource);
	}, 500);
	debounceTimer.unref?.();
}

export function flushLiveMatrix(source = "manual", explicitCwd?: string): LiveMatrixSnapshot | null {
	if (debounceTimer) {
		clearTimeout(debounceTimer);
		debounceTimer = null;
	}
	const snapshot = buildLiveMatrixSnapshot(source);
	const payload = JSON.stringify(snapshot, null, 2);
	const cwd = getWorkspaceCwd(explicitCwd);
	const targetFile = join(cwd, "pix-live-matrix.json");
	const tmpFile = join(cwd, `pix-live-matrix.${Date.now()}.${Math.random().toString(36).slice(2, 6)}.tmp`);
	try {
		writeFileSync(tmpFile, payload, "utf8");
		renameSync(tmpFile, targetFile);
		return snapshot;
	} catch {
		// 容错处理：Windows 下若目标文件被独占，重试一次同步覆盖
		try {
			writeFileSync(targetFile, payload, "utf8");
			return snapshot;
		} catch {
			return null;
		}
	} finally {
		try {
			rmSync(tmpFile, { force: true });
		} catch {}
	}
}

export function readLiveMatrixSnapshot(explicitCwd?: string): LiveMatrixSnapshot | null {
	try {
		const p = join(getWorkspaceCwd(explicitCwd), "pix-live-matrix.json");
		if (!existsSync(p)) return null;
		return JSON.parse(readFileSync(p, "utf8"));
	} catch {
		return null;
	}
}
