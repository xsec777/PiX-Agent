/**
 * asset-store.ts — Phase 3 双层资产真值库与证据索引分离存储引擎
 *
 * 核心职责：
 * 1. 正文/索引分离：将每个端点的完整 `evidenceRequest` / `evidenceResponse` / `testHistory` 下沉至
 *    `.pix/evidence/<ep_id>.json`，确保主状态快照 `pix-state.json` 体积长期受控且按需无损读取；
 * 2. 跨会话全局工作区资产库：同步维护 `.pix/workspace-assets.json`（Host / PivotSession / Credential / Endpoint 索引），
 *    支持跨会话按需继承与去重，并实时统计主机与接口资产覆盖率；
 * 3. 双 Profile 适配：`operator` 模式保留本地凭据明文，`public_ci` 自动执行脱敏裁剪。
 */

import { createHash } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type {
	CredentialNode,
	EndpointNode,
	EndpointStatus,
	HostNode,
	HostService,
	PivotSessionNode,
	TestRecord,
} from "./state.ts";
import { shouldMaskByDefault } from "./runtime-config.ts";

export interface EndpointEvidenceRecord {
	endpointId: string;
	url: string;
	method: EndpointNode["method"];
	status: EndpointStatus;
	vulnerabilities: string[];
	evidenceRequest?: string;
	evidenceResponse?: string;
	diffSignature?: string;
	testHistory: TestRecord[];
	updatedAt: string;
}

export interface WorkspaceCoverageReport {
	totalHosts: number;
	compromisedHosts: number;
	totalServices: number;
	hostsWithEndpoints: number;
	totalEndpoints: number;
	testedEndpoints: number;
	closedEndpoints: number;
	confirmedEndpoints: number;
	rejectedEndpoints: number;
	blockedEndpoints: number;
	endpointCoveragePercentage: number;
	hostCoveragePercentage: number;
}

export interface WorkspaceAssetsSnapshot {
	version: string;
	updatedAt: string;
	hosts: HostNode[];
	sessions: PivotSessionNode[];
	credentials: CredentialNode[];
	endpoints: EndpointNode[];
	coverage: WorkspaceCoverageReport;
}

const RESOLVED_STATUSES = new Set<EndpointStatus>(["confirmed", "rejected", "blocked"]);
const INLINE_EVIDENCE_PREVIEW_CHARS = 220;
const INLINE_HISTORY_TAIL = 2;

export function normalizeEndpointUrlKey(rawUrl: string): string {
	const trimmed = rawUrl.trim();
	if (!/^https?:\/\//i.test(trimmed)) return trimmed;
	try {
		const u = new URL(trimmed);
		u.hash = "";
		if ((u.protocol === "http:" && u.port === "80") || (u.protocol === "https:" && u.port === "443")) {
			u.port = "";
		}
		if (Array.from(u.searchParams.keys()).length > 1) {
			const sorted = Array.from(u.searchParams.entries()).sort(([a], [b]) => a.localeCompare(b));
			u.search = "";
			for (const [k, v] of sorted) u.searchParams.append(k, v);
		}
		return u.toString();
	} catch {
		return trimmed;
	}
}

export function sanitizeIdForFile(rawId: string): string {
	return rawId.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 80) || "ep_unknown";
}

function syncSleepMs(ms: number): void {
	try {
		Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
	} catch {}
}

/** 工作区文件临界区互斥锁，序列化 `.pix/workspace-assets.json` 的并发读改写防止丢失更新 */
function withWorkspaceAssetsLock<T>(cwd: string, fn: () => T): T {
	const lockFile = join(cwd, ".pix", ".workspace-assets.lock");
	const dir = dirname(lockFile);
	if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
	const deadline = Date.now() + 2000;
	let fd: number | null = null;
	while (fd === null) {
		try {
			fd = openSync(lockFile, "wx");
		} catch (err: any) {
			if (err?.code === "EEXIST") {
				try {
					const st = statSync(lockFile);
					if (Date.now() - st.mtimeMs > 5000) unlinkSync(lockFile);
				} catch {}
				if (Date.now() >= deadline) break;
				syncSleepMs(5);
			} else {
				break;
			}
		}
	}
	try {
		return fn();
	} finally {
		if (fd !== null) {
			try { closeSync(fd); } catch {}
			try { unlinkSync(lockFile); } catch {}
		}
	}
}

/** 原子写 JSON 文件（先写 .tmp 再 rename，带 Windows 句柄短暂占用重试，防止并发/断电撕裂） */
export function atomicWriteJsonFile(targetFile: string, data: unknown): void {
	const dir = dirname(targetFile);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true });
	}
	const payload = JSON.stringify(data, null, 2);
	const tmpFile = `${targetFile}.${Date.now()}.${Math.random().toString(36).slice(2, 6)}.tmp`;
	try {
		writeFileSync(tmpFile, payload, "utf8");
		for (let attempt = 0; attempt < 3; attempt++) {
			try {
				renameSync(tmpFile, targetFile);
				return;
			} catch (err: any) {
				if (attempt < 2 && (err?.code === "EPERM" || err?.code === "EBUSY" || err?.code === "EACCES")) {
					syncSleepMs(10);
					continue;
				}
				throw err;
			}
		}
	} catch {
		writeFileSync(targetFile, payload, "utf8");
	} finally {
		try {
			rmSync(tmpFile, { force: true });
		} catch {}
	}
}

function getEvidenceRelPath(endpointId: string, method = "GET", url = ""): string {
	const base = sanitizeIdForFile(endpointId);
	if (!url) return `.pix/evidence/${base}.json`;
	const norm = `${method.toUpperCase()} ${normalizeEndpointUrlKey(url)}`;
	const hash = createHash("sha256").update(norm).digest("hex").slice(0, 8);
	return `.pix/evidence/${base}_${hash}.json`;
}

function getWorkspaceAssetsPath(cwd = process.cwd()): string {
	return join(cwd, ".pix", "workspace-assets.json");
}

function truncatePreview(text: string | undefined, maxChars: number, relPath?: string): string | undefined {
	if (!text) return undefined;
	if (text.length <= maxChars) return text;
	const suffix = relPath ? ` …[offloaded -> ${relPath}]` : " …[truncated]";
	return text.slice(0, maxChars) + suffix;
}

function isPreviewOffloaded(text: string | undefined): boolean {
	return typeof text === "string" && text.includes("…[offloaded -> .pix/evidence/");
}

function maskCredSecret(value: string): string {
	return value.length > 8 ? `${value.slice(0, 4)}...${value.slice(-4)}` : "******";
}

/**
 * 将单个端点的完整请求/响应证据及全部 testHistory 落盘至 `.pix/evidence/<ep_id>.json`
 */
export function offloadEndpointEvidence(ep: EndpointNode, cwd = process.cwd()): string | undefined {
	const hasEvidence =
		Boolean(ep.evidenceRequest && !isPreviewOffloaded(ep.evidenceRequest)) ||
		Boolean(ep.evidenceResponse && !isPreviewOffloaded(ep.evidenceResponse)) ||
		(Array.isArray(ep.testHistory) && ep.testHistory.length > 0);
	if (!hasEvidence) {
		return ep.evidenceFile;
	}

	const relPath = ep.evidenceFile || getEvidenceRelPath(ep.id, ep.method, ep.url);
	const fullPath = join(cwd, relPath);
	const existing = readEvidenceFileDirect(fullPath);

	// 合并防丢失：若内存中已有截断占位符则保留已有完整磁盘原文
	const mergedReq =
		ep.evidenceRequest && !isPreviewOffloaded(ep.evidenceRequest)
			? ep.evidenceRequest
			: existing?.evidenceRequest ?? ep.evidenceRequest;
	const mergedResp =
		ep.evidenceResponse && !isPreviewOffloaded(ep.evidenceResponse)
			? ep.evidenceResponse
			: existing?.evidenceResponse ?? ep.evidenceResponse;

	const memHistory = Array.isArray(ep.testHistory) ? ep.testHistory : [];
	const diskHistory = existing?.testHistory ?? [];
	const mergedHistory = memHistory.length >= diskHistory.length ? memHistory : diskHistory;

	const record: EndpointEvidenceRecord = {
		endpointId: ep.id,
		url: ep.url,
		method: ep.method,
		status: ep.status,
		vulnerabilities: ep.vulnerabilities ?? [],
		evidenceRequest: mergedReq,
		evidenceResponse: mergedResp,
		diffSignature: ep.diffSignature ?? existing?.diffSignature,
		testHistory: mergedHistory,
		updatedAt: new Date().toISOString(),
	};

	atomicWriteJsonFile(fullPath, record);
	ep.evidenceFile = relPath;
	return relPath;
}

function readEvidenceFileDirect(fullPath: string): EndpointEvidenceRecord | null {
	try {
		if (!existsSync(fullPath)) return null;
		const parsed = JSON.parse(readFileSync(fullPath, "utf8")) as EndpointEvidenceRecord;
		if (!parsed || typeof parsed !== "object" || !parsed.endpointId) return null;
		return parsed;
	} catch {
		return null;
	}
}

/**
 * 按端点 ID 或 URL 从 `.pix/evidence/` 加载完整无损证据记录
 */
export function loadEndpointEvidence(idOrUrl: string, cwd = process.cwd(), expectedUrl?: string): EndpointEvidenceRecord | null {
	const evidenceDir = join(cwd, ".pix", "evidence");
	if (!existsSync(evidenceDir)) return null;
	const normTarget = normalizeEndpointUrlKey(idOrUrl);
	const normExpected = expectedUrl ? normalizeEndpointUrlKey(expectedUrl) : undefined;

	for (const entry of readdirSync(evidenceDir)) {
		if (!entry.endsWith(".json")) continue;
		const rec = readEvidenceFileDirect(join(evidenceDir, entry));
		if (!rec) continue;
		const urlMatches =
			rec.url === idOrUrl || normalizeEndpointUrlKey(rec.url) === normTarget;
		const idMatches = rec.endpointId === idOrUrl && (!normExpected || normalizeEndpointUrlKey(rec.url) === normExpected);
		if (urlMatches || idMatches) {
			return rec;
		}
	}
	return null;
}

/**
 * 将内存 EndpointNode 下沉证据并返回适合写入 `pix-state.json` / `workspace-assets.json` 的紧凑索引副本
 */
export function compactEndpointForIndex(ep: EndpointNode, cwd = process.cwd()): EndpointNode {
	const relPath = offloadEndpointEvidence(ep, cwd) || ep.evidenceFile;
	const tailHistory = (ep.testHistory ?? []).slice(-INLINE_HISTORY_TAIL).map((rec) => ({
		...rec,
		requestSnippet: truncatePreview(rec.requestSnippet, 140),
		responseSnippet: truncatePreview(rec.responseSnippet, 140),
	}));

	return {
		...ep,
		evidenceFile: relPath,
		evidenceRequest: truncatePreview(ep.evidenceRequest, INLINE_EVIDENCE_PREVIEW_CHARS, relPath),
		evidenceResponse: truncatePreview(ep.evidenceResponse, INLINE_EVIDENCE_PREVIEW_CHARS, relPath),
		testHistory: tailHistory,
	};
}

/**
 * 按需融合内存节点与 `.pix/evidence/` 磁盘完整报文（保证 get_endpoint_detail 与 Ground Truth 导出 0 数据丢失）
 */
export function hydrateEndpointDetail(ep: EndpointNode, cwd = process.cwd()): EndpointNode {
	const directFile = ep.evidenceFile ? readEvidenceFileDirect(join(cwd, ep.evidenceFile)) : null;
	const ev =
		(directFile && normalizeEndpointUrlKey(directFile.url) === normalizeEndpointUrlKey(ep.url) ? directFile : null) ??
		loadEndpointEvidence(ep.url, cwd, ep.url) ??
		loadEndpointEvidence(ep.id, cwd, ep.url);
	if (!ev) return ep;

	const mergedReq =
		ep.evidenceRequest && !isPreviewOffloaded(ep.evidenceRequest)
			? ep.evidenceRequest
			: ev.evidenceRequest ?? ep.evidenceRequest;
	const mergedResp =
		ep.evidenceResponse && !isPreviewOffloaded(ep.evidenceResponse)
			? ep.evidenceResponse
			: ev.evidenceResponse ?? ep.evidenceResponse;
	const mergedHistory =
		(ev.testHistory?.length ?? 0) >= (ep.testHistory?.length ?? 0) ? ev.testHistory : ep.testHistory;

	return {
		...ep,
		evidenceFile: ep.evidenceFile || getEvidenceRelPath(ev.endpointId, ev.method, ev.url),
		evidenceRequest: mergedReq,
		evidenceResponse: mergedResp,
		diffSignature: ep.diffSignature ?? ev.diffSignature,
		testHistory: mergedHistory ?? [],
	};
}

/**
 * 计算工作区主机/服务/接口覆盖率指标
 */
export function computeWorkspaceCoverage(
	hosts: readonly HostNode[],
	endpoints: readonly EndpointNode[],
): WorkspaceCoverageReport {
	const endpointHosts = new Set<string>();
	for (const ep of endpoints) {
		try {
			const u = new URL(ep.url);
			endpointHosts.add(u.hostname.toLowerCase());
			endpointHosts.add(u.host.toLowerCase());
		} catch {}
	}

	let hostsWithEndpoints = 0;
	let totalServices = 0;
	let compromisedHosts = 0;
	for (const h of hosts) {
		totalServices += (h.services ?? []).length;
		if (h.isCompromised) compromisedHosts++;
		const names = [...(h.ips ?? []), h.hostname].filter((x): x is string => Boolean(x)).map((x) => x.toLowerCase());
		if (names.some((n) => endpointHosts.has(n))) {
			hostsWithEndpoints++;
		}
	}

	const totalEndpoints = endpoints.length;
	const testedEndpoints = endpoints.filter((e) => (e.testedTimes || 0) > 0 || RESOLVED_STATUSES.has(e.status)).length;
	const confirmedEndpoints = endpoints.filter((e) => e.status === "confirmed").length;
	const rejectedEndpoints = endpoints.filter((e) => e.status === "rejected").length;
	const blockedEndpoints = endpoints.filter((e) => e.status === "blocked").length;
	const closedEndpoints = confirmedEndpoints + rejectedEndpoints + blockedEndpoints;

	const endpointCoveragePercentage =
		totalEndpoints > 0 ? Number.parseFloat(((closedEndpoints / totalEndpoints) * 100).toFixed(1)) : 0;
	const hostCoveragePercentage =
		hosts.length > 0 ? Number.parseFloat(((hostsWithEndpoints / hosts.length) * 100).toFixed(1)) : 0;

	return {
		totalHosts: hosts.length,
		compromisedHosts,
		totalServices,
		hostsWithEndpoints,
		totalEndpoints,
		testedEndpoints,
		closedEndpoints,
		confirmedEndpoints,
		rejectedEndpoints,
		blockedEndpoints,
		endpointCoveragePercentage,
		hostCoveragePercentage,
	};
}

function mergeHostNodes(existingList: HostNode[], incomingList: HostNode[]): HostNode[] {
	const out = existingList.map((h) => ({ ...h, ips: [...(h.ips ?? [])], services: [...(h.services ?? [])] }));
	for (const h of incomingList) {
		const idx = out.findIndex(
			(x) => x.id === h.id || (h.hostname && x.hostname === h.hostname) || x.ips.some((ip) => h.ips.includes(ip)),
		);
		if (idx < 0) {
			out.push({ ...h, ips: [...h.ips], services: [...(h.services ?? [])] });
			continue;
		}
		const target = out[idx];
		const ipSet = new Set([...target.ips, ...h.ips]);
		const svcMap = new Map<number, HostService>();
		for (const s of target.services) svcMap.set(s.port, s);
		for (const s of h.services ?? []) svcMap.set(s.port, { ...svcMap.get(s.port), ...s });
		out[idx] = {
			...target,
			hostname: h.hostname || target.hostname,
			os: h.os || target.os,
			domain: h.domain || target.domain,
			networkScope: h.networkScope || target.networkScope,
			isDC: Boolean(target.isDC || h.isDC),
			isCompromised: Boolean(target.isCompromised || h.isCompromised),
			compromiseVector: h.compromiseVector || target.compromiseVector,
			ips: Array.from(ipSet),
			services: Array.from(svcMap.values()).sort((a, b) => a.port - b.port),
		};
	}
	return out;
}

function mergeCredentials(existingList: CredentialNode[], incomingList: CredentialNode[]): CredentialNode[] {
	const maskSecrets = shouldMaskByDefault();
	const out = existingList.map((c) => ({ ...c, validTargets: [...(c.validTargets ?? [])] }));
	for (const c of incomingList) {
		const storedVal = maskSecrets ? maskCredSecret(c.value) : c.value;
		const dup = out.find(
			(x) =>
				x.id === c.id ||
				(x.account === c.account &&
					(x.domain || "") === (c.domain || "") &&
					x.type === c.type &&
					(x.value === storedVal || x.value === c.value)),
		);
		if (dup) {
			dup.validTargets = Array.from(new Set([...(dup.validTargets ?? []), ...(c.validTargets ?? [])]));
			continue;
		}
		out.push({
			...c,
			value: storedVal,
			validTargets: [...(c.validTargets ?? [])],
		});
	}
	return out;
}

function mergeCompactEndpoints(
	existingList: EndpointNode[],
	incomingCompact: EndpointNode[],
): EndpointNode[] {
	const out = existingList.map((e) => ({ ...e }));
	for (const ep of incomingCompact) {
		const key = normalizeEndpointUrlKey(ep.url);
		const idx = out.findIndex((x) => normalizeEndpointUrlKey(x.url) === key && x.method === ep.method);
		if (idx < 0) {
			out.push(ep);
			continue;
		}
		const prev = out[idx];
		const params = Array.from(new Set([...(prev.params ?? []), ...(ep.params ?? [])]));
		const vulns = Array.from(new Set([...(prev.vulnerabilities ?? []), ...(ep.vulnerabilities ?? [])]));
		// 若已有终态（如 confirmed）则绝不被较低状态回退覆盖；否则以更新态为准
		const status =
			RESOLVED_STATUSES.has(prev.status) && !RESOLVED_STATUSES.has(ep.status) ? prev.status : ep.status;
		out[idx] = {
			...prev,
			...ep,
			id: prev.id,
			params: params.length > 0 ? params : undefined,
			vulnerabilities: vulns.length > 0 ? vulns : undefined,
			status,
			testedTimes: Math.max(prev.testedTimes || 0, ep.testedTimes || 0),
			evidenceFile: ep.evidenceFile || prev.evidenceFile,
		};
	}
	return out;
}

export function readWorkspaceAssets(cwd = process.cwd()): WorkspaceAssetsSnapshot {
	const filePath = getWorkspaceAssetsPath(cwd);
	if (existsSync(filePath)) {
		try {
			const raw = JSON.parse(readFileSync(filePath, "utf8")) as Partial<WorkspaceAssetsSnapshot>;
			const hosts = Array.isArray(raw.hosts) ? raw.hosts : [];
			const sessions = Array.isArray(raw.sessions) ? raw.sessions : [];
			const credentials = Array.isArray(raw.credentials) ? raw.credentials : [];
			const endpoints = Array.isArray(raw.endpoints) ? raw.endpoints : [];
			return {
				version: raw.version || "3.0",
				updatedAt: raw.updatedAt || new Date().toISOString(),
				hosts,
				sessions,
				credentials,
				endpoints,
				coverage: computeWorkspaceCoverage(hosts, endpoints),
			};
		} catch {}
	}
	return {
		version: "3.0",
		updatedAt: new Date().toISOString(),
		hosts: [],
		sessions: [],
		credentials: [],
		endpoints: [],
		coverage: computeWorkspaceCoverage([], []),
	};
}

/**
 * 将当前会话的资产真值同步写入 `.pix/workspace-assets.json`（先紧凑化下沉证据正文）
 */
export function syncWorkspaceAssets(
	input: {
		hosts: HostNode[];
		sessions: PivotSessionNode[];
		credentials: CredentialNode[];
		endpoints: EndpointNode[];
	},
	cwd = process.cwd(),
): WorkspaceAssetsSnapshot {
	return withWorkspaceAssetsLock(cwd, () => {
		const existing = readWorkspaceAssets(cwd);
		const compactIncomingEndpoints = input.endpoints.map((ep) => compactEndpointForIndex(ep, cwd));

		const mergedHosts = mergeHostNodes(existing.hosts, input.hosts);
		const sessMap = new Map<string, PivotSessionNode>();
		for (const s of existing.sessions) sessMap.set(s.id, s);
		for (const s of input.sessions) sessMap.set(s.id, s);
		const mergedSessions = Array.from(sessMap.values());
		const mergedCredentials = mergeCredentials(existing.credentials, input.credentials);
		const mergedEndpoints = mergeCompactEndpoints(existing.endpoints, compactIncomingEndpoints);
		const coverage = computeWorkspaceCoverage(mergedHosts, mergedEndpoints);

		const snapshot: WorkspaceAssetsSnapshot = {
			version: "3.0",
			updatedAt: new Date().toISOString(),
			hosts: mergedHosts,
			sessions: mergedSessions,
			credentials: mergedCredentials,
			endpoints: mergedEndpoints,
			coverage,
		};

		atomicWriteJsonFile(getWorkspaceAssetsPath(cwd), snapshot);
		return snapshot;
	});
}
