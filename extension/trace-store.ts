/**
 * trace-store.ts — 跨 Worker 与执行产物轨迹落盘及全文检索引擎 (.pix/traces + .pix/artifacts)
 *
 * 核心职责：
 * 1. 记录隔离 Worker 与主控终端工具的过程轨迹（命令、报错指纹、响应头、提取 URL、看门狗事件）至 `.pix/traces/<workerId>.jsonl`；
 * 2. 提供跨文件全文检索 `searchTraces()`，同时扫描 `.pix/traces/*.jsonl` 与 `.pix/artifacts/*.log`；
 * 3. 打通 Worker 间及 Planner 主控之间“未写入正式 Fact 节点的中间过程观察”，辅助位置变换与隐蔽线索挖掘。
 */

import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { redactEvidenceRequest } from "./redaction.ts";
import { runResponseHygieneGate } from "./pii-masker.ts";
import { shouldMaskByDefault } from "./runtime-config.ts";
import { sanitizeIdForFile } from "./asset-store.ts";

export type TraceSourceKind = "worker" | "planner" | "exec";
export type TraceEventKind =
	| "started"
	| "tool_call"
	| "tool_result"
	| "probe_output"
	| "submitted"
	| "watchdog"
	| "escalating"
	| "error"
	| "completed";

export interface TraceEntry {
	timestamp: string;
	source: TraceSourceKind;
	workerId: string;
	endpointId?: string;
	targetUrl?: string;
	toolName?: string;
	kind: TraceEventKind;
	command?: string;
	artifactPath?: string;
	content: string;
}

export interface TraceSearchOptions {
	query: string;
	regex?: boolean;
	scope?: "all" | "workers" | "artifacts";
	workerId?: string;
	endpointId?: string;
	limit?: number;
	contextLines?: number;
	cwd?: string;
}

export interface TraceSearchHit {
	sourceType: "worker_trace" | "artifact";
	file: string;
	workerId?: string;
	endpointId?: string;
	targetUrl?: string;
	kind?: TraceEventKind;
	toolName?: string;
	timestamp?: string;
	lineNumber: number;
	matchedLine: string;
	snippet: string;
}

export interface TraceSearchResult {
	query: string;
	scope: "all" | "workers" | "artifacts";
	filesScanned: number;
	totalMatches: number;
	truncated: boolean;
	hits: TraceSearchHit[];
}

export interface TraceFileSummary {
	workerId: string;
	file: string;
	endpointId?: string;
	targetUrl?: string;
	entryCount: number;
	lastTimestamp?: string;
	sizeBytes: number;
}

const MAX_TRACE_CONTENT_CHARS = 16 * 1024;

function ensureTracesDir(cwd = process.cwd()): string {
	const dir = join(cwd, ".pix", "traces");
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true });
	}
	return dir;
}

function escapeRegExp(text: string): string {
	return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildMatcher(query: string, useRegex: boolean): RegExp {
	if (!useRegex) {
		return new RegExp(escapeRegExp(query), "i");
	}
	try {
		return new RegExp(query, "i");
	} catch {
		return new RegExp(escapeRegExp(query), "i");
	}
}

function clipContent(text: string): string {
	if (text.length <= MAX_TRACE_CONTENT_CHARS) return text;
	const omitted = text.length - MAX_TRACE_CONTENT_CHARS;
	return `${text.slice(0, MAX_TRACE_CONTENT_CHARS)}\n…[trace truncated ${omitted} chars; check artifactPath if saved]`;
}

/**
 * 追加一条结构化轨迹记录到 `.pix/traces/<workerId>.jsonl`
 */
export function recordTrace(
	input: Omit<TraceEntry, "timestamp"> & { timestamp?: string },
	cwd = process.cwd(),
): string | null {
	try {
		const dir = ensureTracesDir(cwd);
		const safeWorker = sanitizeIdForFile(input.workerId || "planner_shell");
		const relPath = `.pix/traces/${safeWorker}.jsonl`;
		const fullPath = join(dir, `${safeWorker}.jsonl`);
		const mask = shouldMaskByDefault();
		const sanitizedCommand = input.command && mask ? redactEvidenceRequest(input.command) : input.command;
		const rawContent = clipContent(String(input.content ?? ""));
		const sanitizedContent = mask ? runResponseHygieneGate(rawContent).sanitized : rawContent;

		const entry: TraceEntry = {
			timestamp: input.timestamp || new Date().toISOString(),
			source: input.source,
			workerId: input.workerId,
			...(input.endpointId ? { endpointId: input.endpointId } : {}),
			...(input.targetUrl ? { targetUrl: input.targetUrl } : {}),
			...(input.toolName ? { toolName: input.toolName } : {}),
			kind: input.kind,
			...(sanitizedCommand ? { command: sanitizedCommand } : {}),
			...(input.artifactPath ? { artifactPath: input.artifactPath } : {}),
			content: sanitizedContent,
		};

		appendFileSync(fullPath, JSON.stringify(entry) + "\n", "utf8");
		return relPath;
	} catch {
		return null;
	}
}

/**
 * 列出当前工作区 `.pix/traces/` 下的轨迹文件摘要
 */
export function listTraceSummaries(cwd = process.cwd(), limit = 30): TraceFileSummary[] {
	const dir = join(cwd, ".pix", "traces");
	if (!existsSync(dir)) return [];

	const files = readdirSync(dir)
		.filter((f) => f.endsWith(".jsonl"))
		.map((f) => {
			const full = join(dir, f);
			let mtimeMs = 0;
			let sizeBytes = 0;
			try {
				const st = statSync(full);
				mtimeMs = st.mtimeMs;
				sizeBytes = st.size;
			} catch {}
			return { name: f, full, mtimeMs, sizeBytes };
		})
		.sort((a, b) => b.mtimeMs - a.mtimeMs)
		.slice(0, Math.max(1, limit));

	const summaries: TraceFileSummary[] = [];
	for (const f of files) {
		let workerId = f.name.replace(/\.jsonl$/, "");
		let endpointId: string | undefined;
		let targetUrl: string | undefined;
		let lastTimestamp: string | undefined;
		let entryCount = 0;
		try {
			const lines = readFileSync(f.full, "utf8")
				.split("\n")
				.map((l) => l.trim())
				.filter(Boolean);
			entryCount = lines.length;
			for (const line of lines) {
				try {
					const parsed = JSON.parse(line) as Partial<TraceEntry>;
					if (parsed.workerId) workerId = parsed.workerId;
					if (parsed.endpointId && !endpointId) endpointId = parsed.endpointId;
					if (parsed.targetUrl && !targetUrl) targetUrl = parsed.targetUrl;
					if (parsed.timestamp) lastTimestamp = parsed.timestamp;
				} catch {}
			}
		} catch {}
		summaries.push({
			workerId,
			file: `.pix/traces/${f.name}`,
			endpointId,
			targetUrl,
			entryCount,
			lastTimestamp,
			sizeBytes: f.sizeBytes,
		});
	}
	return summaries;
}

/**
 * 跨 `.pix/traces/` 与 `.pix/artifacts/` 执行全文关键词/正则检索
 */
export function searchTraces(options: TraceSearchOptions): TraceSearchResult {
	const cwd = options.cwd ?? process.cwd();
	const scope = options.scope ?? "all";
	const query = String(options.query ?? "").trim();
	const limit = Math.max(1, Math.min(options.limit ?? 25, 100));
	const contextLines = Math.max(0, Math.min(options.contextLines ?? 2, 5));

	if (!query) {
		return { query, scope, filesScanned: 0, totalMatches: 0, truncated: false, hits: [] };
	}

	const matcher = buildMatcher(query, options.regex === true);
	const hits: TraceSearchHit[] = [];
	let filesScanned = 0;
	let totalMatches = 0;
	let truncated = false;

	// 1. 检索 Worker / Planner 过程轨迹 (.pix/traces/*.jsonl)
	if (scope === "all" || scope === "workers") {
		const traceDir = join(cwd, ".pix", "traces");
		if (existsSync(traceDir)) {
			const files = readdirSync(traceDir)
				.filter((f) => f.endsWith(".jsonl"))
				.sort();
			for (const file of files) {
				const relPath = `.pix/traces/${file}`;
				if (options.workerId) {
					const expectedPrefix = sanitizeIdForFile(options.workerId);
					if (!file.startsWith(expectedPrefix) && file !== `${expectedPrefix}.jsonl`) continue;
				}
				filesScanned++;
				let raw = "";
				try {
					raw = readFileSync(join(traceDir, file), "utf8");
				} catch {
					continue;
				}
				const lines = raw.split("\n");
				for (let idx = 0; idx < lines.length; idx++) {
					const rawLine = lines[idx].trim();
					if (!rawLine) continue;
					let parsed: TraceEntry | null = null;
					try {
						parsed = JSON.parse(rawLine) as TraceEntry;
					} catch {
						// 兼容非 JSON 纯文本行
					}
					if (parsed) {
						if (options.workerId && parsed.workerId !== options.workerId) continue;
						if (options.endpointId && parsed.endpointId !== options.endpointId) continue;
						const searchable = [parsed.command, parsed.toolName, parsed.targetUrl, parsed.content]
							.filter(Boolean)
							.join("\n");
						if (!matcher.test(searchable)) continue;

						totalMatches++;
						if (hits.length < limit) {
							const contentLines = searchable.split("\n");
							const hitLineIdx = Math.max(0, contentLines.findIndex((cl) => matcher.test(cl)));
							const sliceStart = Math.max(0, hitLineIdx - contextLines);
							const sliceEnd = Math.min(contentLines.length, hitLineIdx + contextLines + 1);
							hits.push({
								sourceType: "worker_trace",
								file: relPath,
								workerId: parsed.workerId,
								endpointId: parsed.endpointId,
								targetUrl: parsed.targetUrl,
								kind: parsed.kind,
								toolName: parsed.toolName,
								timestamp: parsed.timestamp,
								lineNumber: idx + 1,
								matchedLine: (contentLines[hitLineIdx] || "").slice(0, 260),
								snippet: contentLines.slice(sliceStart, sliceEnd).join("\n").slice(0, 600),
							});
						} else {
							truncated = true;
						}
					} else if (matcher.test(rawLine)) {
						totalMatches++;
						if (hits.length < limit) {
							hits.push({
								sourceType: "worker_trace",
								file: relPath,
								lineNumber: idx + 1,
								matchedLine: rawLine.slice(0, 260),
								snippet: rawLine.slice(0, 600),
							});
						} else {
							truncated = true;
						}
					}
				}
			}
		}
	}

	// 2. 检索长输出石碑产物 (.pix/artifacts/*.log)
	if (scope === "all" || scope === "artifacts") {
		const artDir = join(cwd, ".pix", "artifacts");
		if (existsSync(artDir)) {
			const files = readdirSync(artDir)
				.filter((f) => f.endsWith(".log"))
				.sort();
			for (const file of files) {
				filesScanned++;
				const relPath = `.pix/artifacts/${file}`;
				let raw = "";
				try {
					raw = readFileSync(join(artDir, file), "utf8");
				} catch {
					continue;
				}
				const lines = raw.split("\n");
				for (let idx = 0; idx < lines.length; idx++) {
					const line = lines[idx];
					if (!matcher.test(line)) continue;
					totalMatches++;
					if (hits.length < limit) {
						const start = Math.max(0, idx - contextLines);
						const end = Math.min(lines.length, idx + contextLines + 1);
						hits.push({
							sourceType: "artifact",
							file: relPath,
							lineNumber: idx + 1,
							matchedLine: line.trim().slice(0, 260),
							snippet: lines.slice(start, end).join("\n").slice(0, 600),
						});
					} else {
						truncated = true;
					}
				}
			}
		}
	}

	return {
		query,
		scope,
		filesScanned,
		totalMatches,
		truncated,
		hits,
	};
}
