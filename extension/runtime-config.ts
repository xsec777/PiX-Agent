/**
 * runtime-config.ts — PiX 统一运行时配置与双环境 Profile 控制中心
 *
 * 核心职责：
 * 1. 统一解析扩展目录 pix-config.json 与环境变量覆盖（消除跨模块重复读配置）；
 * 2. 支持双环境 Profile：
 *    - "public_ci"（开源发布安全默认）：默认启用凭据与 PII 全链路脱敏输出；
 *    - "operator"（本地实战模式，通过 PIX_PROFILE=operator 或 pix-config.json 显式开启）：保留完整凭据与原始证据；
 * 3. 提供异步长任务默认等待时长、硬超时上限与输出缓冲限制等统一配置。
 */

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export type PixProfile = "operator" | "public_ci";

export type ToolSearchMode = "auto" | "on" | "off";

export interface PixConfigFile {
	profile?: string;
	toolsRoot?: string;
	externalToolRegistryPath?: string;
	externalRoots?: Record<string, string>;
	py310?: string;
	defaultBgWaitMs?: number;
	bgHardTimeoutMs?: number;
	maxBgOutputBytes?: number;
	toolSearch?: string;
	toolSearchMinTools?: number;
}

export interface PixRuntimeConfig {
	readonly profile: PixProfile;
	readonly toolsRoot: string;
	readonly externalToolRegistryPath?: string;
	readonly externalRoots?: Readonly<Record<string, string>>;
	readonly py310?: string;
	readonly defaultBgWaitMs: number;
	readonly bgHardTimeoutMs: number;
	readonly maxBgOutputBytes: number;
	readonly toolSearch: ToolSearchMode;
	readonly toolSearchMinTools: number;
}

const EXT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_BG_WAIT_MS = 25_000;
const DEFAULT_BG_HARD_TIMEOUT_MS = 600_000;
const DEFAULT_MAX_BG_OUTPUT_BYTES = 2 * 1024 * 1024;

function normalizeProfile(raw: unknown): PixProfile | null {
	if (typeof raw !== "string") return null;
	const v = raw.trim().toLowerCase();
	if (v === "operator" || v === "local") return "operator";
	if (v === "public_ci" || v === "public" || v === "opensource") return "public_ci";
	return null;
}

function clampPositiveInt(raw: unknown, fallback: number, min: number, max: number): number {
	const num = typeof raw === "number" ? raw : typeof raw === "string" ? Number.parseInt(raw, 10) : Number.NaN;
	if (!Number.isFinite(num) || num < min) return fallback;
	return Math.min(Math.trunc(num), max);
}

/** 读取扩展目录 pix-config.json（支持通过 configPath 注入便于测试） */
export function readPixConfigFile(configPath = join(EXT_DIR, "pix-config.json")): PixConfigFile {
	try {
		if (!existsSync(configPath)) return {};
		const parsed = JSON.parse(readFileSync(configPath, "utf8"));
		return parsed && typeof parsed === "object" ? (parsed as PixConfigFile) : {};
	} catch {
		return {};
	}
}

function normalizeToolSearchMode(raw: unknown): ToolSearchMode | null {
	if (typeof raw !== "string") return null;
	const v = raw.trim().toLowerCase();
	if (v === "on" || v === "true" || v === "1") return "on";
	if (v === "off" || v === "false" || v === "0") return "off";
	if (v === "auto") return "auto";
	return null;
}

/** 解析当前激活 Profile（PIX_PROFILE 环境变量优先于 pix-config.json，默认 public_ci 安全模式） */
export function resolvePixProfile(
	env: NodeJS.ProcessEnv = process.env,
	fileCfg: PixConfigFile = readPixConfigFile(),
): PixProfile {
	return normalizeProfile(env.PIX_PROFILE) ?? normalizeProfile(fileCfg.profile) ?? "public_ci";
}

export function getPixProfile(): PixProfile {
	return resolvePixProfile();
}

/** 是否应在默认导出路径开启脱敏（operator 本地实战默认 false，public_ci 默认 true） */
export function shouldMaskByDefault(profile: PixProfile = getPixProfile()): boolean {
	return profile === "public_ci";
}

function resolveExternalRegistryPath(env: NodeJS.ProcessEnv, fileCfg: PixConfigFile): string | undefined {
	const raw = env.PIX_CLI_REGISTRY ?? fileCfg.externalToolRegistryPath;
	if (raw !== undefined) {
		const trimmed = String(raw).trim();
		if (!trimmed || ["off", "none", "false", "0"].includes(trimmed.toLowerCase())) {
			return undefined;
		}
		return trimmed;
	}
	const candidates = [
		join(EXT_DIR, "..", "skills", "xt", "mcp-servers", "pentest-cli-gateway", "cli_registry.json"),
		join(homedir(), ".gemini", "config", "skills", "xt", "mcp-servers", "pentest-cli-gateway", "cli_registry.json"),
		join(homedir(), ".pix", "cli_registry.json"),
	];
	return candidates.find((p) => existsSync(p));
}

/** 解析全量运行时配置快照 */
export function getRuntimeConfig(
	env: NodeJS.ProcessEnv = process.env,
	fileCfg: PixConfigFile = readPixConfigFile(),
): PixRuntimeConfig {
	const externalRoots =
		fileCfg.externalRoots && typeof fileCfg.externalRoots === "object" && !Array.isArray(fileCfg.externalRoots)
			? { ...fileCfg.externalRoots }
			: undefined;
	return {
		profile: resolvePixProfile(env, fileCfg),
		toolsRoot: env.PIX_TOOLS_ROOT || fileCfg.toolsRoot || join(EXT_DIR, "..", "tools"),
		externalToolRegistryPath: resolveExternalRegistryPath(env, fileCfg),
		externalRoots,
		py310: env.PIX_PY310 || fileCfg.py310,
		defaultBgWaitMs: clampPositiveInt(env.PIX_BG_WAIT_MS ?? fileCfg.defaultBgWaitMs, DEFAULT_BG_WAIT_MS, 0, 120_000),
		bgHardTimeoutMs: clampPositiveInt(
			env.PIX_BG_HARD_TIMEOUT_MS ?? fileCfg.bgHardTimeoutMs,
			DEFAULT_BG_HARD_TIMEOUT_MS,
			1_000,
			3_600_000,
		),
		maxBgOutputBytes: clampPositiveInt(
			env.PIX_BG_MAX_OUTPUT_BYTES ?? fileCfg.maxBgOutputBytes,
			DEFAULT_MAX_BG_OUTPUT_BYTES,
			8_192,
			16 * 1024 * 1024,
		),
		toolSearch: normalizeToolSearchMode(env.PIX_TOOL_SEARCH) ?? normalizeToolSearchMode(fileCfg.toolSearch) ?? "auto",
		toolSearchMinTools: clampPositiveInt(
			env.PIX_TOOL_SEARCH_MIN ?? fileCfg.toolSearchMinTools,
			20,
			5,
			200,
		),
	};
}
