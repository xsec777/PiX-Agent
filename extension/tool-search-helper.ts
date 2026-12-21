/**
 * tool-search-helper.ts — Pi 1.5 原生工具延迟加载适配器 (createToolSearchExtension)
 *
 * 核心职责：
 * 1. 当隔离 Worker 或外部 MCP 挂载导致工具总数 >= minToolsThreshold 时，启用 `createToolSearchExtension()`
 *    执行 BM25 按需检索激活 (`exposure: "deferred"`)，显著压缩每轮 System Prompt Tool Schema Token；
 * 2. 始终保留高频核心工具为 `"direct"`，确保首轮探测零额外检索往返；
 * 3. 兼容主控会话与旧版测试 Mock（安全检测 `getAllTools` / `setActiveTools`）。
 */

import {
	createToolSearchExtension,
	DefaultResourceLoader,
	SettingsManager,
	type ExtensionAPI,
	type LoadExtensionsResult,
	type ResourceLoader,
	type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { getRuntimeConfig } from "./runtime-config.ts";

export const DEFAULT_WORKER_ALWAYS_VISIBLE_TOOLS = new Set([
	"cli_exec",
	"exec_probe",
	"verify_finding",
	"mutate_payload",
	"toolbox",
	"get_artifact",
	"worker_submit",
]);

export interface PreparedWorkerToolSearch {
	enabled: boolean;
	tools: ToolDefinition<any, any>[];
	initialToolNames: string[];
	attachToLoader: (loader: ResourceLoader) => void;
}

/**
 * 为隔离 Worker 子会话准备 `tool_search` 按需延迟加载装备
 */
export async function prepareWorkerToolSearch(options: {
	cwd: string;
	agentDir: string;
	tools: ToolDefinition<any, any>[];
	alwaysVisible?: ReadonlySet<string>;
	enableToolSearch?: boolean;
	minToolsThreshold?: number;
}): Promise<PreparedWorkerToolSearch> {
	const threshold = options.minToolsThreshold ?? 12;
	const names = options.tools.map((t) => t.name);
	const shouldEnable =
		options.enableToolSearch === true ||
		(options.enableToolSearch !== false && options.tools.length >= threshold);

	if (!shouldEnable || names.includes("tool_search")) {
		return {
			enabled: false,
			tools: options.tools,
			initialToolNames: names,
			attachToLoader: () => {},
		};
	}

	const visible = options.alwaysVisible ?? DEFAULT_WORKER_ALWAYS_VISIBLE_TOOLS;
	const extLoader = new DefaultResourceLoader({
		cwd: options.cwd,
		agentDir: options.agentDir,
		settingsManager: SettingsManager.inMemory(),
		noExtensions: true,
		noSkills: true,
		noPromptTemplates: true,
		noThemes: true,
		noContextFiles: true,
		extensionFactories: [createToolSearchExtension()],
		disabledBuiltinExtensions: ["mcp", "codemode"],
	});
	await extLoader.reload();
	const extResult: LoadExtensionsResult = extLoader.getExtensions();
	if (extResult.errors.length > 0) {
		return {
			enabled: false,
			tools: options.tools,
			initialToolNames: names,
			attachToLoader: () => {},
		};
	}

	const mappedTools = options.tools.map((tool) => ({
		...tool,
		exposure: visible.has(tool.name) ? ("direct" as const) : ("deferred" as const),
	}));

	return {
		enabled: true,
		tools: mappedTools,
		initialToolNames: ["+tool_search"],
		attachToLoader: (loader: ResourceLoader) => {
			loader.getExtensions = () => extResult;
		},
	};
}

export const HOST_DEFERRED_TOOL_NAMES = new Set([
	"spawn_worker",
	"dispatch_workers",
	"worker_submit",
	"manage_plan",
	"import_api_recon",
	"inherit_assets",
	"search_traces",
	"get_endpoint_detail",
	"retest_finding",
	"analyze_credential_target",
	"pivot_exec",
	"export_facts",
	"exec_status",
	"exec_kill",
	"exec_list",
]);

/**
 * 为主控会话配置真实延迟加载（`tool_search`）：
 * - 当工具总规模达到阈值（包含 PiX 自身工具与外部 MCP）或显式开启时，激活 `tool_search` 并卸载低频/延迟工具出首轮 Schema；
 * - 若未配置 `tool_search` 或显式关闭 (`toolSearch=off`)，则兜底激活全部已登记工具避免不可达。
 */
export function applyHostToolSearchPolicy(pi: ExtensionAPI): boolean {
	try {
		if (typeof pi.getAllTools !== "function" || typeof pi.getActiveTools !== "function" || typeof pi.setActiveTools !== "function") {
			return false;
		}
		const cfg = getRuntimeConfig();
		const allTools = pi.getAllTools();
		const allToolNames = new Set(allTools.map((t) => t.name));
		const hasToolSearch = allToolNames.has("tool_search");
		const active = pi.getActiveTools();

		if (cfg.toolSearch === "off" || !hasToolSearch) {
			const missingPiXDeferred = allTools
				.filter((t) => HOST_DEFERRED_TOOL_NAMES.has(t.name) && !active.includes(t.name))
				.map((t) => t.name);
			if (missingPiXDeferred.length > 0) {
				pi.setActiveTools([...active, ...missingPiXDeferred]);
				return true;
			}
			return false;
		}

		const hasExternalMcp = allTools.some((t) => t.name.startsWith("mcp__"));
		const hasDeferredTools = allTools.some((t) => t.exposure === "deferred" || HOST_DEFERRED_TOOL_NAMES.has(t.name));
		const shouldActivate =
			cfg.toolSearch === "on" ||
			(cfg.toolSearch === "auto" && (hasExternalMcp || hasDeferredTools || allTools.length >= cfg.toolSearchMinTools));
		if (!shouldActivate) return false;

		const deferredSet = new Set(
			allTools
				.filter((t) => t.exposure === "deferred" || t.exposure === "codemode" || HOST_DEFERRED_TOOL_NAMES.has(t.name))
				.map((t) => t.name),
		);
		const nextActive = active.filter((name) => !deferredSet.has(name));
		if (!nextActive.includes("tool_search")) {
			nextActive.push("tool_search");
		}
		if (
			nextActive.length !== active.length ||
			nextActive.some((name, idx) => active[idx] !== name)
		) {
			pi.setActiveTools(nextActive);
			return true;
		}
		return false;
	} catch {
		return false;
	}
}
