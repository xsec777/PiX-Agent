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

/**
 * 若主会话挂载了大量外部 MCP 工具且配置允许，主动激活内置 `tool_search` 工具以节约上下文 Token
 */
export function applyHostToolSearchPolicy(pi: ExtensionAPI): boolean {
	try {
		if (typeof pi.getAllTools !== "function" || typeof pi.getActiveTools !== "function" || typeof pi.setActiveTools !== "function") {
			return false;
		}
		const cfg = getRuntimeConfig();
		if (cfg.toolSearch === "off") return false;

		const allTools = pi.getAllTools();
		const hasToolSearch = allTools.some((t) => t.name === "tool_search");
		if (!hasToolSearch) return false;

		const hasExternalMcp = allTools.some((t) => t.name.startsWith("mcp__"));
		const shouldActivate =
			cfg.toolSearch === "on" ||
			(cfg.toolSearch === "auto" && hasExternalMcp && allTools.length >= cfg.toolSearchMinTools);
		if (!shouldActivate) return false;

		const active = pi.getActiveTools();
		if (!active.includes("tool_search")) {
			pi.setActiveTools([...active, "tool_search"]);
			return true;
		}
		return false;
	} catch {
		return false;
	}
}
