/**
 * model-tiering.ts — 本地 SmartTier / FastTier 配置选择与查询计数 (ADR 0003)
 *
 * 只返回内存配置副本，不读取用户模型配置、不切换宿主模型或调用模型服务。
 * 派发次数是配置查询次数；节约指标使用固定假设，不是实测 Token 或费用。
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import type { Api, Model } from "@earendil-works/pi-ai";
import type { ModelRegistry, ModelRuntime } from "@earendil-works/pi-coding-agent";

export type ModelTier = "SmartTier" | "FastTier";

export interface ModelTierConfig {
	readonly tier: ModelTier;
	readonly modelName: string;
	readonly provider?: string;
	readonly temperature?: number;
	readonly maxTokens?: number;
	readonly contextWindow?: number;
}

export interface ModelRouterConfig {
	smartModel?: Partial<ModelTierConfig>;
	fastModel?: Partial<ModelTierConfig>;
}

export interface ModelRouterMetrics {
	smartTierDispatches: number;
	fastTierDispatches: number;
	totalDispatches: number;
	isDualTierActive: boolean;
	estimatedTokenSavingsRatio: number; // 预期 Token 节约率 (0~1)
}

export class ModelRouter {
	private smartConfig: ModelTierConfig;
	private fastConfig: ModelTierConfig;

	private smartDispatches = 0;
	private fastDispatches = 0;

	constructor(config: ModelRouterConfig = {}) {
		const smart = config.smartModel ?? config.fastModel;
		const fast = config.fastModel ?? config.smartModel;
		this.smartConfig = {
			tier: "SmartTier",
			modelName: smart?.modelName ?? "smart-tier-flagship",
			provider: smart?.provider ?? (config.fastModel && !config.smartModel ? "deepseek" : "anthropic"),
			temperature: smart?.temperature ?? 0.2,
			maxTokens: smart?.maxTokens ?? 8192,
			contextWindow: smart?.contextWindow ?? 128000,
		};

		this.fastConfig = {
			tier: "FastTier",
			modelName: fast?.modelName ?? "fast-tier-speed",
			provider: fast?.provider ?? (config.smartModel && !config.fastModel ? "anthropic" : "deepseek"),
			temperature: fast?.temperature ?? 0.1,
			maxTokens: fast?.maxTokens ?? 4096,
			contextWindow: fast?.contextWindow ?? 64000,
		};
	}

	/**
	 * 获取指定档位的模型配置
	 */
	public getModelForTier(tier: ModelTier): ModelTierConfig {
		if (tier === "SmartTier") {
			this.smartDispatches++;
			return { ...this.smartConfig };
		}
		this.fastDispatches++;
		return { ...this.fastConfig };
	}

	/**
	 * 依据角色与当前任务阻抗智能解析适用的模型档位
	 */
	public resolveModelForRole(role: "planner" | "worker", options?: { forceSmartTier?: boolean }): ModelTierConfig {
		if (role === "planner" || options?.forceSmartTier === true) {
			return this.getModelForTier("SmartTier");
		}
		return this.getModelForTier("FastTier");
	}

	/**
	 * 检查当前是否真正配置了两个不同的模型 (双档工作模式)
	 */
	public isDualTierActive(): boolean {
		return this.smartConfig.modelName !== this.fastConfig.modelName || this.smartConfig.provider !== this.fastConfig.provider;
	}

	/**
	 * 动态更新指定档位的模型参数
	 */
	public configureTier(tier: ModelTier, update: Partial<Omit<ModelTierConfig, "tier">>): void {
		if (tier === "SmartTier") {
			this.smartConfig = { ...this.smartConfig, ...update };
		} else {
			this.fastConfig = { ...this.fastConfig, ...update };
		}
	}

	/**
	 * 获取模型路由器的调度指标与 Token 经济学预估
	 */
	public getMetrics(): ModelRouterMetrics {
		const total = this.smartDispatches + this.fastDispatches;
		// 固定 70% 假设仅用于示例计算；不测量真实 Token 或费用。
		const savingsRatio = total === 0 || !this.isDualTierActive() ? 0 : Math.round(((this.fastDispatches * 0.7) / total) * 100) / 100;
		return {
			smartTierDispatches: this.smartDispatches,
			fastTierDispatches: this.fastDispatches,
			totalDispatches: total,
			isDualTierActive: this.isDualTierActive(),
			estimatedTokenSavingsRatio: savingsRatio,
		};
	}

	/**
	 * 重置调度统计 (用于单测或重开战役)
	 */
	public reset(): void {
		this.smartDispatches = 0;
		this.fastDispatches = 0;
	}
}

// 导出全局单例
export const globalModelRouter = new ModelRouter();

interface PixSwarmModelEntry {
	provider?: string;
	modelId?: string;
}

interface PixSwarmConfigFile {
	subAgentModel?: PixSwarmModelEntry;
	fastModel?: PixSwarmModelEntry;
	smartModel?: PixSwarmModelEntry;
}

function readPixSwarmConfig(agentDir?: string): PixSwarmConfigFile | undefined {
	try {
		const baseDir = agentDir || join(homedir(), ".pi", "agent");
		const cfgPath = join(baseDir, "pix-swarm-config.json");
		if (!existsSync(cfgPath)) return undefined;
		const parsed = JSON.parse(readFileSync(cfgPath, "utf8")) as PixSwarmConfigFile;
		return parsed && typeof parsed === "object" ? parsed : undefined;
	} catch {
		return undefined;
	}
}

export interface ResolvePiModelOptions {
	modelRuntime?: ModelRuntime;
	modelRegistry?: ModelRegistry;
	fallbackModel?: Model<Api>;
	agentDir?: string;
	overrideProvider?: string;
	overrideModelId?: string;
	router?: ModelRouter;
}

export interface ResolvedPiModelSelection {
	tier: ModelTier;
	tierConfig: ModelTierConfig;
	model: Model<Api> | undefined;
	fallbackUsed: boolean;
	reason: string;
}

function findAvailableModel(
	available: readonly Model<Api>[],
	modelRuntime: ModelRuntime | undefined,
	modelRegistry: ModelRegistry | undefined,
	provider: string | undefined,
	modelId: string | undefined,
): Model<Api> | undefined {
	if (!modelId) return undefined;
	if (provider) {
		if (modelRuntime) {
			const direct = modelRuntime.getModel(provider, modelId);
			if (direct && modelRuntime.hasConfiguredAuth(direct.provider)) {
				return direct;
			}
		} else if (modelRegistry) {
			const direct = modelRegistry.find(provider, modelId);
			if (direct && modelRegistry.hasConfiguredAuth(direct)) {
				return direct;
			}
		}
		const exact = available.find((m) => m.provider === provider && m.id === modelId);
		if (exact) return exact;
	}
	return available.find((m) => m.id === modelId);
}

/**
 * 将 FastTier / SmartTier 逻辑档位解析为真实可调用的 Pi Model<Api> 实例。
 * 解析优先级：显式覆盖 -> 宿主 pix-swarm-config.json -> Router 档位配置 -> fallbackModel -> 首个可用已鉴权模型。
 */
export function resolvePiModelForTier(
	tier: ModelTier,
	options: ResolvePiModelOptions = {},
): ResolvedPiModelSelection {
	const router = options.router ?? globalModelRouter;
	const baseConfig = router.getModelForTier(tier);
	const swarmCfg = readPixSwarmConfig(options.agentDir);
	const swarmEntry = tier === "SmartTier" ? swarmCfg?.smartModel : swarmCfg?.fastModel ?? swarmCfg?.subAgentModel;
	const tierConfig: ModelTierConfig = swarmEntry?.modelId
		? { ...baseConfig, modelName: swarmEntry.modelId, provider: swarmEntry.provider || baseConfig.provider }
		: baseConfig;

	const available = options.modelRuntime
		? options.modelRuntime.getAvailableSnapshot()
		: options.modelRegistry
			? options.modelRegistry.getAvailable()
			: [];

	if (options.overrideModelId) {
		const overridden = findAvailableModel(
			available,
			options.modelRuntime,
			options.modelRegistry,
			options.overrideProvider,
			options.overrideModelId,
		);
		if (overridden) {
			return {
				tier,
				tierConfig,
				model: overridden,
				fallbackUsed: false,
				reason: `使用显式覆盖模型 ${overridden.provider}/${overridden.id}`,
			};
		}
	}

	const configured = findAvailableModel(
		available,
		options.modelRuntime,
		options.modelRegistry,
		tierConfig.provider,
		tierConfig.modelName,
	);
	if (configured) {
		return {
			tier,
			tierConfig,
			model: configured,
			fallbackUsed: false,
			reason: `匹配 ${tier} 模型 ${configured.provider}/${configured.id}`,
		};
	}

	if (options.fallbackModel) {
		return {
			tier,
			tierConfig,
			model: options.fallbackModel,
			fallbackUsed: true,
			reason: `未单独配置可用的 ${tier} 模型 (${tierConfig.modelName})，平滑退化为主控模型 ${options.fallbackModel.provider}/${options.fallbackModel.id}`,
		};
	}

	if (available.length > 0) {
		const first = available[0];
		return {
			tier,
			tierConfig,
			model: first,
			fallbackUsed: true,
			reason: `使用运行时可用模型 ${first.provider}/${first.id}`,
		};
	}

	return {
		tier,
		tierConfig,
		model: undefined,
		fallbackUsed: true,
		reason: `未找到可用的 ${tier} 模型 (${tierConfig.provider ?? "any"}/${tierConfig.modelName})，且无主控 fallbackModel`,
	};
}
