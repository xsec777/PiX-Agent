/**
 * tools/intel-tools.ts — Phase 3 双层资产检索、Worker 轨迹搜索与依赖型攻击规划工具集
 *
 * 工具清单：
 * 1. get_endpoint_detail — 按需加载端点的完整 HTTP 抓包证据与全量 testHistory（解耦索引与正文）；
 * 2. inherit_assets      — 跨会话继承 `.pix/workspace-assets.json` 与查看资产覆盖率统计；
 * 3. search_traces       — 跨 `.pix/traces/` 与 `.pix/artifacts/` 全文检索报错指纹、响应头与隐蔽 URL；
 * 4. manage_plan         — 维护跨轮依赖型 `AttackPlanStep` DAG 待办（含前置依赖与交付证据门禁）。
 */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
	getEndpointDetail,
	getWorkspaceCoverage,
	inheritWorkspaceAssets,
	persist,
} from "../state.ts";
import { listTraceSummaries, searchTraces } from "../trace-store.ts";
import {
	addPlanStep,
	addPlanSteps,
	getAllPlanSteps,
	getReadyPlanSteps,
	removePlanStep,
	renderPlanBoard,
	updatePlanStep,
	type PlanStepStatus,
} from "../plan-store.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";

export function registerIntelTools(pi: ExtensionAPI): void {
	pi.registerTool({
		name: "get_endpoint_detail",
		exposure: "deferred",
		label: "按需读取端点完整证据",
		description:
			"从 .pix/evidence/ 按需加载指定端点（ep_id 或 URL）的完整 HTTP 请求包、响应差分与全量 testHistory，避免在主状态摘要中携带大报文造成上下文膨胀。",
		parameters: Type.Object({
			idOrUrl: Type.String({ description: "端点 ID（如 ep_1）或完整 URL" }),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const detail = getEndpointDetail(params.idOrUrl, ctx.cwd);
			if (!detail) {
				return {
					content: [{ type: "text", text: `未找到端点「${params.idOrUrl}」的详细证据记录。` }],
					details: { found: false },
				};
			}
			return {
				content: [{ type: "text", text: JSON.stringify(detail, null, 2) }],
				details: { found: true, detail },
			};
		},
	});

	pi.registerTool({
		name: "inherit_assets",
		exposure: "deferred",
		label: "工作区资产继承与覆盖率统计",
		description:
			"查看 `.pix/workspace-assets.json` 中的跨会话主机/服务/接口覆盖率统计，或显式将历史工作区资产（主机/跳板/凭据/端点）合并继承到当前会话（action=coverage | inherit）。",
		parameters: Type.Object({
			action: Type.Optional(
				Type.Union([Type.Literal("inherit"), Type.Literal("coverage")], {
					description: "inherit=将工作区资产合并继承到当前会话（默认）；coverage=仅查看合并覆盖率统计",
				}),
			),
			includeEndpoints: Type.Optional(
				Type.Boolean({ description: "inherit 时是否一并继承端点状态机台账，默认 true" }),
			),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const action = params.action ?? "inherit";
			if (action === "coverage") {
				const cov = getWorkspaceCoverage(ctx.cwd);
				return {
					content: [
						{
							type: "text",
							text:
								`[工作区资产覆盖率]\n` +
								`- 主机覆盖: ${cov.hostsWithEndpoints}/${cov.totalHosts} (${cov.hostCoveragePercentage}%) | 已攻破 ${cov.compromisedHosts} 台 | 服务 ${cov.totalServices} 个\n` +
								`- 端点覆盖: 已测 ${cov.testedEndpoints}/${cov.totalEndpoints} | 已闭环 ${cov.closedEndpoints}/${cov.totalEndpoints} (${cov.endpointCoveragePercentage}%)\n` +
								`- 终态分布: confirmed=${cov.confirmedEndpoints}, rejected=${cov.rejectedEndpoints}, blocked=${cov.blockedEndpoints}`,
						},
					],
					details: { coverage: cov },
				};
			}

			const res = inheritWorkspaceAssets({
				cwd: ctx.cwd,
				includeEndpoints: params.includeEndpoints !== false,
			});
			persist(pi);
			emitMatrixUpdate("inherit_assets");
			return {
				content: [
					{
						type: "text",
						text:
							`✅ 已从工作区资产真值库继承合并：主机 +${res.addedHosts}、跳板 +${res.addedSessions}、凭据 +${res.addedCredentials}、端点 +${res.addedEndpoints}\n` +
							`当前覆盖率：主机 ${res.coverage.hostCoveragePercentage}% (${res.coverage.hostsWithEndpoints}/${res.coverage.totalHosts}) | 端点闭环 ${res.coverage.endpointCoveragePercentage}% (${res.coverage.closedEndpoints}/${res.coverage.totalEndpoints})`,
					},
				],
				details: res,
			};
		},
	});

	pi.registerTool({
		name: "search_traces",
		exposure: "deferred",
		label: "全文检索多 Worker 轨迹与产物",
		description:
			"跨 `.pix/traces/`（全部隔离 Worker 与命令行过程日志）和 `.pix/artifacts/`（大输出石碑文件）检索关键词或正则表达式，挖掘报错指纹、敏感响应头或未立项的隐藏路径；传 mode='list' 可列出活跃轨迹文件摘要。",
		parameters: Type.Object({
			query: Type.Optional(Type.String({ description: "搜索关键词或正则表达式（mode=search 时必填）" })),
			mode: Type.Optional(Type.Union([Type.Literal("search"), Type.Literal("list")])),
			scope: Type.Optional(Type.Union([Type.Literal("all"), Type.Literal("workers"), Type.Literal("artifacts")])),
			workerId: Type.Optional(Type.String({ description: "可选：限定只查某个 Worker ID 的轨迹" })),
			endpointId: Type.Optional(Type.String({ description: "可选：限定某个端点 ID" })),
			regex: Type.Optional(Type.Boolean({ description: "是否启用正则匹配，默认 false（按字面量大小写不敏感匹配）" })),
			limit: Type.Optional(Type.Number({ minimum: 1, maximum: 100, description: "最多返回条数，默认 25" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			if (params.mode === "list") {
				const summaries = listTraceSummaries(ctx.cwd, params.limit ?? 30);
				if (summaries.length === 0) {
					return { content: [{ type: "text", text: "当前 .pix/traces/ 暂无轨迹记录。" }], details: { summaries } };
				}
				const text = [
					`共有 ${summaries.length} 个过程轨迹文件：`,
					...summaries.map(
						(s) =>
							`- ${s.workerId} (${s.entryCount} 条, ${s.sizeBytes}B) ${s.targetUrl ? `目标: ${s.targetUrl}` : ""} -> ${s.file}`,
					),
				].join("\n");
				return { content: [{ type: "text", text }], details: { summaries } };
			}

			const query = String(params.query ?? "").trim();
			if (!query) {
				return {
					content: [{ type: "text", text: "请提供 query 搜索关键词，或使用 mode='list' 列出全部轨迹文件。" }],
					details: { error: "missing_query" },
				};
			}

			const res = searchTraces({
				query,
				scope: params.scope ?? "all",
				workerId: params.workerId,
				endpointId: params.endpointId,
				regex: params.regex === true,
				limit: params.limit ?? 25,
				cwd: ctx.cwd,
			});

			const lines = [
				`🔍 search_traces("${res.query}", scope=${res.scope}) 扫描 ${res.filesScanned} 个文件，命中 ${res.totalMatches} 处${res.truncated ? "（已截断展示前部结果）" : ""}：`,
				...res.hits.map(
					(h, i) =>
						`${i + 1}. [${h.sourceType}] ${h.file}:${h.lineNumber}${h.workerId ? ` (worker=${h.workerId})` : ""}\n   ${h.matchedLine}`,
				),
			];
			return { content: [{ type: "text", text: lines.join("\n") }], details: res };
		},
	});

	pi.registerTool({
		name: "manage_plan",
		exposure: "deferred",
		label: "管理依赖型攻击链路待办",
		description:
			"创建或推进带前置依赖 (`dependsOn`) 与交付证据门禁 (`requiredEvidence`) 的跨轮攻击规划 (AttackPlan)。禁止跳过未完成前置步骤，防止长链路乱序或重复侦察。",
		parameters: Type.Object({
			action: Type.Union([
				Type.Literal("add"),
				Type.Literal("batch_add"),
				Type.Literal("update"),
				Type.Literal("list"),
				Type.Literal("ready"),
				Type.Literal("remove"),
			]),
			id: Type.Optional(Type.String({ description: "步骤 ID（add 可选，update/remove 必填）" })),
			title: Type.Optional(Type.String()),
			objective: Type.Optional(Type.String()),
			dependsOn: Type.Optional(Type.Array(Type.String())),
			requiredEvidence: Type.Optional(Type.String()),
			targetEndpoints: Type.Optional(Type.Array(Type.String())),
			status: Type.Optional(
				Type.Union([
					Type.Literal("pending"),
					Type.Literal("in_progress"),
					Type.Literal("completed"),
					Type.Literal("blocked"),
					Type.Literal("skipped"),
				]),
			),
			evidenceSummary: Type.Optional(Type.String()),
			blockedReason: Type.Optional(Type.String()),
			assignedWorkerId: Type.Optional(Type.String()),
			steps: Type.Optional(
				Type.Array(
					Type.Object({
						id: Type.Optional(Type.String()),
						title: Type.String(),
						objective: Type.String(),
						dependsOn: Type.Optional(Type.Array(Type.String())),
						requiredEvidence: Type.Optional(Type.String()),
						targetEndpoints: Type.Optional(Type.Array(Type.String())),
					}),
				),
			),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			if (params.action === "list") {
				return {
					content: [{ type: "text", text: renderPlanBoard() }],
					details: { steps: getAllPlanSteps() },
				};
			}
			if (params.action === "ready") {
				const ready = getReadyPlanSteps();
				const text =
					ready.length === 0
						? "当前没有前置依赖已全部满足的待执行步骤。"
						: `▶ 当前就绪可推进步骤 (${ready.length} 项)：\n` +
							ready.map((s) => `- ${s.id}: ${s.title} — ${s.objective}`).join("\n");
				return { content: [{ type: "text", text }], details: { ready } };
			}
			if (params.action === "add") {
				const r = addPlanStep({
					id: params.id,
					title: params.title || "",
					objective: params.objective || "",
					dependsOn: params.dependsOn,
					requiredEvidence: params.requiredEvidence,
					targetEndpoints: params.targetEndpoints,
				});
				if (!r.ok) {
					return { content: [{ type: "text", text: `❌ manage_plan 拒绝: ${r.error}` }], details: r };
				}
				persist(pi);
				emitMatrixUpdate("manage_plan");
				return {
					content: [{ type: "text", text: `✅ 已新增规划步骤 ${r.step!.id}: ${r.step!.title}` }],
					details: r,
				};
			}
			if (params.action === "batch_add") {
				const r = addPlanSteps(params.steps ?? []);
				if (!r.ok) {
					return { content: [{ type: "text", text: `❌ manage_plan 批量入账拒绝: ${r.error}` }], details: r };
				}
				persist(pi);
				emitMatrixUpdate("manage_plan");
				return {
					content: [{ type: "text", text: `✅ 已批量创建 ${r.steps?.length ?? 0} 个规划步骤。\n\n${renderPlanBoard()}` }],
					details: r,
				};
			}
			if (params.action === "update") {
				if (!params.id) {
					return { content: [{ type: "text", text: "update 必须指定 id。" }], details: { ok: false } };
				}
				const r = updatePlanStep(params.id, {
					title: params.title,
					objective: params.objective,
					dependsOn: params.dependsOn,
					requiredEvidence: params.requiredEvidence,
					targetEndpoints: params.targetEndpoints,
					assignedWorkerId: params.assignedWorkerId,
					status: params.status as PlanStepStatus | undefined,
					evidenceSummary: params.evidenceSummary,
					blockedReason: params.blockedReason,
				});
				if (!r.ok) {
					return { content: [{ type: "text", text: `⛔ manage_plan 门禁拦截: ${r.error}` }], details: r };
				}
				persist(pi);
				emitMatrixUpdate("manage_plan");
				return {
					content: [{ type: "text", text: `✅ 规划步骤 ${r.step!.id} 已更新为 [${r.step!.status}]。\n\n${renderPlanBoard()}` }],
					details: r,
				};
			}
			// remove
			if (!params.id) {
				return { content: [{ type: "text", text: "remove 必须指定 id。" }], details: { ok: false } };
			}
			const r = removePlanStep(params.id);
			if (!r.ok) {
				return { content: [{ type: "text", text: `❌ 无法移除: ${r.error}` }], details: r };
			}
			persist(pi);
			emitMatrixUpdate("manage_plan");
			return { content: [{ type: "text", text: `✅ 已移除规划步骤 ${params.id}` }], details: r };
		},
	});
}
