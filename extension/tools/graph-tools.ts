/**
 * tools/graph-tools.ts — 画板事实图谱工具集（record_fact / record_capability / record_failure / get_state / get_task / export_map / update_node）
 */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
	FAILURE_THRESHOLD,
	bumpFailure,
	elapsedMinutes,
	getAllCredentials,
	getAllHosts,
	getAllSessions,
	getState,
	getWorkspaceCoverage,
	nextId,
	persist,
	pushResult,
	updateNodeStatus,
	type Edge,
	type Node,
	type NodeStatus,
	type NodeType,
	type Relation,
} from "../state.ts";
import { currentDelayMs, failureRate } from "../pacing.ts";
import { toMermaid } from "../mermaid.ts";
import { maskSecretValue, redactEvidenceRequest } from "../redaction.ts";
import { runResponseHygieneGate, sanitizeEvidenceText } from "../pii-masker.ts";
import { shouldMaskByDefault } from "../runtime-config.ts";
import { getAllPlanSteps, getReadyPlanSteps } from "../plan-store.ts";

export function registerGraphTools(pi: ExtensionAPI): void {
	pi.registerTool({
		name: "record_fact",
		label: "记录事实节点",
		description:
			"向事实图谱（画板）记录一个节点（capability=已确认能力 / finding=现场发现 / failure=失败 / hypothesis=假设）。" +
			"若提供 relatedTo（已有节点 id）和 relation（边类型），同时建立一条关系边。每条记录持久化到会话，失败回读时沿边做位置变换。",
		parameters: Type.Object({
			type: Type.Union(
				[
					Type.Literal("capability"),
					Type.Literal("finding"),
					Type.Literal("failure"),
					Type.Literal("hypothesis"),
				],
				{ description: "节点类型" },
			),
			label: Type.String({ description: "一句话描述" }),
			tags: Type.Optional(Type.Array(Type.String(), { description: '标签，如 ["mysql","报错型","回显"]' })),
			detail: Type.Optional(
				Type.String({
					description:
						"补充：证据/失败原因/证伪条件。否定或失败结论必须附证据；手段未穷尽时记 hypothesis 而非 failure（证伪走 update_node rejected，不算失败）",
				}),
			),
			confidence: Type.Optional(
				Type.Union([Type.Literal("high"), Type.Literal("medium"), Type.Literal("low")], {
					description: "置信度（可选）：high=多源证实 / medium=单源实证 / low=单源弱信号",
				}),
			),
			evidenceRequest: Type.Optional(Type.String({ description: "可复现的完整原始 HTTP 请求包（实例证明）" })),
			evidenceResponse: Type.Optional(Type.String({ description: "对应的关键 HTTP 响应包或关键差分切片" })),
			affectedCount: Type.Optional(Type.Integer({ description: "受影响数据总量计数（如 COUNT(*)）" })),
			sampleProof: Type.Optional(Type.String({ description: "脱敏后的最小真实数据样本（3~5行）" })),
			relatedTo: Type.Optional(Type.String({ description: "已有节点 id，如 H1（relation 需成对提供）" })),
			relation: Type.Optional(
				Type.Union(
					[
						Type.Literal("depends_on"),
						Type.Literal("similar_to"),
						Type.Literal("substitutes"),
						Type.Literal("falsifies"),
						Type.Literal("leads_to"),
					],
					{ description: "边类型（与 relatedTo 成对使用）" },
				),
			),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const state = getState();
			const node: Node = {
				id: nextId(params.type as NodeType),
				type: params.type as NodeType,
				label: sanitizeEvidenceText(params.label),
				createdAt: new Date().toISOString(),
			};
			if (params.tags && params.tags.length > 0) node.tags = params.tags;
			if (params.detail) node.detail = sanitizeEvidenceText(params.detail);
			if (params.confidence) node.confidence = params.confidence;
			if (params.evidenceRequest) node.evidenceRequest = redactEvidenceRequest(params.evidenceRequest);
			if (params.evidenceResponse) node.evidenceResponse = runResponseHygieneGate(params.evidenceResponse).sanitized;
			if (params.affectedCount !== undefined) node.affectedCount = params.affectedCount;
			if (params.sampleProof) node.sampleProof = sanitizeEvidenceText(params.sampleProof);
			state.nodes.push(node);

			let edgeNote = "";
			if (params.relatedTo) {
				const target = state.nodes.find((n) => n.id === params.relatedTo && n.id !== node.id);
				if (target && params.relation) {
					const edge: Edge = { from: node.id, to: target.id, relation: params.relation as Relation };
					const dup = state.edges.some(
						(e) => e.from === edge.from && e.to === edge.to && e.relation === edge.relation,
					);
					if (!dup) state.edges.push(edge);
					edgeNote = `，已连边 ${node.id} -${params.relation}-> ${target.id}`;
				} else {
					edgeNote = target
						? "（relation 未提供，未连边）"
						: `（relatedTo=${params.relatedTo} 不存在，未连边）`;
				}
			} else if (params.relation) {
				edgeNote = "（relatedTo 未提供，未连边）";
			}
			persist(pi);
			return {
				content: [{ type: "text", text: `已记录 ${node.type} 节点 ${node.id}：「${node.label}」${edgeNote}` }],
				details: { nodeId: node.id },
			};
		},
	});

	pi.registerTool({
		name: "record_capability",
		label: "记录已确认能力",
		description: "记录一条已确认的攻击能力（等价 record_fact(type=capability)），进节奏成功窗口。",
		parameters: Type.Object({
			capability_id: Type.String({ description: "能力 id，如 C1 或 sqli-time-based（重复时自动改号）" }),
			description: Type.String({ description: "能力一句话描述" }),
			evidence: Type.String({ description: "确认证据" }),
			tags: Type.Optional(Type.Array(Type.String(), { description: '标签，如 ["mysql","布尔盲注"]' })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const state = getState();
			let id = params.capability_id;
			if (state.nodes.some((n) => n.id === id)) id = nextId("capability");
			const safeLabel = sanitizeEvidenceText(params.description);
			const safeEvidence = sanitizeEvidenceText(params.evidence);
			const node: Node = {
				id,
				type: "capability",
				label: safeLabel,
				detail: safeEvidence,
				createdAt: new Date().toISOString(),
			};
			if (params.tags && params.tags.length > 0) node.tags = params.tags;
			state.nodes.push(node);
			pushResult(true);
			persist(pi);
			return {
				content: [{ type: "text", text: `已记录能力 ${id}：「${safeLabel}」（证据: ${safeEvidence}）` }],
				details: { nodeId: id },
			};
		},
	});

	pi.registerTool({
		name: "record_failure",
		label: "记录失败方向",
		description: `记录某攻击方向的一次失败。同方向失败累计 ≥${FAILURE_THRESHOLD} 次触发强制回读（读图谱、沿边找可迁移能力做位置变换）。`,
		parameters: Type.Object({
			direction: Type.String({ description: '攻击方向，如 "id 参数报错型注入"' }),
			reason: Type.String({ description: "失败原因" }),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const state = getState();
			const count = bumpFailure(params.direction);
			pushResult(false);
			const node: Node = {
				id: nextId("failure"),
				type: "failure",
				label: params.direction,
				detail: `第 ${count} 次失败：${params.reason}`,
				createdAt: new Date().toISOString(),
			};
			state.nodes.push(node);
			persist(pi);
			let text = `已记录失败（方向「${params.direction}」第 ${count} 次，节点 ${node.id}）：${params.reason}`;
			if (count >= FAILURE_THRESHOLD) {
				text += `\n⚠️ 该方向已失败 ${count} 次（阈值 ${FAILURE_THRESHOLD}），触发强制回读：调用 get_state 读图谱，从失败节点沿边遍历，重点检查 similar_to / substitutes 相邻能力，做位置变换迁移后设计新实验。`;
			} else {
				text += `\n继续变异该方向（<${FAILURE_THRESHOLD} 次不触发回读）。`;
			}
			return {
				content: [{ type: "text", text }],
				details: { direction: params.direction, count, nodeId: node.id },
			};
		},
	});

	pi.registerTool({
		name: "get_state",
		label: "读取事实图谱",
		description: "读取当前 PiX 状态：模式、节奏窗口、事实图谱（nodes + edges）、各方向失败计数、授权与任务书摘要。",
		parameters: Type.Object({}),
		async execute(_toolCallId) {
			const state = getState();
			const { rate, full } = failureRate();
			const mask = shouldMaskByDefault();
			const text = JSON.stringify(
				{
					mode: state.mode,
					adaptive: state.adaptive,
					baseIntervalMs: state.baseIntervalMs,
					currentIntervalMs: currentDelayMs(),
					elapsedMin: elapsedMinutes(),
					pacingWindow: {
						recentResults: state.recentResults,
						failureRate: Number(rate.toFixed(2)),
						windowFull: full,
					},
					nodes: mask
						? state.nodes.map((n) => ({
								...n,
								label: sanitizeEvidenceText(n.label),
								detail: n.detail ? sanitizeEvidenceText(n.detail) : undefined,
								evidenceRequest: n.evidenceRequest ? sanitizeEvidenceText(n.evidenceRequest) : undefined,
								evidenceResponse: n.evidenceResponse ? runResponseHygieneGate(n.evidenceResponse).sanitized : undefined,
								sampleProof: n.sampleProof ? sanitizeEvidenceText(n.sampleProof) : undefined,
						  }))
						: state.nodes,
					edges: state.edges,
					hypergraph: {
						hosts: mask
							? getAllHosts().map((h) => ({
									...h,
									compromiseVector: h.compromiseVector ? sanitizeEvidenceText(h.compromiseVector) : undefined,
							  }))
							: getAllHosts(),
						sessions: getAllSessions(),
						credentials: mask
							? getAllCredentials().map((c) => ({
									...c,
									value: maskSecretValue(c.value),
							  }))
							: getAllCredentials(),
					},
					workspaceCoverage: getWorkspaceCoverage(),
					attackPlan: {
						total: getAllPlanSteps().length,
						readyIds: getReadyPlanSteps().map((s) => s.id),
						steps: getAllPlanSteps(),
					},
					failureCounts: state.failureCounts,
					auth: state.auth ? { targets: state.auth.targets, source: state.auth.source } : null,
					task: state.task ? { title: state.task.title, recordedAt: state.task.recordedAt } : null,
				},
				null,
				2,
			);
			return { content: [{ type: "text", text }], details: {} };
		},
	});

	pi.registerTool({
		name: "get_task",
		label: "读取红队任务书",
		description: "读取已登记的红队任务书全文（/task 登记）。redt 模式下围栏细节（范围/时间窗/禁区）以此为准。",
		parameters: Type.Object({}),
		async execute(_toolCallId): Promise<AgentToolResult<{ title?: string }>> {
			const state = getState();
			if (!state.task) {
				return {
					content: [{ type: "text", text: "未登记任务书。用 /task <任务书MD文件路径> 登记。" }],
					details: {},
				};
			}
			return {
				content: [
					{ type: "text", text: `【${state.task.title}】（登记于 ${state.task.recordedAt}）\n\n${state.task.content}` },
				],
				details: { title: state.task.title },
			};
		},
	});

	pi.registerTool({
		name: "export_map",
		label: "导出 Mermaid 图谱",
		description: "把事实图谱导出为 Mermaid graph 语法（leads_to 边加粗为攻击链主线）。存为 .md 可直接渲染。",
		parameters: Type.Object({}),
		async execute(_toolCallId) {
			const text = toMermaid();
			return {
				content: [{ type: "text", text: "```mermaid\n" + text + "\n```\n\n源码：\n```\n" + text + "\n```" }],
				details: {},
			};
		},
	});

	pi.registerTool({
		name: "update_node",
		label: "更新画板节点状态",
		description:
			"流转画板节点状态：hypothesis → confirmed（假设证实，联动节奏成功窗口）/ rejected（证伪，信息增益不记失败）。" +
			"finding → confirmed（漏洞坐实，报告数据源）。可附 note 说明结论依据。",
		parameters: Type.Object({
			id: Type.String({ description: "节点 id，如 H1" }),
			status: Type.Union(
				[Type.Literal("open"), Type.Literal("confirmed"), Type.Literal("rejected")],
				{ description: "目标状态" },
			),
			note: Type.Optional(Type.String({ description: "结论依据/证据引用" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<{ id?: string; status?: string }>> {
			const node = updateNodeStatus(params.id, params.status as NodeStatus, params.note);
			if (!node) {
				return {
					content: [{ type: "text", text: `节点 ${params.id} 不存在。用 get_state 查看现有节点。` }],
					details: {},
				};
			}
			persist(pi);
			const effect =
				node.type === "hypothesis" && params.status === "confirmed"
					? "（假设证实，已计入节奏成功窗口）"
					: node.type === "finding" && params.status === "confirmed"
						? "（发现坐实，已入账事实超图）"
						: "";
			return {
				content: [
					{ type: "text", text: `节点 ${node.id}（${node.type}）状态已更新为 ${params.status}${effect}` },
				],
				details: { id: node.id, status: params.status },
			};
		},
	});
}
