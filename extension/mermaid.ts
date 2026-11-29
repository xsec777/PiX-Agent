/**
 * mermaid.ts — 画板事实图谱 Mermaid 视图导出（graph 关系图 & mindmap 思维导图）
 */

import { getState, type NodeType } from "./state.ts";

/** Mermaid 导出：graph 视图（关系图；leads_to 加粗为攻击链主线） */
export function toMermaid(): string {
	const state = getState();
	if (state.nodes.length === 0) {
		return 'graph LR\n    EMPTY["画板为空：用 record_fact / record_capability / record_failure 记录节点"]';
	}
	const lines: string[] = ["graph LR"];
	const alias = new Map<string, string>();
	const used = new Set<string>();
	state.nodes.forEach((n, i) => {
		let safe = n.id.replace(/[^A-Za-z0-9_]/g, "_");
		if (safe === "" || /^[0-9]/.test(safe)) safe = `n${i + 1}`;
		while (used.has(safe)) safe += "_";
		used.add(safe);
		alias.set(n.id, safe);
	});
	const clean = (text: string) => text.replace(/"/g, "'").replace(/\s*\n+\s*/g, " ").trim();
	for (const n of state.nodes) {
		lines.push(`    ${alias.get(n.id)}["${n.type}: ${clean(n.label)}"]`);
	}
	const valid = new Set(state.nodes.map((n) => n.id));
	for (const e of state.edges) {
		if (!valid.has(e.from) || !valid.has(e.to)) continue;
		if (e.relation === "substitutes" || e.relation === "similar_to") {
			lines.push(`    ${alias.get(e.from)} -.${e.relation}.-> ${alias.get(e.to)}`);
		} else if (e.relation === "leads_to") {
			lines.push(`    ${alias.get(e.from)} ==>|${e.relation}| ${alias.get(e.to)}`);
		} else {
			lines.push(`    ${alias.get(e.from)} -->|${e.relation}| ${alias.get(e.to)}`);
		}
	}
	return lines.join("\n");
}

/** Mermaid 导出：mindmap 视图（按实体类型分组的思维导图，人读） */
export function toMindmap(): string {
	const state = getState();
	const groups: Record<string, Array<{ id: string; label: string; status?: string }>> = {
		能力: [],
		发现: [],
		假设: [],
		失败: [],
	};
	const typeLabel: Record<NodeType, string> = {
		capability: "能力",
		finding: "发现",
		hypothesis: "假设",
		failure: "失败",
	};
	for (const n of state.nodes) {
		groups[typeLabel[n.type]]?.push({ id: n.id, label: n.label, status: n.status });
	}
	const clean = (t: string) => t.replace(/[()%\n]/g, " ").trim();
	const lines: string[] = ["mindmap", "  root((PiX 画板))"];
	for (const [g, items] of Object.entries(groups)) {
		if (items.length === 0) continue;
		lines.push(`  ${g}`);
		for (const it of items) {
			const mark = it.status === "confirmed" ? "✓" : it.status === "rejected" ? "✗" : "";
			lines.push(`    ${it.id} ${mark}${clean(it.label)}`);
		}
	}
	if (state.nodes.length === 0) lines.push("    （空：用 record_fact 记录）");
	return lines.join("\n");
}
