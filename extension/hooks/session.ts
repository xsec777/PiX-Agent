/**
 * hooks/session.ts — 会话生命周期钩子（session_start / agent_before_settle / agent_end / before_agent_start）
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	getState,
	historySummary,
	persist,
	readStateSnapshot,
	resetSectionLines,
	restoreFromEntries,
	setHistoryLines,
} from "../state.ts";
import { buildSection } from "../rules.ts";
import { resetSensors } from "../sensor.ts";
import { resetMirror } from "../mirror.ts";
import { flushLiveMatrix } from "../live-matrix.ts";
import { verifyAntiSlothGate } from "../gate.ts";
import { toMindmap } from "../mermaid.ts";

export function registerSessionHooks(pi: ExtensionAPI): void {
	let nodeCountAtStart = 0;
	let edgeCountAtStart = 0;

	pi.on("session_start", (event, ctx) => {
		resetSectionLines();
		resetSensors();
		resetMirror();
		const entries = ctx.sessionManager.getEntries() as unknown[];
		const { restored, migrated } = restoreFromEntries(pi, entries);
		let historyNote = "";
		if (!restored && !migrated) {
			try {
				const snap = readStateSnapshot();
				if (snap && snap.state.nodes.length > 0) {
					setHistoryLines([historySummary(snap)]);
					historyNote = ` · 检测到历史画板（${snap.savedAt.slice(0, 16).replace("T", " ")} 保存，${snap.state.nodes.length} 节点）——已注入摘要，可沿其继续`;
				}
			} catch {}
		}
		const st0 = getState();
		st0.sessionStartedAt = Date.now();
		persist(pi);
		const state = getState();
		nodeCountAtStart = state.nodes.length;
		edgeCountAtStart = state.edges.length;

		ctx.ui.notify(
			`PiX 已加载（${event.reason}${migrated ? "，v1 状态已迁移" : restored ? "" : "，新会话"}）` +
				` · 模式=${state.mode} · 节奏=${state.adaptive ? "自适应" : "固定"} ${state.baseIntervalMs / 1000}s` +
				` · 节点=${state.nodes.length} · 边=${state.edges.length}` +
				`${state.auth ? ` · 授权=${state.auth.targets.length} 项` : ""}` +
				`${state.task ? ` · 任务书=${state.task.title}` : ""}${historyNote}`,
			"info",
		);
		if (!restored && state.nodes.length === 0 && !state.auth && !state.task && !historyNote) {
			ctx.ui.notify(
				"上手三步：①设置→模型 填 API Key（未配）②/ 查看命令（/auth 登记授权、/task 任务书、/pix 总览）③直接对话开工。\n工具箱：toolbox({action:'list'}) 查 38 款内置 CLI 工具；/pix export 导出画板超图。",
				"info",
			);
		}
	});

	const registerSettleHook = pi.on as unknown as (
		eventName: string,
		handler: () => Promise<{ continue: true; entries: { customType: string; text: string }[] } | void>,
	) => void;
	registerSettleHook.call(pi, "agent_before_settle", async () => {
		const verdict = verifyAntiSlothGate();
		if (verdict.blocked) {
			return {
				continue: true,
				entries: [
					{
						customType: "system_intervention",
						text: verdict.message,
					},
				],
			};
		}
	});

	pi.on("agent_end", async () => {
		flushLiveMatrix("agent_end");
		const state = getState();
		if (state.nodes.length === nodeCountAtStart && state.edges.length === edgeCountAtStart) return;
		nodeCountAtStart = state.nodes.length;
		edgeCountAtStart = state.edges.length;
		try {
			const dir = join(process.cwd(), "pix-snapshots");
			mkdirSync(dir, { recursive: true });
			const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 23);
			const suffix = Math.random().toString(36).slice(2, 5);
			writeFileSync(
				join(dir, `board-${ts}-${suffix}.md`),
				`# 画板快照 ${new Date().toLocaleString()}\n\n模式 ${state.mode} · 节点 ${state.nodes.length} · 边 ${state.edges.length}\n\n\`\`\`mermaid\n${toMindmap()}\n\`\`\`\n`,
				"utf8",
			);
		} catch {
			// 快照失败静默（不影响主流程）
		}
	});

	pi.on("before_agent_start", (event) => {
		event.systemPromptOptions.sections.pix = buildSection();
	});
}
