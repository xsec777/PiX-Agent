/**
 * hooks/session.ts — 会话生命周期钩子（session_start / agent_before_settle / agent_end / before_agent_start）
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	getState,
	getWorkspaceCwd,
	persist,
	resetSectionLines,
	restoreFromEntries,
	setHistoryLines,
	setWorkspaceCwd,
} from "../state.ts";
import { buildSection } from "../rules.ts";
import { resetSensors } from "../sensor.ts";
import { resetMirror } from "../mirror.ts";
import { flushLiveMatrix } from "../live-matrix.ts";
import { verifyFinalizerGate } from "../gate.ts";
import { toMindmap } from "../mermaid.ts";
import { globalExecutionManager } from "../execution-manager.ts";
import { globalProcessCleanupRegistry } from "../cleanup-watchdog.ts";
import { abortAllWorkerExecutions } from "../worker-context.ts";
import { applyHostToolSearchPolicy } from "../tool-search-helper.ts";
import { globalWorkerPool } from "../worker-pool.ts";
import { globalWatchdogCeiling } from "../watchdog.ts";
import { globalAdaptiveThrottler } from "../throttler.ts";
import { globalEscalationPromoter } from "../escalation.ts";
import { globalADSafetyGate } from "../ad-safety.ts";
import { resetReconciledResults } from "../worker-result.ts";
import { availability, loadRegistry } from "../toolbox.ts";

export function registerSessionHooks(pi: ExtensionAPI): void {
	let nodeCountAtStart = 0;
	let edgeCountAtStart = 0;

	pi.on("session_start", (event, ctx) => {
		abortAllWorkerExecutions("会话启动/切换重置在途 Worker");
		globalExecutionManager.reset();
		globalWorkerPool.reset();
		globalWatchdogCeiling.reset();
		globalAdaptiveThrottler.reset();
		globalEscalationPromoter.reset();
		globalADSafetyGate.reset();
		resetReconciledResults();
		resetSectionLines();
		resetSensors();
		resetMirror();
		const entries = ctx.sessionManager.getEntries() as unknown[];
		const { restored, migrated } = restoreFromEntries(pi, entries);
		setWorkspaceCwd(ctx?.cwd);
		applyHostToolSearchPolicy(pi);
		// 新会话默认不自动注入上一会话的旧历史资产，保持新会话纯净空白
		setHistoryLines([]);
		const st0 = getState();
		st0.sessionStartedAt = Date.now();
		persist(pi, getWorkspaceCwd(ctx?.cwd));
		const state = getState();
		nodeCountAtStart = state.nodes.length;
		edgeCountAtStart = state.edges.length;

		ctx.ui.notify(
			`PiX 已加载（${event.reason}${migrated ? "，v1 状态已迁移" : restored ? "" : "，新会话"}）` +
				` · 模式=${state.mode} · 节奏=${state.adaptive ? "自适应" : "固定"} ${state.baseIntervalMs / 1000}s` +
				` · 节点=${state.nodes.length} · 边=${state.edges.length}` +
				`${state.auth ? ` · 授权=${state.auth.targets.length} 项` : ""}` +
				`${state.task ? ` · 任务书=${state.task.title}` : ""}`,
			"info",
		);
		if (!restored && state.nodes.length === 0 && !state.auth && !state.task) {
			const healthyCount = loadRegistry().filter((c) => availability(c).available).length;
			ctx.ui.notify(
				`上手三步：①设置→模型 填 API Key（未配）②/ 查看命令（/auth 登记授权、/task 任务书、/pix 总览）③直接对话开工。\n工具箱：cli_exec(tool, args) 直调 ${healthyCount} 款可用纯 CLI 工具（toolbox list/search 可查清单）；/pix export 导出画板超图。`,
				"info",
			);
		}
	});

	pi.on("agent_before_settle", async (_event, ctx) => {
		const verdict = verifyFinalizerGate(ctx?.cwd ?? getWorkspaceCwd());
		if (verdict.blocked) {
			return {
				continue: true,
				entries: [
					{
						type: "custom_message",
						customType: "system_intervention",
						content: verdict.message,
						display: true,
					},
				],
			};
		}
		return undefined;
	});

	pi.on("session_shutdown", async () => {
		abortAllWorkerExecutions("PiX session_shutdown");
		await globalExecutionManager.sealAndWaitAll(3000);
		globalProcessCleanupRegistry.executeAllCleanup();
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
