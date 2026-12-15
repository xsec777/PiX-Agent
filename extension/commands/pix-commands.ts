/**
 * commands/pix-commands.ts — PiX 全部斜杠命令注册
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FAILURE_THRESHOLD, getState, persist, setMode, type Mode } from "../state.ts";
import { toMermaid, toMindmap } from "../mermaid.ts";
import { loadRegistry, renderAllCards } from "../toolbox.ts";
import { exportGroundTruthJson, exportGroundTruthMarkdown, exportTargetsCsv } from "../exporter.ts";
import { renderEndpointDetail, renderMatrixView } from "../matrix-view.ts";
import { globalWorkerPool } from "../worker-pool.ts";
import { writeReport } from "../report.ts";
import { cleanupPivotConfigs } from "../pivot-router.ts";

export function registerPixCommands(pi: ExtensionAPI): void {
	pi.registerCommand("mode", {
		description: "切换渗透模式（用法: /mode pent | /mode redt | /mode adaptive on|off）",
		handler: async (args, ctx) => {
			const value = args.trim().toLowerCase();
			if (value === "pent" || value === "redt") {
				setMode(value as Mode);
				persist(pi);
				ctx.ui.notify(
					value === "pent"
						? "已切换到 PENT（SRC/授权渗透）模式：基准间隔 2s、授权围栏、写路径按拖库口径"
						: "已切换到 REDT（红队演练）模式：基准间隔 1s、任务书围栏、武器化按技能包规范",
					"info",
				);
			} else if (value === "adaptive on" || value === "adaptive off") {
				const state = getState();
				state.adaptive = value === "adaptive on";
				persist(pi);
				ctx.ui.notify(
					state.adaptive
						? "节奏自适应已开启：实际间隔 = 基准 × 动态系数（0.5~2×，随失败率浮动）"
						: "节奏自适应已关闭：固定基准间隔",
					"info",
				);
			} else {
				ctx.ui.notify("用法: /mode pent 或 /mode redt；/mode adaptive on|off 切换节奏自适应", "warning");
			}
		},
	});

	pi.registerCommand("auth", {
		description: "登记授权范围（用法: /auth <目标1,目标2,...> --source <授权来源>）",
		handler: async (args, ctx) => {
			const state = getState();
			const m = args.match(/^(.*?)--source\s+(.+)$/s);
			const targetsRaw = (m ? m[1] : args).trim();
			const source = (m ? m[2] : "用户声明").trim();
			const targets = targetsRaw
				.split(/[,，;；\s]+/)
				.map((t) => t.trim())
				.filter(Boolean);
			if (targets.length === 0) {
				ctx.ui.notify("用法: /auth <目标1,目标2,...> --source <授权来源>（目标支持域名/IP/CIDR/URL）", "warning");
				return;
			}
			state.auth = { targets, source, recordedAt: new Date().toISOString() };
			persist(pi);
			ctx.ui.notify(`已登记授权范围：${targets.join("、")}（来源：${source}）。pent 规则将注入该范围。`, "info");
		},
	});

	pi.registerCommand("task", {
		description: "登记红队任务书（用法: /task <任务书MD文件路径>）",
		handler: async (args, ctx) => {
			const filePath = args.trim().replace(/^["']|["']$/g, "");
			if (!filePath) {
				ctx.ui.notify("用法: /task <任务书MD文件路径>（内容含范围/授权时间/目标/禁区）", "warning");
				return;
			}
			try {
				const content = readFileSync(filePath, "utf8");
				const title =
					content
						.split("\n")
						.find((l) => l.startsWith("# "))
						?.replace(/^#\s*/, "")
						?.trim() || filePath.split(/[\\/]/).pop() || "任务书";
				const state = getState();
				state.task = { title, content, recordedAt: new Date().toISOString() };
				persist(pi);
				ctx.ui.notify(`已登记红队任务书「${title}」（${content.length} 字符）。redt 围栏将以任务书为准。`, "info");
			} catch (err) {
				ctx.ui.notify(`任务书读取失败：${filePath}\n${err instanceof Error ? err.message : String(err)}`, "error");
			}
		},
	});

	pi.registerCommand("pix", {
		description: "查看 PiX 状态；/pix export 导出画板双图（mindmap+关系图）到工作目录",
		handler: async (args, ctx) => {
			if (args.trim().toLowerCase() === "export") {
				const state = getState();
				const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
				const file = join(process.cwd(), `pix-board-${ts}.md`);
				const md = [
					`# PiX 渗透画板导出`,
					"",
					`- 导出时间：${new Date().toLocaleString()}`,
					`- 模式：${state.mode}`,
					`- 节点：${state.nodes.length} · 边：${state.edges.length}`,
					`- 授权：${state.auth ? `${state.auth.targets.join("、")}（${state.auth.source}）` : "未登记"}`,
					`- 任务书：${state.task ? state.task.title : "未登记"}`,
					"",
					"## 思维导图（按类型分组）",
					"",
					"```mermaid",
					toMindmap(),
					"```",
					"",
					"## 关系图（leads_to 加粗为主线）",
					"",
					"```mermaid",
					toMermaid(),
					"```",
					"",
					"## 节点明细",
					"",
					"| id | 类型 | 状态 | 标签 | 描述 |",
					"|---|---|---|---|---|",
					...state.nodes.map(
						(n) => `| ${n.id} | ${n.type} | ${n.status ?? "-"} | ${(n.tags ?? []).join(",")} | ${n.label.replace(/\|/g, "/")} |`,
					),
					"",
					...(state.edges.length > 0
						? ["## 关系明细", "", ...state.edges.map((e) => `- ${e.from} -${e.relation}-> ${e.to}`)]
						: []),
				].join("\n");
				writeFileSync(file, md, "utf8");
				ctx.ui.notify(`画板已导出：${file}（${state.nodes.length} 节点 / ${state.edges.length} 边，双 Mermaid 图 + 明细表）`, "info");
				return;
			}
			const state = getState();
			const lines = [
				`模式：${state.mode}（基准 ${state.baseIntervalMs}ms，${state.adaptive ? "自适应" : "固定"}）`,
				`图谱：节点 ${state.nodes.length}，边 ${state.edges.length}`,
				`回读阈值：${FAILURE_THRESHOLD} 次/方向`,
				`授权：${state.auth ? `${state.auth.targets.join("、")}（${state.auth.source}）` : "未登记（/auth）"}`,
				`任务书：${state.task ? state.task.title : "未登记（/task）"}`,
			];
			ctx.ui.notify(lines.join("\n"), "info");
		},
	});

	pi.registerCommand("toolbox", {
		description: "工具箱操作；/toolbox export 导出全量工具卡手册（单文件 MD，可喂给技能/知识系统）",
		handler: async (args, ctx) => {
			if (args.trim().toLowerCase() !== "export") {
				ctx.ui.notify("用法: /toolbox export（会话内查询用 toolbox 工具的 list/howto/search）", "info");
				return;
			}
			const registry = loadRegistry();
			const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
			const file = join(process.cwd(), `pix-toolbox-manual-${ts}.md`);
			writeFileSync(file, renderAllCards(), "utf8");
			ctx.ui.notify(`工具卡手册已导出：${file}（${registry.length} 个工具）`, "info");
		},
	});

	pi.registerCommand("facts", {
		description: "导出客观事实底表（用法: /facts 导出纯数据 Markdown 底表；/facts json 导出高保真 JSON；/facts csv 导出 targets.csv）",
		handler: async (args, ctx) => {
			const mode = args.trim().toLowerCase();
			if (mode === "json") {
				const res = exportGroundTruthJson();
				ctx.ui.notify(
					`结构化事实底表已导出：${res.file}（已锁定 ${res.data.statistics.confirmedFindingsCount} 项漏洞、${res.data.statistics.hostsCount} 台主机、${res.data.statistics.endpointsCount} 个端点）`,
					"info",
				);
			} else if (mode === "csv") {
				const res = exportTargetsCsv();
				ctx.ui.notify(`目标流转底表已导出：${res.file}（共 ${res.count} 个端点，已适配标准下游渗透工具）`, "info");
			} else {
				const res = exportGroundTruthMarkdown();
				ctx.ui.notify(`客观事实底表已导出：${res.file}（零主观废话，纯数据与原始请求响应包）`, "info");
			}
		},
	});

	pi.registerCommand("matrix", {
		description: "查看攻防接口闭环测试看板（用法: /matrix 查看全景矩阵看板；/matrix <ep_id> 查看单端点证据下钻）",
		handler: async (args, ctx) => {
			const arg = args.trim();
			if (arg) {
				console.log(renderEndpointDetail(arg));
				ctx.ui.notify(`已下钻端点详情：${arg}`, "info");
			} else {
				console.log(renderMatrixView());
				ctx.ui.notify("已在终端输出攻击面闭环矩阵看板", "info");
			}
		},
	});

	pi.registerCommand("ledger", {
		description: "查看攻击面接口闭环矩阵看板（/matrix 别名）",
		handler: async (_args, ctx) => {
			console.log(renderMatrixView());
			ctx.ui.notify("已在终端输出攻击面闭环矩阵看板", "info");
		},
	});

	pi.registerCommand("swarm", {
		description: "查看 PiX-Swarm 主从隔离作战集群槽位与 Worker 执行遥测",
		handler: async (_args, ctx) => {
			const metrics = globalWorkerPool.getMetrics();
			const slots = globalWorkerPool.getAllSlots();
			const lines = [
				"==================================================================",
				"🐝  PiX-Swarm 主从作战集群调度池遥测看板",
				"==================================================================",
				`当前并发窗口: ${metrics.maxConcurrency} | 活跃 Worker: ${metrics.activeSlots}/${metrics.totalSlots} | 累计派发: ${metrics.totalDispatched}`,
				`已结案成功: ${metrics.completedCount} | 失败/熔断: ${metrics.failedCount}`,
				"------------------------------------------------------------------",
			];
			for (const s of slots) {
				const statusTag = s.status === "running" ? `[RUNNING - ${s.modelTier}]` : `[${s.status.toUpperCase()}]`;
				lines.push(`• 槽位 ${s.id}: ${statusTag} Worker: ${s.workerId || "空闲"} | 端点: ${s.endpointId || "无"} | 耗时: ${Math.round(s.elapsedMs / 1000)}s | 轮次: ${s.turnCount}`);
				if (s.status === "running") {
					lines.push(`  当前动作: ${s.currentAction}`);
				}
			}
			lines.push("==================================================================");
			console.log(lines.join("\n"));
			ctx.ui.notify("已在终端输出 PiX-Swarm 集群调度池状态", "info");
		},
	});

	pi.registerCommand("report", {
		description: "生成渗透测试报告（含画板子图 + 台账证据展示与管理摘要草稿）",
		handler: async (_args, ctx) => {
			const file = await writeReport();
			ctx.ui.notify(`报告已生成：${file}`, "info");
		},
	});

	pi.registerCommand("cleanup", {
		description: "显式清理本会话生成的临时 proxychains 路由配置文件",
		handler: async (_args, ctx) => {
			const summary = await cleanupPivotConfigs();
			ctx.ui.notify(
				`临时文件清理完成：共 ${summary.totalItems} 项，已清理 ${summary.cleanedCount}，失败 ${summary.failedCount}（成功率 ${summary.successRate}%）`,
				summary.failedCount > 0 ? "warning" : "info",
			);
		},
	});
}
