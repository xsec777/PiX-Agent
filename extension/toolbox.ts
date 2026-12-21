/**
 * toolbox.ts — 工具注册表网关（三入口：list / howto / search）
 *
 * 发现式工具面：完整工具目录不占 system prompt，
 * Agent 经 toolbox 工具按需发现（list→howto→用 bash 执行），
 * 工具卡内嵌于注册表，人工维护 hardRules（双层说明书思想的简化）。
 *
 * 数据源：内嵌 TOOLBOX（31 实测 + 8 扩展位，路径 = 项目内 tools/ 随包分发）。
 * howto 状态：会话内记录已读卡工具（供读卡门禁 gate.ts 判定）。
 */

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Type } from "typebox";
import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { getRuntimeConfig } from "./runtime-config.ts";
import { PY310, TOOLBOX, TOOLS_ROOT, type ToolCard, type ToolCategory } from "./toolbox-data.ts";

/** 本会话已 howto 读卡的工具名集合（兼容直接 bash 门禁；结构化 cli_exec 无需先读卡） */
const howtoDone = new Set<string>();
export function hasBeenRead(cardName: string): boolean {
	return howtoDone.has(cardName.toLowerCase());
}

const CATEGORY_LABEL: Record<ToolCategory, string> = {
	recon: "信息收集（子域/存活/指纹/端口/目录/JS/爬虫）",
	intranet: "内网与横向",
	exploit: "漏洞验证与利用",
	crypto: "解密与凭证",
	reverse: "逆向与二进制分析",
	cloud: "云环境（只读口径）",
	mobile: "移动端分析",
	util: "基础件",
};

interface ExternalRegistryJson {
	runtimes?: Record<string, string>;
	tools?: Array<Record<string, any>>;
}

function firstExistingPath(candidates: string[]): string {
	for (const c of candidates) {
		if (c && existsSync(c)) return c;
	}
	return candidates[0] ?? "";
}

function resolveExternalRoots(extRegistryPath: string): Record<string, string> {
	// extRegistryPath: <ext-dir>/cli_registry.json
	const skillRoot = dirname(dirname(dirname(extRegistryPath)));
	const xtCfgPath = process.env.XT_CONFIG || join(skillRoot, "xt.config.json");
	const runtimeRoots = getRuntimeConfig().externalRoots ?? {};
	let fileCfg: Record<string, any> = {};
	try {
		if (existsSync(xtCfgPath)) {
			fileCfg = JSON.parse(readFileSync(xtCfgPath, "utf8")) as Record<string, any>;
		}
	} catch {}
	const rtCfg = (fileCfg.runtimes && typeof fileCfg.runtimes === "object" ? fileCfg.runtimes : {}) as Record<
		string,
		string
	>;

	const hackerRoot =
		process.env.XT_HACKER_ROOT ||
		runtimeRoots.HACKER_ROOT ||
		String(fileCfg.hacker_root ?? "") ||
		dirname(TOOLS_ROOT);
	const onefoxRoot =
		process.env.XT_ONEFOX_ROOT ||
		runtimeRoots.ONEFOX_ROOT ||
		String(fileCfg.onefox_root ?? "") ||
		join(TOOLS_ROOT, "onefox");
	const pixToolsRoot =
		process.env.XT_PIX_TOOLS_ROOT ||
		runtimeRoots.PIX_TOOLS_ROOT ||
		(typeof fileCfg.pix_tools_root === "string" && !fileCfg.pix_tools_root.startsWith("~")
			? fileCfg.pix_tools_root
			: "") ||
		TOOLS_ROOT;
	const mingwBin =
		process.env.XT_MINGW_BIN ||
		runtimeRoots.MINGW_BIN ||
		String(fileCfg.mingw_bin ?? "") ||
		firstExistingPath(["C:\\mingw64\\bin", "/usr/bin"]);
	const python310 =
		process.env.XT_PYTHON310 ||
		runtimeRoots.PYTHON310 ||
		rtCfg.python310 ||
		PY310;
	const java8 =
		process.env.XT_JAVA8 || runtimeRoots.JAVA8 || rtCfg.java8 || "java";
	const java21 =
		process.env.XT_JAVA21 || runtimeRoots.JAVA21 || rtCfg.java21 || "java";

	return {
		HACKER_ROOT: hackerRoot,
		ONEFOX_ROOT: onefoxRoot,
		PIX_TOOLS_ROOT: pixToolsRoot,
		MINGW_BIN: mingwBin,
		PYTHON310: python310,
		JAVA8: java8,
		JAVA21: java21,
	};
}

function expandTokens(raw: string, roots: Record<string, string>): string {
	let out = raw;
	for (const [k, v] of Object.entries(roots)) {
		if (v) out = out.replaceAll(`{${k}}`, v);
	}
	return out;
}

function mapExternalEntryToCard(
	entry: Record<string, any>,
	rawRuntimes: Record<string, string>,
	roots: Record<string, string>,
): ToolCard | null {
	const id = String(entry.id ?? "").trim();
	if (!id) return null;
	const runtimes: Record<string, string> = {};
	for (const [k, v] of Object.entries(rawRuntimes)) {
		runtimes[k] = expandTokens(String(v), roots);
	}
	const rawCat = String(entry.category ?? "util").toLowerCase();
	const cat: ToolCategory =
		rawCat === "recon" ||
		rawCat === "intranet" ||
		rawCat === "exploit" ||
		rawCat === "crypto" ||
		rawCat === "reverse" ||
		rawCat === "cloud" ||
		rawCat === "mobile" ||
		rawCat === "util"
			? rawCat
			: "util";
	const rtRaw = String(entry.runtime ?? "direct");
	let runtimePath: string | undefined;
	if (rtRaw === "py3106") runtimePath = runtimes.py3106;
	else if (rtRaw === "onefox_py312") runtimePath = runtimes.onefox_py312;
	else if (rtRaw === "tool_venv")
		runtimePath = entry.runtime_path ? expandTokens(String(entry.runtime_path), roots) : undefined;
	else if (rtRaw === "java8_jar" || rtRaw === "java8_cp") runtimePath = runtimes.java8;
	else if (rtRaw === "java21_jar") runtimePath = runtimes.java21;

	const tmplArgs = Array.isArray(entry.usage_template) ? entry.usage_template.map(String).join(" ") : "";
	const status = String(entry.status ?? "healthy").toLowerCase();
	const traps = Array.isArray(entry.traps) ? entry.traps.map(String) : [];
	return {
		id,
		name: String(entry.id ?? entry.name),
		category: cat,
		aliases: Array.isArray(entry.aliases) ? entry.aliases.map(String) : [],
		purpose: String(entry.purpose ?? id),
		tested: status === "healthy",
		healthStatus:
			status === "expired" || status === "degraded" || status === "disabled" ? status : "healthy",
		runtime: (rtRaw === "py3106" ? "python" : rtRaw) as ToolCard["runtime"],
		path: entry.binary ? expandTokens(String(entry.binary), roots) : undefined,
		runtimePath,
		mainClass: entry.main_class ? String(entry.main_class) : undefined,
		extraPath: Array.isArray(entry.extra_path)
			? entry.extra_path.map((p) => expandTokens(String(p), roots))
			: undefined,
		allowedExitCodes: Array.isArray(entry.allowed_exit_codes) ? entry.allowed_exit_codes.map(Number) : undefined,
		clearProxy: Boolean(entry.clear_proxy),
		execMode: entry.exec_mode === "daemon" ? "daemon" : "oneshot",
		cwdPolicy: entry.cwd_policy === "tool_dir" ? "tool_dir" : "isolated_session_tmp",
		forcedAppendArgs: Array.isArray(entry.forced_append_if_missing)
			? entry.forced_append_if_missing.map(String)
			: undefined,
		guardProfile: entry.guard_profile ? String(entry.guard_profile) : undefined,
		invocation: `<path>${tmplArgs ? ` ${tmplArgs}` : ""}`,
		hardRules: traps.length > 0 ? traps : ["推荐通过 cli_exec 结构化参数调用，禁止传桌面 GUI 参数"],
		traps,
		source: "external",
	};
}

/** 注册表 = 内嵌随包工具 + 可选外部 cli_registry.json 扩展库（支持占位符与零拷贝合并，不重复覆盖同名健康项） */
export function loadRegistry(): ToolCard[] {
	const cards: ToolCard[] = TOOLBOX.map((c) => ({ ...c, id: c.id ?? c.name.toLowerCase(), source: "builtin" as const }));
	const cfg = getRuntimeConfig();
	const extPath = cfg.externalToolRegistryPath;
	if (!extPath || !existsSync(extPath)) {
		return cards;
	}
	try {
		const parsed = JSON.parse(readFileSync(extPath, "utf8")) as ExternalRegistryJson;
		const roots = resolveExternalRoots(extPath);
		const runtimes = parsed.runtimes ?? {};
		const existingKeys = new Set(cards.map((c) => (c.id ?? c.name).toLowerCase()));
		for (const item of parsed.tools ?? []) {
			const mapped = mapExternalEntryToCard(item, runtimes, roots);
			if (!mapped) continue;
			const key = (mapped.id ?? mapped.name).toLowerCase();
			if (existingKeys.has(key)) continue;
			existingKeys.add(key);
			cards.push(mapped);
		}
	} catch {
		// 外部配置损坏时静默回退内置工具箱，不阻断会话
	}
	return cards;
}

/** 可用性探测（真实考虑 healthStatus、解释器与 extraPath DLL 目录） */
export function availability(card: ToolCard): { available: boolean; reason: string } {
	if (card.healthStatus === "expired" || card.healthStatus === "disabled" || card.healthStatus === "degraded") {
		return {
			available: false,
			reason: `${card.healthStatus}${card.traps?.[0] ? `：${card.traps[0]}` : ""}`,
		};
	}
	if (!card.tested && !card.path) {
		return { available: false, reason: card.installHint ? `扩展位未安装：${card.installHint}` : "未安装" };
	}
	if (
		card.runtime === "python" ||
		card.runtime === "onefox_py312" ||
		card.runtime === "tool_venv" ||
		card.runtime === "java" ||
		card.runtime === "java8_jar" ||
		card.runtime === "java8_cp" ||
		card.runtime === "java21_jar"
	) {
		if (card.runtimePath && !existsSync(card.runtimePath)) {
			return { available: false, reason: `解释器不存在: ${card.runtimePath}` };
		}
	}
	if (card.path && !existsSync(card.path)) {
		return { available: false, reason: `可执行文件不存在: ${card.path}` };
	}
	if (card.extraPath) {
		for (const dir of card.extraPath) {
			if (!existsSync(dir)) {
				return { available: false, reason: `依赖 DLL 目录缺失: ${dir}` };
			}
		}
	}
	return { available: true, reason: "ok" };
}

/** 路径类占位符替换（参数类占位符 <域名> 等保留给模型填） */
function hydrateInvocation(card: ToolCard, text: string): string {
	const wordlistsRoot = TOOLS_ROOT + "\\wordlists";
	return text
		.replace(/<path>/g, (card.path ?? "<path缺失>").replace(/\\/g, "/"))
		.replace(/<runtime>/g, card.runtimePath ?? card.runtime)
		.replace(/<workdir>/g, (card.workdir ?? "").replace(/\\/g, "/"))
		.replace(/<wordlists>/g, wordlistsRoot.replace(/\\/g, "/"))
		.replace(/<字典路径>/g, (wordlistsRoot + "\\网站目录字典\\dicc.txt").replace(/\\/g, "/"));
}

function renderCard(card: ToolCard): string {
	const av = availability(card);
	const L: string[] = [];
	L.push(`# 工具卡 · ${card.name} [${CATEGORY_LABEL[card.category]}]`);
	L.push(`用途：${card.purpose}`);
	L.push(`可用性：${av.available ? "✅ 可用" : `❌ ${av.reason}`}`);
	L.push(`运行方式：${card.runtime}${card.runtimePath ? `（${card.runtimePath}）` : ""}`);
	if (card.path) L.push(`实际路径：${card.path}`);
	if (card.workdir) L.push(`工作目录：${card.workdir}`);
	L.push("");
	L.push(`## 唯一姿势（偏离 = 预期失败；<路径类>占位符已替换为实际值，尖括号参数由你填）`);
	L.push("```bash");
	if (card.workdir) L.push(`cd ${card.workdir.replace(/\\/g, "/")}`);
	if (card.runtime === "python") L.push(`NO_PROXY=127.0.0.1,localhost HTTP_PROXY= HTTPS_PROXY= ${card.runtimePath} ${(card.path ?? "").replace(/\\/g, "/")}`);
	else L.push(hydrateInvocation(card, card.invocation));
	L.push("```");
	if (card.runtime !== "direct" && card.invocation) {
		L.push(`姿势模板：${hydrateInvocation(card, card.invocation)}`);
	}
	L.push("");
	L.push("## 硬约束（违反=翻车或越红线）");
	card.hardRules.forEach((r, i) => L.push(`${i + 1}. ${r}`));
	if (card.params?.length) {
		L.push("");
		L.push("## 参数速查");
		L.push(...card.params.map((p) => `- ${p}`));
	}
	if (card.rate) {
		L.push("");
		L.push(`## 限速：${card.rate}`);
	}
	if (card.traps?.length) {
		L.push("");
		L.push("## 已知陷阱");
		L.push(...card.traps.map((t) => `- ${t}`));
	}
	if (card.installHint) {
		L.push("");
		L.push(`## 安装：${card.installHint}`);
	}
	return L.join("\n");
}

/** 关键词打分（中英 aliases + purpose 模糊匹配） */
function score(card: ToolCard, query: string): { score: number; why: string[] } {
	const q = query.toLowerCase();
	const why: string[] = [];
	let s = 0;
	if (card.name.toLowerCase().includes(q)) {
		s += 5;
		why.push(`名称命中`);
	}
	for (const a of card.aliases) {
		if (a.toLowerCase().includes(q) || q.includes(a.toLowerCase())) {
			s += 3;
			why.push(`别名「${a}」`);
		}
	}
	if (card.purpose.toLowerCase().includes(q)) {
		s += 2;
		why.push("用途命中");
	}
	return { score: s, why };
}

/** 全量工具卡手册（/toolbox export 用）：按类别分组的单文件 MD */
export function renderAllCards(): string {
	const registry = loadRegistry();
	const L: string[] = [
		`# PiX 工具卡手册`,
		"",
		`导出于 ${new Date().toLocaleString()} · ${registry.length} 个工具（随包 tools/ 内置）`,
		"",
	];
	const byCat = new Map<string, ToolCard[]>();
	for (const c of registry) {
		if (!byCat.has(c.category)) byCat.set(c.category, []);
		byCat.get(c.category)!.push(c);
	}
	for (const [cat, cards] of byCat) {
		L.push(`---`, ``, `# ${CATEGORY_LABEL[cat as ToolCategory] ?? cat}`, ``);
		for (const c of cards) L.push(renderCard(c), "");
	}
	return L.join("\n");
}

export interface ToolboxQueryResult {
	text: string;
	details: { count?: number; tool?: string };
}

/** 查询/读卡核心执行器（供主控工具与独立 Worker 复用，共用 howtoDone 状态） */
export function executeToolboxQuery(params: {
	action: "list" | "howto" | "search";
	tool?: string;
	task?: string;
}): ToolboxQueryResult {
	const registry = loadRegistry();
	if (params.action === "list") {
		const byCat = new Map<ToolCategory, ToolCard[]>();
		for (const c of registry) {
			if (!byCat.has(c.category)) byCat.set(c.category, []);
			byCat.get(c.category)!.push(c);
		}
		const L: string[] = [`PiX 工具注册表（${registry.length} 个）——调用前先 howto 读卡：`];
		for (const [cat, cards] of byCat) {
			L.push("");
			L.push(`【${CATEGORY_LABEL[cat]}】`);
			for (const c of cards) {
				const av = availability(c);
				L.push(`- ${c.name}${c.tested ? "" : "（扩展位）"}：${c.purpose}${av.available ? "" : ` ⚠️不可用——${av.reason}`}`);
			}
		}
		return { text: L.join("\n"), details: { count: registry.length } };
	}
	if (params.action === "howto") {
		const name = (params.tool ?? "").trim().toLowerCase();
		const card = registry.find((c) => c.name.toLowerCase() === name || c.aliases.some((a) => a.toLowerCase() === name));
		if (!card) {
			const near = registry.filter((c) => c.name.toLowerCase().includes(name)).map((c) => c.name).slice(0, 5);
			return {
				text: `未找到工具「${params.tool}」。${near.length ? `相近名称：${near.join("、")}` : "用 toolbox action=list 查全量清单。"}`,
				details: {},
			};
		}
		howtoDone.add(card.name.toLowerCase());
		return { text: renderCard(card), details: { tool: card.name } };
	}
	const query = (params.task ?? "").trim();
	if (!query) {
		return { text: "search 需要 task 参数，如 toolbox({action:'search', task:'子域收集'})", details: {} };
	}
	const ranked = registry
		.map((c) => ({ card: c, ...score(c, query) }))
		.filter((x) => x.score > 0)
		.sort((a, b) => b.score - a.score)
		.slice(0, 3);
	if (ranked.length === 0) {
		return { text: `无匹配工具（关键词「${query}」）。用 action=list 查全量。`, details: {} };
	}
	const L: string[] = [`任务「${query}」候选工具（top${ranked.length}）：`];
	for (const r of ranked) {
		const av = availability(r.card);
		L.push("");
		L.push(`● ${r.card.name} —— ${r.card.purpose}`);
		L.push(`  匹配理由：${r.why.join("；")}${av.available ? "" : ` ⚠️不可用——${av.reason}`}`);
		L.push(`  确认使用请执行 toolbox({action:'howto', tool:'${r.card.name}'}) 读完整工具卡`);
	}
	return { text: L.join("\n"), details: {} };
}

export function registerToolboxTool(pi: ExtensionAPI): void {
	pi.registerTool({
		name: "toolbox",
		label: "渗透工具箱",
		description:
			"渗透工具注册表网关。action=list 列全量工具（分类分组）；action=howto 查单个工具卡（最佳姿势/参数/陷阱）；" +
			"action=search 按任务关键词找工具（返回 top3 候选）。可按需查阅，直接在命令行中调用相应工具。",
		parameters: Type.Object({
			action: Type.Union([Type.Literal("list"), Type.Literal("howto"), Type.Literal("search")], {
				description: "list=全量清单 / howto=单个工具卡 / search=按任务找工具",
			}),
			tool: Type.Optional(Type.String({ description: "howto 时必填：工具名（如 sqlmap）" })),
			task: Type.Optional(Type.String({ description: "search 时必填：任务描述（如「目录爆破」「JS 提 AK/SK」）" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<{ count?: number; tool?: string }>> {
			const res = executeToolboxQuery(params);
			return { content: [{ type: "text", text: res.text }], details: res.details };
		},
	});
}
