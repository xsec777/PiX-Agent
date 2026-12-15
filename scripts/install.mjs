#!/usr/bin/env node
/**
 * PiX 安装脚本 — 把 PiX 装进本机 pi Agent
 *
 * 用法（仓库根目录执行）：
 *   node scripts/install.mjs              # 安装/更新扩展 + pi-web 补丁（默认全做）
 *   node scripts/install.mjs --no-patch   # 只装扩展，跳过 pi-web 补丁
 *   node scripts/install.mjs --status     # 查看安装状态
 *
 * 动作：
 *   1. 把 extension/*.ts + package*.json 复制到 ~/.pi/agent/extensions/pix/
 *      （依赖 typebox：目标目录没有 node_modules 时自动 npm install）
 *   2. pi-web 补丁（默认执行，幂等，升级 pi-web 后重跑 install.mjs 即可）：
 *      推理级别菜单固定为 auto/low/medium/high（PiX 出厂行为）
 *
 * 不做（用户自主）：
 *   - 不写 mcp.json（burp / chrome-devtools 等推荐 MCP 见 README §MCP）
 *   - 不装 skill（三大渗透技能包按 README §技能 自行接入）
 */

import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { execSync, spawnSync } from "node:child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const EXT_SRC = join(ROOT, "extension");
const EXT_DST = join(homedir(), ".pi", "agent", "extensions", "pix");

function collectExtensionFiles(dir, relBase = "") {
	if (!existsSync(dir)) return [];
	const out = [];
	for (const entry of readdirSync(dir)) {
		if (entry === "node_modules" || entry.startsWith(".")) continue;
		const full = join(dir, entry);
		const rel = relBase ? join(relBase, entry) : entry;
		if (statSync(full).isDirectory()) {
			out.push(...collectExtensionFiles(full, rel));
		} else {
			out.push(rel);
		}
	}
	return out;
}

const FILES = collectExtensionFiles(EXT_SRC);

/** 路径配置链（改良8）：install 时把实际仓库 tools 根与运行 profile 写入 pix-config.json，跨机分发零手工 */
export function buildMergedPixConfig(existingCfg = {}, env = process.env, rootDir = ROOT) {
	const safePrev = existingCfg && typeof existingCfg === "object" && !Array.isArray(existingCfg) ? existingCfg : {};
	const existingProfile =
		safePrev.profile === "operator" || safePrev.profile === "public_ci" ? safePrev.profile : undefined;
	return {
		...safePrev,
		profile: env.PIX_PROFILE ?? existingProfile ?? "public_ci",
		toolsRoot: join(rootDir, "tools"),
		py310: env.PIX_PY310 ?? safePrev.py310 ?? "python3",
	};
}

function writePixConfig() {
	const dstCfgPath = join(EXT_DST, "pix-config.json");
	let existingCfg = {};
	try {
		if (existsSync(dstCfgPath)) {
			const prev = JSON.parse(readFileSync(dstCfgPath, "utf8"));
			if (prev && typeof prev === "object" && !Array.isArray(prev)) {
				existingCfg = prev;
			}
		}
	} catch {}
	const cfg = buildMergedPixConfig(existingCfg, process.env, ROOT);
	writeFileSync(dstCfgPath, JSON.stringify(cfg, null, 2), "utf8");
	console.log(`✓ pix-config.json 已写入（profile=${cfg.profile}, toolsRoot=${cfg.toolsRoot}）`);
}

function status() {
	console.log("== PiX 安装状态 ==");
	if (existsSync(EXT_DST)) {
		const installed = FILES.filter((f) => existsSync(join(EXT_DST, f)));
		console.log(`扩展目录: ${EXT_DST}（${installed.length}/${FILES.length} 文件）`);
		let stale = false;
		for (const f of FILES) {
			const src = join(EXT_SRC, f);
			const dst = join(EXT_DST, f);
			if (existsSync(src) && existsSync(dst) && readFileSync(src, "utf8") !== readFileSync(dst, "utf8")) {
				stale = true;
				console.log(`  过期: ${f}（源码已更新，重跑 install.mjs 同步）`);
			}
		}
		if (!stale) console.log("  版本：与仓库源码一致 ✓");
	} else {
		console.log(`扩展目录: 未安装（${EXT_DST} 不存在）`);
	}
}

function typecheckExt() {
	const tscBin = join(EXT_SRC, "node_modules", "typescript", "bin", "tsc");
	const tsconfig = join(EXT_SRC, "tsconfig.json");
	if (!existsSync(tscBin) || !existsSync(tsconfig)) return;
	const res = spawnSync(process.execPath, [tscBin, "-p", tsconfig], { cwd: ROOT, encoding: "utf8" });
	if (res.status !== 0) {
		throw new Error(`扩展 TypeScript 校验未通过，中止同步：\n${res.stdout || ""}\n${res.stderr || ""}`);
	}
}

function pruneStaleExtFiles() {
	const keep = new Set(FILES.map((f) => f.replace(/\\/g, "/")));
	const existing = collectExtensionFiles(EXT_DST);
	for (const rel of existing) {
		const norm = rel.replace(/\\/g, "/");
		if (norm === "pix-config.json") continue;
		if (!keep.has(norm)) {
			try {
				rmSync(join(EXT_DST, rel), { force: true });
				console.log(`- 清理过期扩展文件: ${norm}`);
			} catch {}
		}
	}
}

function installExt() {
	if (!process.argv.includes("--skip-typecheck")) {
		typecheckExt();
	}
	mkdirSync(EXT_DST, { recursive: true });
	pruneStaleExtFiles();
	for (const f of FILES) {
		const src = join(EXT_SRC, f);
		if (!existsSync(src)) throw new Error(`源文件缺失: ${src}`);
		mkdirSync(dirname(join(EXT_DST, f)), { recursive: true });
		cpSync(src, join(EXT_DST, f));
	}
	if (!existsSync(join(EXT_DST, "node_modules", "typebox"))) {
		console.log("安装扩展依赖（typebox）…");
		execSync("npm install --no-fund --no-audit", { cwd: EXT_DST, stdio: "inherit" });
	}
	writePixConfig();
	console.log(`✓ 扩展已安装到 ${EXT_DST}`);
	console.log("  重启 pi / pi-web 后生效；启动通知应显示「PiX 已加载」");
}

function patchWeb() {
		// 同步定制版 pi-web-source 构建产物
		const customNext = join(ROOT, "pi-web-source", ".next");
		const globalNext = join(homedir(), "AppData", "Roaming", "npm", "node_modules", "@agegr", "pi-web", ".next");
		if (existsSync(customNext) && existsSync(dirname(globalNext))) {
			try {
				cpSync(customNext, globalNext, { recursive: true, force: true });
				console.log("✓ 定制版 PiX UI (.next 构建产物) 已同步至全局 pi-web");
			} catch (e) {
				console.log("同步定制 UI 构建产物提示:", e.message);
			}
		}

		const script = join(ROOT, "scripts", "patch-piweb.py");
	try {
		execSync(`python "${script}"`, { stdio: "inherit" });
	} catch {
		console.error("pi-web 补丁失败：确认已安装 Python 与 @agegr/pi-web，或查看 scripts/patch-piweb.py");
		process.exitCode = 1;
	}
	// F8 根因防护：磁盘补了但运行中的 pi-web 内存里还是旧 build
	if (process.argv.includes("--restart-piweb")) {
		restartPiweb();
	} else {
		console.log("提示：若 pi-web 正在运行，需重启 + 浏览器强刷才能看到新推理菜单（或直接用 --restart-piweb）");
	}
}

/** 杀掉 pi-web 进程链（sh 启动器 / node pi-web.js / next start 子进程——按端口 owner + cmdline 双保险） */
function restartPiweb() {
	try {
		const pidSet = new Set();
		// ① 端口 owner（next start 子进程 cmdline 里没有 "pi-web" 字样，2026-10-13 实锤旧 next server
		//    占着 30141 杀不掉、新进程起不来、页面永远旧 build）
		try {
			const portOut = execSync(
				`powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 30141 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique"`,
				{ encoding: "utf8", shell: false },
			);
			for (const p of portOut.split(/\s+/)) if (/^\d+$/.test(p)) pidSet.add(p);
		} catch {}
		// ② cmdline 兜底（壳进程 + 可能改名的情况）
		const out = execSync(
			`powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'pi-web|next start' } | ForEach-Object { $_.ProcessId }"`,
			{ encoding: "utf8", shell: false },
		);
		for (const p of out.split(/\s+/)) if (/^\d+$/.test(p)) pidSet.add(p);
		const pids = [...pidSet];
		if (pids.length === 0) {
			console.log("pi-web 未在运行，无需重启（启动用 scripts/pix-web.cmd）");
			return;
		}
		for (const pid of pids) {
			spawnSync("taskkill", ["/PID", pid, "/T", "/F"], { stdio: "ignore", shell: false });
		}
		console.log(`已停止 pi-web 进程链（${pids.length} 个 PID：${pids.join(",")}）。重新启动：scripts/pix-web.cmd，然后浏览器强刷。`);
	} catch (e) {
		console.error("重启 pi-web 失败：", e.message);
		process.exitCode = 1;
	}
}

if (process.argv[1] && /install\.mjs$/i.test(process.argv[1].replace(/\\/g, "/"))) {
	const cliFlags = new Set(process.argv.slice(2));
	const knownFlags = new Set(["--status", "--no-patch", "--restart-piweb", "--skip-typecheck"]);
	const unknownFlags = [...cliFlags].filter((f) => !knownFlags.has(f));

	if (unknownFlags.length > 0) {
		console.error(`用法: node scripts/install.mjs [--no-patch | --status | --restart-piweb | --skip-typecheck] (未知参数: ${unknownFlags.join(", ")})`);
		process.exitCode = 1;
	} else if (cliFlags.has("--status")) {
		status();
	} else if (cliFlags.has("--no-patch")) {
		installExt();
	} else if (cliFlags.has("--restart-piweb")) {
		installExt();
		patchWeb(); // 含 --restart-piweb 分支
	} else {
		installExt();
		patchWeb();
	}
}
