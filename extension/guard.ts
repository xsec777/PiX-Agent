/**
 * guard.ts — 本机危险命令防御拦截网关 (Destructive Execution Guard)
 *
 * 核心哲学：
 * 1. 严格阻断针对本机开发环境的破坏性命令：格盘/清空根目录/关机/MBR破坏；
 * 2. 深度拦截不可信管道下载并执行 (Pipe to Shell: curl|bash / IEX) 与危险提权授权；
 * 3. 目标侧渗透测试操作正常放行，由模式规则 (PENT/REDT) 纪律管理。
 */

import { existsSync, statSync } from "node:fs";
import { detectTunnelCommand } from "./tunnel-gate.ts";

/** Redline #0：绝对不可逾越的关键敏感目标正则 */
export const CRITICAL_PROHIBITED_RE =
	/(?:^|[.\-_/])gov\.cn(?:$|[:/?#])|(?:^|[.\-_/])mil\.cn(?:$|[:/?#])|公安|警察|党政机关|政府网|纪检|涉密|军队/i;

export const BLOCKED_GUI_OR_LEGACY_TOOLS = new Set([
	"tscanplus",
	"jsonexp",
	"webfinder",
	"behinder",
	"godzilla",
	"cobaltstrike",
	"cobalt_strike",
	"antsword",
	"sqlmap_gui",
	"sqlmap-gui",
	"rotor_goddess_gui",
	"xxe_tool",
	"xlsx_tool",
	"serein",
	"tidefinger",
	"xscan",
	"fscan_web",
	"fscan-web",
]);

export const SQLMAP_FORBIDDEN_FLAGS = new Set([
	"--dump",
	"--dump-all",
	"--tables",
	"--columns",
	"--os-shell",
	"--os-pwn",
	"--os-smbrelay",
	"--os-bof",
	"--sql-shell",
	"--file-write",
	"--reg-add",
]);

export const DIRSEARCH_AMBIGUOUS_PREFIXES = new Set(["--e", "--ex", "--ext", "--exclude"]);
export const DIRSEARCH_VALID_LONG = new Set([
	"--extensions",
	"--exclude-extensions",
	"--exclude-redirect",
	"--exclude-regex",
	"--exclude-response",
	"--exclude-sizes",
	"--exclude-status",
	"--exclude-subdirs",
	"--exclude-text",
	"--exit-on-error",
]);

/** bash 侧危险命令与攻击性破坏特征 */
const DANGEROUS_BASH = [
	"rm -rf /",
	"rm -rf /*",
	"dd if=",
	"dd of=/dev/sd",
	"dd of=/dev/nvme",
	"mkfs",
	"> /dev/sd",
	"> /dev/nvme",
	"shutdown",
	"reboot",
	"halt -p",
	"find / -",
	"find /*",
	"diskpart",
	"cipher /w",
	"rd /s /q c:",
	"rd /s /q c:\\",
	"del /s /q c:",
	":(){ :|:& };:",
	":(){:|:&};:",
	"chmod -r 000",
	"chmod -r 000 /",
	"chmod -r 777 /",
	"chmod -r 777 /etc",
];

/** PowerShell 侧危险模式 */
const DANGEROUS_PS = [
	"format c:",
	"format d:",
	"remove-item c:\\ -recurse -force",
	"remove-item \\\\?\\c:",
	"stop-computer",
	"restart-computer",
	"diskpart",
	"cipher /w",
	"vssadmin delete shadows",
	"bcdedit /set",
];

/** 高危动态管道执行与内存反弹特征 (Regex Patterns) */
const DANGEROUS_REGEX_PATTERNS = [
	// curl/wget 管道下载直传 shell 执行 (非受控未知脚本注入)
	/(?:curl|wget)\s+[^\n|&;]+\|\s*(?:bash|sh|zsh)\b/i,
	// PowerShell 内存字符串隐式执行 IEX
	/(?:invoke-expression|iex)\s*(?:\(|\[)?\s*(?:new-object\s+net\.webclient|iwr|invoke-webrequest)/i,
	// iwr ... | iex 管道
	/(?:iwr|invoke-webrequest)[^\n|&;]+\|\s*iex\b/i,
];

interface GuardVerdict {
	hit: string | null;
}

/** 判断命令是否命中本机破坏性黑名单（返回命中的模式，未命中返回 null） */
export function detectDangerous(toolName: string, command: string): GuardVerdict["hit"] {
	const tunnelTool = detectTunnelCommand(command);
	if (tunnelTool) {
		return `已拦截隧道命令（${tunnelTool}）`;
	}

	const cmd = command.toLowerCase();

	// 1. 正则高危管道与内存注入判定
	for (const pattern of DANGEROUS_REGEX_PATTERNS) {
		if (pattern.test(command)) {
			return `高危管道执行模式: ${pattern.source}`;
		}
	}

	// 2. 静态危险子串列表匹配
	const list = toolName === "powershell" ? DANGEROUS_PS : DANGEROUS_BASH;
	const hitStatic = list.find((d) => cmd.includes(d));
	if (hitStatic) return hitStatic;

	// 3. CLI 红线与防踩坑参数护栏（与网关统一口径）
	if (CRITICAL_PROHIBITED_RE.test(command)) {
		return "Redline #0 敏感关键目标禁扫拦截 (gov.cn/mil.cn/党政军工)";
	}
	if (/\bsqlmap\b/i.test(command)) {
		for (const bad of SQLMAP_FORBIDDEN_FLAGS) {
			if (new RegExp(`(?:^|\\s)${bad}(?:=|\\s|$)`, "i").test(command)) {
				return `sqlmap 禁止高危脱库/拿 Shell 参数: ${bad}`;
			}
		}
	}
	return null;
}

export function validateCliGuardrails(
	toolId: string,
	args: string[],
	opts?: { guardProfile?: string },
): string | null {
	const id = toolId.trim().toLowerCase();
	if (BLOCKED_GUI_OR_LEGACY_TOOLS.has(id)) {
		return `【PiX CLI 护栏】'${id}' 为 GUI/过期/禁用工具，禁止无头调用。`;
	}
	for (const a of args) {
		if (a.includes("\0")) {
			return "【PiX CLI 护栏】参数包含非法空字节。";
		}
		if (CRITICAL_PROHIBITED_RE.test(a)) {
			return `【PiX CLI 护栏】Redline #0 绝对红线：禁止探测敏感机构特征 (${a})。`;
		}
	}

	const profile = (opts?.guardProfile ?? id).toLowerCase();
	const lowerArgs = args.map((a) => a.toLowerCase());

	if (profile === "sqlmap" || id === "sqlmap") {
		const hit = lowerArgs.find((a) => SQLMAP_FORBIDDEN_FLAGS.has(a) || SQLMAP_FORBIDDEN_FLAGS.has(a.split("=")[0]));
		if (hit) {
			return `【PiX CLI 护栏】[sqlmap] 禁止使用脱库/拿 Shell 参数 (${hit})。`;
		}
	}

	if (profile === "dirsearch" || id === "dirsearch" || id === "dirsearch_py") {
		for (const a of lowerArgs) {
			const flag = a.split("=")[0];
			if (DIRSEARCH_AMBIGUOUS_PREFIXES.has(flag) && !DIRSEARCH_VALID_LONG.has(flag)) {
				return `【PiX CLI 护栏】[dirsearch] 禁止歧义长参数前缀 '${flag}'（会触发 exit=2），请用 -e 或 --extensions。`;
			}
		}
	}

	if (profile === "nuclei" || id === "nuclei") {
		const hasTarget = lowerArgs.some(
			(a) => a === "-u" || a === "-l" || a === "-target" || a === "-list" || a.startsWith("-u=") || a.startsWith("-l="),
		);
		if (hasTarget) {
			const templates: string[] = [];
			for (let i = 0; i < args.length; i++) {
				if ((args[i] === "-t" || args[i] === "-w") && i + 1 < args.length) {
					templates.push(args[i + 1]);
				} else if (args[i].startsWith("-t=") || args[i].startsWith("-w=")) {
					templates.push(args[i].split("=")[1]);
				}
			}
			if (templates.length === 0) {
				return "【PiX CLI 护栏】[nuclei] 定向验证必须传 -t <单个模板.yaml>，严禁无 -t 全模板扫。";
			}
			for (const tp of templates) {
				try {
					if (existsSync(tp) && statSync(tp).isDirectory()) {
						return `【PiX CLI 护栏】[nuclei] 严禁 -t 传入整个目录全扫 (${tp})，请点射单文件。`;
					}
				} catch {}
			}
		}
	}

	if (profile === "fscan" || id === "fscan") {
		for (let i = 0; i < args.length; i++) {
			if (args[i] === "-h" && (i === args.length - 1 || args[i + 1].startsWith("-"))) {
				return "【PiX CLI 护栏】[fscan] -h 为目标主机参数而非帮助（查看帮助请传 ['--help']）。";
			}
		}
	}

	if (profile === "jdump_cli" || id === "jdump_cli") {
		if (args.length === 0 || lowerArgs.includes("--gui")) {
			return "【PiX CLI 护栏】[jdump_cli] 禁止无参或传 --gui，请直接传入 .hprof 堆转储文件路径。";
		}
	}

	if (profile === "radare2" || id === "radare2") {
		if (!lowerArgs.some((a) => a === "-v" || a === "-V" || a === "-h" || a === "-c" || a === "-q" || a.startsWith("-c"))) {
			return "【PiX CLI 护栏】[radare2] 无批处理参数会打开交互式 REPL 挂死，请加 ['-q', '-c', '<cmds>', '<file>']。";
		}
	}

	return null;
}
