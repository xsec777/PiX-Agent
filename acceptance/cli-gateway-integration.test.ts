/**
 * cli-gateway-integration.test.ts — PiX Phase A/B/C CLI 网关适配与缺陷修复回归测试
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { executeStructuredCli } from "../extension/cli-runner.ts";
import { decodeProcessBytes, globalExecutionManager } from "../extension/execution-manager.ts";
import { validateCliGuardrails } from "../extension/guard.ts";
import { evaluateShellPreExecution } from "../extension/hooks/tool-pipeline.ts";
import { PROXYCHAINS_EXE, resolveProxychainsExecutable, wrapCommandWithPivot } from "../extension/pivot-router.ts";
import { recordPivotSession, resetState } from "../extension/state.ts";
import { availability, loadRegistry } from "../extension/toolbox.ts";

console.log("==================================================================");
console.log("🧪  PiX 纯 CLI 工具适配与网关融合回归测试 (5 组断言)");
console.log("==================================================================\n");

// 1. Proxychains 二进制修正：存在 proxychains_win32_x64.exe 时优先使用；无本地二进制时回退原生环境变量代理
{
	console.log("[测试 1/5] pivot-router 优先解析 proxychains_win32_x64.exe 并安全回退原生代理...");
	const fakeToolsRoot = mkdtempSync(join(tmpdir(), "pix-proxy-tools-"));
	const pcDir = join(fakeToolsRoot, "03_Intranet", "proxychains");
	try {
		mkdirSync(pcDir, { recursive: true });
		const x64Exe = join(pcDir, "proxychains_win32_x64.exe");
		writeFileSync(x64Exe, "stub", "utf8");
		const exe = resolveProxychainsExecutable(fakeToolsRoot);
		assert.ok(exe.endsWith("proxychains_win32_x64.exe"), `实际解析: ${exe}`);

		resetState();
		recordPivotSession({
			sourceHostId: "dmz_1",
			tunnelType: "socks5",
			localListenPort: 19988,
			egressSubnets: ["10.88.0.0/24"],
		});
		const wrapped = wrapCommandWithPivot("nmap -sT 10.88.0.5", "10.88.0.5", "powershell");
		if (existsSync(PROXYCHAINS_EXE)) {
			assert.equal(wrapped.strategy, "proxychains");
			assert.ok(wrapped.command.includes("proxychains_win32_x64.exe"), `未切到 64 位 proxychains: ${wrapped.command}`);
			assert.ok(!wrapped.command.includes("proxychains4.exe"), "禁止继续包裹失效的 proxychains4.exe");
		} else {
			assert.equal(wrapped.strategy, "native");
			assert.ok(wrapped.command.startsWith('$env:ALL_PROXY="socks5://127.0.0.1:19988"; '), `回退原生代理语法异常: ${wrapped.command}`);
		}
		assert.ok(!wrapped.command.includes("&&"), "PowerShell 不得拼接 bash 语法");
		resetState();
	} finally {
		rmSync(fakeToolsRoot, { recursive: true, force: true });
	}
	console.log("  → 通过 ✓");
}

// 2. ExecutionManager GBK/UTF-8 解码 + 非零合法退出码 + artifactCwd 隔离
{
	console.log("[测试 2/5] decodeProcessBytes GBK/UTF-8 双解码与 allowedExitCodes...");
	assert.equal(decodeProcessBytes(Buffer.from("正常UTF8", "utf8")), "正常UTF8");
	assert.equal(decodeProcessBytes(Buffer.from([0xd6, 0xd0, 0xce, 0xc4, 0x47, 0x42, 0x4b])), "中文GBK");

	const tmpDir = mkdtempSync(join(tmpdir(), "pix-exec-gbk-"));
	const artDir = mkdtempSync(join(tmpdir(), "pix-exec-art-"));
	try {
		const res = await globalExecutionManager.submitAndWait({
			command: "gbk-exit-64-test",
			cwd: tmpDir,
			artifactCwd: artDir,
			allowedExitCodes: [0, 64],
			directExec: {
				executable: process.execPath,
				args: [
					"-e",
					"process.stdout.write(Buffer.from([0xd6,0xd0,0xce,0xc4,0x20])); process.stdout.write('X'.repeat(2600)); process.exit(64);",
				],
			},
			waitMs: 5000,
		});
		assert.equal(res.completed, true);
		assert.equal(res.snapshot.status, "completed", "合法非零退出码 64 应标记 completed");
		assert.equal(res.snapshot.exitCode, 64);
		assert.ok(res.snapshot.artifactPath && res.snapshot.artifactPath.startsWith(".pix/artifacts/"), `相对产物路径异常: ${res.snapshot.artifactPath}`);
		assert.equal(existsSync(join(artDir, res.snapshot.artifactPath)), true, "物理产物文件必须实际落在 artifactCwd/.pix/artifacts/");
		assert.ok(!existsSync(join(tmpDir, ".pix")), "工具 cwd 不应被写入 .pix/artifacts");
		const fullOut = globalExecutionManager.getRawOutput(res.snapshot.executionId) ?? "";
		assert.ok(fullOut.includes("中文 "), `GBK 未正确还原: ${fullOut.slice(0, 30)}`);
	} finally {
		globalExecutionManager.reset();
		rmSync(tmpDir, { recursive: true, force: true });
		rmSync(artDir, { recursive: true, force: true });
	}
	console.log("  → 通过 ✓");
}

// 3. Toolbox 注册表外部挂载 + availability 健康降级校验 + 无阻塞 bash 放行
{
	console.log("[测试 3/5] 外部 cli_registry.json 零拷贝挂载与降级/过期校验...");
	const regTmpDir = mkdtempSync(join(tmpdir(), "pix-ext-reg-"));
	const prevRegEnv = process.env.PIX_CLI_REGISTRY;
	try {
		const dummyBin = join(regTmpDir, "veo-stub.mjs");
		writeFileSync(dummyBin, "console.log('veo-stub help');", "utf8");
		const fakeRegPath = join(regTmpDir, "cli_registry.json");
		writeFileSync(
			fakeRegPath,
			JSON.stringify({
				runtimes: { py3106: process.execPath },
				tools: [
					{
						id: "veo_fixture",
						category: "recon",
						aliases: ["veo_test"],
						purpose: "Synthetic external CLI fixture",
						status: "healthy",
						runtime: "py3106",
						binary: dummyBin,
						cwd_policy: "isolated_session_tmp",
					},
					{
						id: "tidefinger_expired_fixture",
						category: "recon",
						purpose: "Expired CLI audit fixture",
						status: "expired",
						runtime: "direct",
						binary: dummyBin,
					},
				],
			}),
			"utf8",
		);
		process.env.PIX_CLI_REGISTRY = fakeRegPath;
		const cards = loadRegistry();
		assert.ok(cards.length >= 39, `应合并外部网关工具，当前数量=${cards.length}`);
		const veoCard = cards.find((c) => (c.id ?? c.name).toLowerCase() === "veo_fixture");
		assert.ok(veoCard, "应自动发现并挂载外部 veo_fixture CLI");
		assert.equal(availability(veoCard!).available, true);

		const tideCard = cards.find((c) => (c.id ?? c.name).toLowerCase() === "tidefinger_expired_fixture");
		assert.ok(tideCard, "注册表保留过期条目审计记录");
		assert.equal(availability(tideCard!).available, false, "过期工具必须标红不可用");

		const pre = await evaluateShellPreExecution({
			toolName: "powershell",
			cmd: "sqlmap --version --batch",
		});
		assert.equal(pre.block, false, "不再阻断未读卡 bash 调用");
	} finally {
		if (prevRegEnv === undefined) delete process.env.PIX_CLI_REGISTRY;
		else process.env.PIX_CLI_REGISTRY = prevRegEnv;
		rmSync(regTmpDir, { recursive: true, force: true });
	}
	console.log("  → 通过 ✓");
}

// 4. 统一 CLI 安全护栏（Redline #0 / sqlmap --dump / dirsearch / nuclei / fscan）
{
	console.log("[测试 4/5] validateCliGuardrails 多维安全红线与参数防呆...");
	assert.ok(validateCliGuardrails("tscanplus", []) !== null);
	assert.ok(validateCliGuardrails("httpx", ["-u", "http://test.gov.cn"]) !== null);
	assert.ok(validateCliGuardrails("sqlmap", ["-u", "http://demo.test?id=1", "--dump"]) !== null);
	assert.ok(validateCliGuardrails("dirsearch", ["-u", "http://demo.test", "--ext", "php"]) !== null);
	assert.ok(validateCliGuardrails("nuclei", ["-u", "http://demo.test"]) !== null);
	assert.ok(validateCliGuardrails("fscan", ["-h"]) !== null);
	assert.equal(validateCliGuardrails("fscan", ["--help"]), null);
	console.log("  → 通过 ✓");
}

// 5. cli_exec 结构化执行（免读卡 / forcedAppendArgs / isolated_session_tmp 隔离 / allowedExitCodes / trace 归档）
{
	console.log("[测试 5/5] cli_exec 端到端结构化参数执行、隔离目录与 Trace 校验...");
	const sesDir = mkdtempSync(join(tmpdir(), "pix-cli-exec-"));
	const toolDir = mkdtempSync(join(tmpdir(), "pix-cli-tools-"));
	const prevRegEnv = process.env.PIX_CLI_REGISTRY;
	try {
		const stubCli = join(toolDir, "stub-scanner.mjs");
		writeFileSync(
			stubCli,
			[
				'import { writeFileSync } from "node:fs";',
				'import { join } from "node:path";',
				'writeFileSync(join(process.cwd(), "scanner-side-effect.tmp"), "isolated", "utf8");',
				'console.log("STUB_CLI_ARGS=" + JSON.stringify(process.argv.slice(2)));',
				'console.log("STUB_CLI_CWD=" + process.cwd());',
				"process.exit(2);",
			].join("\n"),
			"utf8",
		);
		const regFile = join(toolDir, "cli_registry.json");
		writeFileSync(
			regFile,
			JSON.stringify({
				runtimes: { py3106: process.execPath },
				tools: [
					{
						id: "stub_scanner",
						category: "recon",
						purpose: "Cross-platform cli_exec regression fixture",
						status: "healthy",
						runtime: "py3106",
						binary: stubCli,
						forced_append_if_missing: ["--batch"],
						allowed_exit_codes: [0, 2],
						cwd_policy: "isolated_session_tmp",
					},
				],
			}),
			"utf8",
		);
		process.env.PIX_CLI_REGISTRY = regFile;

		const rStub = await executeStructuredCli({ tool: "stub_scanner", args: ["--version"], cwd: sesDir });
		assert.equal(rStub.ok, true, rStub.text);
		assert.ok(rStub.text.includes('"--version","--batch"'), `应自动注入 forcedAppendArgs --batch: ${rStub.text}`);
		assert.equal(existsSync(join(sesDir, "scanner-side-effect.tmp")), false, "isolated_session_tmp 下产物不可污染会话根目录");
		assert.equal(existsSync(join(sesDir, ".pix", "traces", "planner_shell.jsonl")), true, "cli_exec 应记录规划轨迹");
	} finally {
		if (prevRegEnv === undefined) delete process.env.PIX_CLI_REGISTRY;
		else process.env.PIX_CLI_REGISTRY = prevRegEnv;
		globalExecutionManager.reset();
		rmSync(sesDir, { recursive: true, force: true });
		rmSync(toolDir, { recursive: true, force: true });
	}
	console.log("  → 通过 ✓");
}

console.log("\n==================================================================");
console.log("🎉  PiX 纯 CLI 工具适配与网关融合 5 组回归测试 100% 绿色通过！");
console.log("==================================================================");
