/**
 * phase1-execution.test.ts — Phase 1 执行底座、进程树清账与双 Profile 配置收敛验收套件
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProcessTreeCleanupRegistry, isProcessAlive } from "../extension/cleanup-watchdog.ts";
import { ExecutionManager } from "../extension/execution-manager.ts";
import { buildGroundTruth, exportGroundTruthMarkdown } from "../extension/exporter.ts";
import { getPixProfile, getRuntimeConfig, resolvePixProfile, shouldMaskByDefault } from "../extension/runtime-config.ts";
import { recordCredential } from "../extension/state.ts";

console.log("==================================================================");
console.log("🛡️  PiX Phase 1: 执行底座、RunLease 与双 Profile 验收套件");
console.log("==================================================================\n");

// ---------------------------------------------------------------------------
// 1. 双 Profile 配置收敛 (operator vs public_ci)
// ---------------------------------------------------------------------------
console.log("[断言 1/5] 双 Profile 配置优先级与脱敏策略切换...");
const prevProfile = process.env.PIX_PROFILE;
try {
	delete process.env.PIX_PROFILE;
	assert.equal(resolvePixProfile({}, {}), "public_ci");
	assert.equal(resolvePixProfile({}, { profile: "operator" }), "operator");
	assert.equal(resolvePixProfile({ PIX_PROFILE: "operator" }, { profile: "public_ci" }), "operator");

	const tmpCfg = getRuntimeConfig({ PIX_PROFILE: "public_ci", PIX_BG_WAIT_MS: "12000" }, {});
	assert.equal(tmpCfg.profile, "public_ci");
	assert.equal(tmpCfg.defaultBgWaitMs, 12000);

	const cred = recordCredential({
		account: "phase1_admin",
		domain: "CORP",
		type: "plaintext",
		value: "SuperSecret#2026!",
		originHostId: "host_phase1",
	});

	process.env.PIX_PROFILE = "operator";
	assert.equal(getPixProfile(), "operator");
	assert.equal(shouldMaskByDefault(), false);
	const localTruth = buildGroundTruth();
	assert.ok(localTruth.credentials.some((c) => c.id === cred.id && c.value === "SuperSecret#2026!"));
	const localMd = exportGroundTruthMarkdown();
	try {
		assert.ok(localMd.text.includes("SuperSecret#2026!"));
	} finally {
		try { unlinkSync(localMd.file); } catch {}
	}

	process.env.PIX_PROFILE = "public_ci";
	assert.equal(shouldMaskByDefault(), true);
	const ciTruth = buildGroundTruth();
	assert.ok(ciTruth.credentials.some((c) => c.id === cred.id && c.value === "Supe...026!"));
	const ciMd = exportGroundTruthMarkdown();
	try {
		assert.ok(!ciMd.text.includes("SuperSecret#2026!"));
		assert.ok(ciMd.text.includes("Supe...026!"));
	} finally {
		try { unlinkSync(ciMd.file); } catch {}
	}
} finally {
	if (prevProfile === undefined) delete process.env.PIX_PROFILE;
	else process.env.PIX_PROFILE = prevProfile;
}
console.log("  → 通过 ✓");

// ---------------------------------------------------------------------------
// 2. ExecutionManager 快速执行 & 超出等待窗口转后台 + waitExecution 续接
// ---------------------------------------------------------------------------
console.log("[断言 2/5] ExecutionManager 有界等待转后台与一致性归档...");
const mgr = new ExecutionManager({ maxEntries: 20, maxOutputBytes: 256 * 1024 });
try {
	const fastRes = await mgr.submitAndWait({
		command: `node -e "console.log('pix-fast-ok')"`,
		shellType: process.platform === "win32" ? "powershell" : "bash",
		waitMs: 5000,
	});
	assert.equal(fastRes.completed, true);
	assert.equal(fastRes.timedOutWaiting, false);
	assert.equal(fastRes.snapshot.status, "completed");
	assert.equal(fastRes.snapshot.exitCode, 0);
	assert.ok((fastRes.snapshot.canonicalOutput || "").includes("pix-fast-ok"));

	// 测试有限等待后转后台 + partialOutput + 超过 2KB 自动石碑落盘
	let callbackRaw = "";
	const bgRes = await mgr.submitAndWait({
		command: `node -e "console.log('HEAD_LINE'); setTimeout(() => { console.log('B'.repeat(2600)); console.log('TAIL_DONE'); }, 400);"`,
		shellType: process.platform === "win32" ? "powershell" : "bash",
		waitMs: 120,
		onComplete: (_snap, raw) => {
			callbackRaw = raw;
		},
	});
	assert.equal(bgRes.completed, false, "短窗口到期应转为后台运行");
	assert.equal(bgRes.timedOutWaiting, true);
	assert.equal(bgRes.snapshot.status, "running");

	const waited = await mgr.waitExecution(bgRes.snapshot.executionId, 5000);
	assert.ok(waited !== null && waited.completed === true);
	assert.equal(waited!.snapshot.status, "completed");
	assert.ok(waited!.snapshot.artifactPath, ">2KB 输出应自动下沉至 artifact");
	assert.ok(callbackRaw.includes("TAIL_DONE"), "onComplete 应获得完整未截断原文以供 sniffer 水合");

	const statusSnap = mgr.getExecution(bgRes.snapshot.executionId);
	assert.equal(statusSnap?.canonicalOutput, waited!.snapshot.canonicalOutput, "status 与 wait 返回应保持一致");

	if (waited!.snapshot.artifactPath) {
		try { unlinkSync(join(process.cwd(), waited!.snapshot.artifactPath)); } catch {}
	}
} finally {
	mgr.reset();
}
console.log("  → 通过 ✓");

// ---------------------------------------------------------------------------
// 3. 硬超时熔断验证
// ---------------------------------------------------------------------------
console.log("[断言 3/5] 后台任务硬超时强制熔断...");
try {
	const timeoutRes = await mgr.submitAndWait({
		command: `node -e "setInterval(() => {}, 1000)"`,
		shellType: process.platform === "win32" ? "powershell" : "bash",
		waitMs: 5000,
		hardTimeoutMs: 1000,
	});
	assert.equal(timeoutRes.completed, true);
	assert.equal(timeoutRes.snapshot.status, "hard_timeout");
	assert.equal(isProcessAlive(timeoutRes.snapshot.pid!), false, "硬超时后进程必须已销毁");
} finally {
	mgr.reset();
}
console.log("  → 通过 ✓");

// ---------------------------------------------------------------------------
// 4. 跨平台进程树级联清理（含真实子进程）与 RunLease 封口
// ---------------------------------------------------------------------------
console.log("[断言 4/5] Windows/POSIX 进程树级联终止与 RunLease 封口...");
const tmpDir = mkdtempSync(join(tmpdir(), "pix-proctree-"));
try {
	const pidFile = join(tmpDir, "grandchild.pid");
	const childCode = `
		const { spawn } = require("node:child_process");
		const { writeFileSync } = require("node:fs");
		const gc = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
		writeFileSync(${JSON.stringify(pidFile)}, String(gc.pid), "utf8");
		setInterval(() => {}, 1000);
	`;
	const scriptPath = join(tmpDir, "parent.cjs");
	writeFileSync(scriptPath, childCode, "utf8");

	const parent = spawn(process.execPath, [scriptPath], {
		detached: process.platform !== "win32",
		windowsHide: true,
		stdio: "ignore",
	});
	assert.ok(parent.pid && parent.pid > 0);

	// 等待孙进程 PID 落盘
	const deadline = Date.now() + 5000;
	while (!existsSync(pidFile) && Date.now() < deadline) {
		await new Promise((r) => setTimeout(r, 50));
	}
	assert.equal(existsSync(pidFile), true, "孙进程应成功启动并写出 PID");
	const grandchildPid = Number.parseInt(readFileSync(pidFile, "utf8").trim(), 10);
	assert.ok(isProcessAlive(parent.pid), "父进程应存活");
	assert.ok(isProcessAlive(grandchildPid), "孙进程应存活");

	const reg = new ProcessTreeCleanupRegistry();
	reg.registerProcess(parent.pid, "测试进程树清理");
	const cleanSummary = reg.executeAllCleanup();
	assert.equal(cleanSummary.failedCount, 0);
	await new Promise((r) => setTimeout(r, 150));
	assert.equal(isProcessAlive(parent.pid), false, "父进程必须已被清除");
	assert.equal(isProcessAlive(grandchildPid), false, "孙进程必须被进程树清理彻底杀死");
} finally {
	rmSync(tmpDir, { recursive: true, force: true });
}

// RunLease 封口测试
const longBg = await mgr.submitAndWait({
	command: `node -e "setInterval(() => {}, 1000)"`,
	shellType: process.platform === "win32" ? "powershell" : "bash",
	waitMs: 50,
});
assert.equal(longBg.snapshot.status, "running");
const sealRes = await mgr.sealAndWaitAll(3000);
assert.ok(sealRes.cancelledIds.includes(longBg.snapshot.executionId));
assert.equal(sealRes.remainingIds.length, 0);
await assert.rejects(
	() =>
		mgr.submitAndWait({
			command: `node -e "console.log(1)"`,
			shellType: process.platform === "win32" ? "powershell" : "bash",
		}),
	/RunLease 已封口/,
);
mgr.reset();
console.log("  → 通过 ✓");

// ---------------------------------------------------------------------------
// 5. cancelExecution 主动取消校验
// ---------------------------------------------------------------------------
console.log("[断言 5/5] cancelExecution 主动取消与状态机落盘...");
try {
	const runToKill = await mgr.submitAndWait({
		command: `node -e "setInterval(() => {}, 1000)"`,
		shellType: process.platform === "win32" ? "powershell" : "bash",
		waitMs: 50,
	});
	const killed = await mgr.cancelExecution(runToKill.snapshot.executionId, "主动终止测试");
	assert.ok(killed !== null && killed.status === "cancelled");
	assert.equal(killed!.cleanupVerified, true);
} finally {
	mgr.reset();
}
console.log("  → 通过 ✓");

console.log("\n==================================================================");
console.log("🎉  PiX Phase 1 全部 5 项断言 100% 绿色通过！");
console.log("==================================================================\n");
