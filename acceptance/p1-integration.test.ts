import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { currentDelayMs } from "../extension/pacing.ts";
import { globalAdaptiveThrottler } from "../extension/throttler.ts";
import { executeDifferentialProbe } from "../extension/verifier.ts";
import { recordEndpoint, updateEndpointStatus, recordPivotSession, recordCredential, getAllCredentials } from "../extension/state.ts";
import { renderReport } from "../extension/report.ts";
import { cleanupPivotConfigs, ensureProxychainsConfig, getPivotCleanupRegistry, wrapCommandWithPivot } from "../extension/pivot-router.ts";
import { saveArtifact } from "../extension/artifacts.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { resolveActiveWorkerId } from "../extension/hooks/tool-pipeline.ts";
import { buildGroundTruth } from "../extension/exporter.ts";

// 1. Pacing + Throttler cooldown coupling
globalAdaptiveThrottler.reset();
const baseDelay = currentDelayMs();
assert.ok(baseDelay >= 500, "基线延时应正常计算");
globalAdaptiveThrottler.recordFeedback({ statusCode: 429 });
assert.ok(currentDelayMs() >= 2500, "进入 429 冷却期后 currentDelayMs 必须同步放大等待时间");
globalAdaptiveThrottler.reset();

// 2. Active HTTP dual-probe verifier against local loop server
const server = http.createServer((req, res) => {
	const u = new URL(req.url || "/", "http://127.0.0.1");
	const payload = u.searchParams.get("probe") || "";
	if (payload.includes("SLEEP")) {
		res.writeHead(200, { "Content-Type": "text/plain" });
		res.end("You have an error in your SQL syntax near SLEEP");
		return;
	}
	res.writeHead(200, { "Content-Type": "text/plain" });
	res.end("normal ok");
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
try {
	const addr = server.address();
	const port = typeof addr === "object" && addr ? addr.port : 0;
	const verdictConfirm = await executeDifferentialProbe({
		targetUrl: `http://127.0.0.1:${port}/item`,
		method: "GET",
		vulnType: "sqli_boolean",
		truePayload: "1' SLEEP",
		falsePayload: "1",
	});
	assert.equal(verdictConfirm.verdict, "confirmed", "主动发包命中 SQL 报错指纹应判定为 confirmed");

	const verdictReject = await executeDifferentialProbe({
		targetUrl: `http://127.0.0.1:${port}/item`,
		method: "GET",
		vulnType: "sqli_boolean",
		truePayload: "1",
		falsePayload: "2",
	});
	assert.equal(verdictReject.verdict, "rejected", "完全对称响应应判定为 rejected");
} finally {
	server.closeAllConnections?.();
	server.close();
}

// 3. Hybrid report integration (renderReport includes DataPlane SHA-256 + Executive Summary)
const ep = recordEndpoint({ url: "https://p1.example.test/api/cmd", method: "POST" });
updateEndpointStatus(ep.id, "confirmed", {
	vuln: "Command Injection RCE",
	evidenceRequest: "POST /api/cmd HTTP/1.1\r\nHost: p1.example.test\r\n\r\ncmd=id",
	evidenceResponse: "HTTP/1.1 200 OK\r\n\r\nuid=0(root)",
});
const md = renderReport();
assert.ok(md.includes("展示内容摘要（SHA-256）"), "报告必须包含展示内容 SHA-256 摘要");
assert.ok(md.includes("管理层执行摘要草稿"), "报告必须集成管理层摘要草稿");

// 4. Pivot config cleanup registration
const sess = recordPivotSession({
	sourceHostId: "host_dmz",
	tunnelType: "socks5",
	localListenPort: 19999,
	egressSubnets: ["10.99.0.0/24"],
});
const confPath = ensureProxychainsConfig(sess);
const confPathAgain = ensureProxychainsConfig(sess);
assert.equal(confPathAgain, confPath, "重复生成相同路由配置应幂等返回同路径");
assert.equal(
	getPivotCleanupRegistry().getPendingItems().filter((i) => i.target === confPath).length,
	1,
	"内容未变时不应重复登记清理项",
);
assert.equal(existsSync(confPath), true, "应生成 proxychains 配置文件");
const psWrapped = wrapCommandWithPivot("python certipy.py find -dc-ip 10.99.0.5", "10.99.0.5", "powershell");
assert.ok(psWrapped.command.startsWith('$env:ALL_PROXY="socks5://127.0.0.1:19999"; '), "PowerShell 下应注入 $env:ALL_PROXY 语法");
const bashWrapped = wrapCommandWithPivot("python certipy.py find -dc-ip 10.99.0.5", "10.99.0.5", "bash");
assert.ok(bashWrapped.command.startsWith('ALL_PROXY="socks5://127.0.0.1:19999" '), "Bash 下应注入 POSIX ALL_PROXY 语法");
const summary = await cleanupPivotConfigs();
assert.ok(summary.cleanedCount >= 1 && summary.failedCount === 0, "清账看门狗应成功清理生成的配置文件");
assert.equal(existsSync(confPath), false, "清账后配置文件必须物理删除");

// 5. P1 robustness: unreachable/invalid active probe degrades safely to inconclusive
const unreachableVerdict = await executeDifferentialProbe({
	targetUrl: "ftp://invalid.local/test",
	method: "GET",
	vulnType: "generic",
	truePayload: "1",
});
assert.equal(unreachableVerdict.verdict, "inconclusive");
assert.equal(unreachableVerdict.diffSignature, "ProbeError");

// 6. P1 robustness: saveArtifact failure preserves original content without returning isSaved: true
const origCwd = process.cwd();
const tmpDir = mkdtempSync(join(tmpdir(), "pix-art-fail-"));
try {
	writeFileSync(join(tmpDir, ".pix"), "block-dir", "utf8");
	process.chdir(tmpDir);
	const bigText = "A".repeat(2500);
	const artFail = saveArtifact("bash", "cat big.txt", bigText);
	assert.equal(artFail.isSaved, false, "磁盘不可写时绝不可虚假声称已保存");
	assert.equal(artFail.summaryText, bigText, "写入失败时必须保留原始输出");
} finally {
	process.chdir(origCwd);
	rmSync(tmpDir, { recursive: true, force: true });
}

// 7. P1 robustness: multi-worker turn attribution isolates host/explicit workerId
globalWorkerPool.reset();
globalWorkerPool.acquireSlot({ workerId: "w-a", endpointId: "ep_1", taskEnvelopeId: "env_1", targetHost: "alpha.internal", modelTier: "FastTier" });
globalWorkerPool.acquireSlot({ workerId: "w-b", endpointId: "ep_2", taskEnvelopeId: "env_2", targetHost: "beta.internal", modelTier: "FastTier" });
assert.equal(resolveActiveWorkerId({ command: "curl http://alpha.internal/api" }), "w-a");
assert.equal(resolveActiveWorkerId({ command: "curl http://beta.internal/api" }), "w-b");
assert.equal(resolveActiveWorkerId({ workerId: "w-a", command: "curl http://other.internal" }), "w-a");
globalWorkerPool.reset();

// 8. P2 robustness: same-millisecond credentials for same account across different domains do not collide
const beforeCreds = getAllCredentials().length;
const c1 = recordCredential({ account: "Administrator", domain: "LOCAL", type: "ntlm_hash", value: "aad3:1111", originHostId: "host_a" });
const c2 = recordCredential({ account: "Administrator", domain: "CORP", type: "ntlm_hash", value: "aad3:2222", originHostId: "host_b" });
const c1Dup = recordCredential({ account: "Administrator", domain: "LOCAL", type: "ntlm_hash", value: "aad3:1111", originHostId: "host_a" });
assert.notEqual(c1.id, c2.id, "不同域同毫秒同名凭据 ID 不可碰撞覆盖");
assert.equal(c1.id, c1Dup.id, "完全相同凭据应自动去重复用");
assert.equal(getAllCredentials().length, beforeCreds + 2);

// 9. Public/CI Ground Truth defaults to masked credentials; explicit maskSecrets: false or operator profile unmasks
const defaultTruth = buildGroundTruth();
assert.ok(defaultTruth.credentials.some((c) => c.id === c1.id && c.value === "aad3...1111"), "默认导出应脱敏凭据");
const unmaskedTruth = buildGroundTruth({ maskSecrets: false });
assert.ok(unmaskedTruth.credentials.some((c) => c.id === c1.id && c.value === "aad3:1111"), "显式传入 maskSecrets: false 时应导出明文");

console.log("P1+P2 integration assertions passed (pacing-throttler, active verifier, hybrid report, cleanup registry, P1/P2 robustness).");
