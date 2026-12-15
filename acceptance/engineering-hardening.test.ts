import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, readFileSync, unlinkSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import registerPix from "../extension/index.ts";
import { recordEndpoint, updateEndpointStatus, recordCredential, getAllCredentials, recordPivotSession, getAllEndpoints, persist } from "../extension/state.ts";
import { sniffAndHydrate } from "../extension/sniffer.ts";
import { buildGroundTruth, exportTargetsCsv } from "../extension/exporter.ts";
import { flushLiveMatrix } from "../extension/live-matrix.ts";
import { currentDelayMs } from "../extension/pacing.ts";
import { globalAdaptiveThrottler } from "../extension/throttler.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { evaluateDifferential, executeDifferentialProbe } from "../extension/verifier.ts";
import { renderReport } from "../extension/report.ts";
import { ensureProxychainsConfig, cleanupPivotConfigs, wrapCommandWithPivot } from "../extension/pivot-router.ts";
import { saveArtifact } from "../extension/artifacts.ts";
import { runRequestRedactionGate } from "../extension/redaction.ts";

// 1. Modular extension registration contract
const hooks: string[] = [];
const commands: string[] = [];
const tools: string[] = [];
const toolMap = new Map<string, (id: string, params: any) => Promise<any>>();
const appendedEntries: Array<{ type: string; data: any }> = [];
registerPix({
	on(name: string) { hooks.push(name); },
	registerCommand(name: string) { commands.push(name); },
	registerTool(def: { name: string; execute: (id: string, params: any) => Promise<any> }) {
		tools.push(def.name);
		toolMap.set(def.name, def.execute);
	},
	appendEntry(type: string, data: any) { appendedEntries.push({ type, data }); },
} as any);
assert.equal(hooks.length, 8);
assert.deepEqual(commands, ["mode", "auth", "task", "pix", "toolbox", "facts", "matrix", "ledger", "swarm", "report", "cleanup"]);
assert.ok(tools.includes("analyze_credential_target"));
assert.ok(!tools.includes("suggest_lateral_moves"));

// 2. Endpoint URL normalization, closed status protection & idempotent hygiene gate
const epA = recordEndpoint({ url: "https://api.example.test:443/v1/user?b=2&a=1", method: "GET" });
const epB = recordEndpoint({ url: "https://api.example.test/v1/user?a=1&b=2", method: "GET" });
assert.equal(epA.id, epB.id);
updateEndpointStatus(epA.id, "confirmed", {
	vuln: "IDOR",
	evidenceRequest: "GET /v1/user HTTP/1.1\r\nCookie: live_secret_cookie=xyz\r\nAuthorization: Bearer live_jwt_123\r\n\r\n",
	evidenceResponse: "HTTP/1.1 200 OK\r\n\r\n" + JSON.stringify([{ phone: "13812345678" }, { phone: "13912345678" }, { phone: "13712345678" }, { phone: "13612345678" }]),
});
assert.doesNotMatch(epA.evidenceRequest!, /live_secret_cookie|live_jwt_123/);
assert.match(epA.evidenceRequest!, /\[REDACTED_COOKIE\]/);
assert.match(epA.evidenceResponse!, /138\*\*\*\*5678/);
assert.doesNotMatch(epA.evidenceResponse!, /136\*\*\*\*5678/);

recordEndpoint({ url: "https://api.example.test/v1/user?a=1&b=2", method: "GET", status: "discovered" });
assert.equal(epA.status, "confirmed");
updateEndpointStatus(epA.id, "confirmed", { evidenceResponse: epA.evidenceResponse });
assert.match(epA.evidenceResponse!, /137\*\*\*\*5678/);

// 3. Sniffer Nuclei routes to escalating (not auto-confirmed)
sniffAndHydrate("nuclei -u https://api.example.test", "[cve-2024-0001] [http] [critical] https://api.example.test/vuln");
const nucEp = getAllEndpoints().find((e) => e.url === "https://api.example.test/vuln");
assert.equal(nucEp?.status, "escalating");

// 4. Exporter masks credentials & evidence by default
recordCredential({ account: "admin", type: "plaintext", value: "SuperSecretPass123!", originHostId: "host_1" });
assert.doesNotMatch(JSON.stringify(buildGroundTruth()), /SuperSecretPass123!/);
assert.match(JSON.stringify(buildGroundTruth({ maskSecrets: false })), /SuperSecretPass123!/);

// 5. LiveMatrix Swarm telemetry snapshot + cleanup
globalWorkerPool.acquireSlot({ workerId: "w-ci-check", endpointId: nucEp!.id, targetHost: "api.example.test" });
const snap = flushLiveMatrix("ci_hardening");
assert.equal(snap?.swarm.activeSlots, 1);
assert.equal(snap?.swarm.hostLocks.length, 1);
globalWorkerPool.releaseSlot("w-ci-check", "completed");
const livePath = join(process.cwd(), "pix-live-matrix.json");
if (existsSync(livePath)) unlinkSync(livePath);

// 6. Pacing + Throttler cooldown coupling
globalAdaptiveThrottler.reset();
globalAdaptiveThrottler.recordFeedback({ statusCode: 429 });
assert.ok(currentDelayMs() >= 2500);
globalAdaptiveThrottler.reset();

// 7. Active HTTP dual-probe verifier against local loopback
const server = http.createServer((req, res) => {
	const u = new URL(req.url || "/", "http://127.0.0.1");
	const payload = u.searchParams.get("probe") || "";
	res.writeHead(200, { "Content-Type": "text/plain" });
	res.end(payload.includes("SLEEP") ? "You have an error in your SQL syntax" : "normal ok");
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
try {
	const addr = server.address();
	const port = typeof addr === "object" && addr ? addr.port : 0;
	const c = await executeDifferentialProbe({
		targetUrl: `http://127.0.0.1:${port}/item`,
		method: "GET",
		vulnType: "sqli_boolean",
		truePayload: "1' SLEEP",
		falsePayload: "1",
	});
	assert.equal(c.verdict, "confirmed");
	const r = await executeDifferentialProbe({
		targetUrl: `http://127.0.0.1:${port}/item`,
		method: "GET",
		vulnType: "sqli_boolean",
		truePayload: "1",
		falsePayload: "2",
	});
	assert.equal(r.verdict, "rejected");
} finally {
	server.closeAllConnections?.();
	server.close();
}

// 8. Hybrid report rendering + pivot config cleanup
const md = renderReport();
assert.ok(md.includes("展示内容摘要（SHA-256）"));
assert.ok(md.includes("管理层执行摘要草稿"));

const sess = recordPivotSession({
	sourceHostId: "host_dmz",
	tunnelType: "socks5",
	localListenPort: 19998,
	egressSubnets: ["10.98.0.0/24"],
});
const confPath = ensureProxychainsConfig(sess);
assert.equal(existsSync(confPath), true);
const cleanSummary = await cleanupPivotConfigs();
assert.ok(cleanSummary.cleanedCount >= 1 && cleanSummary.failedCount === 0);
assert.equal(existsSync(confPath), false);

// 9. End-to-end hygiene across get_state, pix-state.json, exporter/CSV, report, verifier & artifacts
const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.sigValue123456";
const redRes = runRequestRedactionGate(`GET https://alice:passWord9@example.test/p HTTP/1.1\r\nProxy-Authorization: Basic secret123\r\n\r\ntoken=${fakeJwt}`);
assert.doesNotMatch(redRes.redacted, /passWord9|secret123|sigValue123456/);
assert.equal(runRequestRedactionGate(redRes.redacted).modified, false);

const secretUrlEp = recordEndpoint({ url: "https://bob:urlSecret99@example.test/api?token=urlToken99", method: "GET" });
updateEndpointStatus(secretUrlEp.id, "confirmed", { vuln: "ExposedToken" });
await toolMap.get("record_fact")!("t-rf", {
	type: "finding",
	label: "Leaked finding",
	detail: `Found token=${fakeJwt} phone 13812345678`,
	sampleProof: "13912345678",
});
const stateToolOut = await toolMap.get("get_state")!("t-gs", {});
const stateJson = stateToolOut.content[0].text;
assert.doesNotMatch(stateJson, /SuperSecretPass123!|sigValue123456|13812345678|13912345678/);
assert.ok(appendedEntries.length > 0);
assert.doesNotMatch(JSON.stringify(appendedEntries), /SuperSecretPass123!|urlSecret99|urlToken99|sigValue123456|13812345678|13912345678/);

const diskStatePath = join(process.cwd(), "pix-state.json");
persist({ appendEntry() {} } as any);
try {
	assert.doesNotMatch(readFileSync(diskStatePath, "utf8"), /SuperSecretPass123!|urlSecret99|urlToken99|sigValue123456/);
} finally {
	if (existsSync(diskStatePath)) unlinkSync(diskStatePath);
}

assert.doesNotMatch(JSON.stringify(buildGroundTruth()), /urlSecret99|urlToken99|sigValue123456|13812345678|13912345678/);
assert.doesNotMatch(renderReport(), /sigValue123456|13812345678/);
const snap2 = flushLiveMatrix("hygiene_url_check");
try {
	assert.doesNotMatch(JSON.stringify(snap2), /urlSecret99|urlToken99/);
} finally {
	if (existsSync(livePath)) unlinkSync(livePath);
}

const csvRes = exportTargetsCsv();
try {
	assert.doesNotMatch(csvRes.text, /urlSecret99|urlToken99/);
} finally {
	if (existsSync(csvRes.file)) unlinkSync(csvRes.file);
}

const diffV = evaluateDifferential(
	{ targetUrl: "https://bob:urlSecret99@example.test/v?token=urlToken99", vulnType: "sqli_boolean", truePayload: "' OR 1=1" },
	{ status: 500, body: `You have an error in your SQL syntax ${fakeJwt} 13812345678`, timeMs: 10 },
);
assert.doesNotMatch(JSON.stringify(diffV), /urlSecret99|urlToken99|sigValue123456|13812345678/);

const artRes = saveArtifact("bash", "curl -H 'Authorization: Bearer secretCmdTok999999999' https://example.test", `${fakeJwt} 13812345678 ${"x".repeat(2200)}`);
const artFile = join(process.cwd(), artRes.artifactPath);
try {
	assert.doesNotMatch(readFileSync(artFile, "utf8"), /secretCmdTok999999999|sigValue123456|13812345678/);
	assert.doesNotMatch(artRes.summaryText, /sigValue123456|13812345678/);
} finally {
	if (existsSync(artFile)) unlinkSync(artFile);
}

// 10. Runtime robustness & resilience regressions (verifier error sanitization, artifact fail-safe, PowerShell pivot syntax, same-ms credential non-collision)
const invalidProtoVerdict = await executeDifferentialProbe({
	targetUrl: "ftp://alice:urlPass77@invalid.test/path?token=tok777",
	method: "GET",
	vulnType: "generic",
	truePayload: "1",
});
assert.equal(invalidProtoVerdict.verdict, "inconclusive");
assert.equal(invalidProtoVerdict.diffSignature, "ProbeError");
assert.doesNotMatch(invalidProtoVerdict.summary, /urlPass77|tok777/);

const sessPs = recordPivotSession({
	sourceHostId: "host_dmz",
	tunnelType: "socks5",
	localListenPort: 19997,
	egressSubnets: ["10.97.0.0/24"],
});
assert.equal(sessPs.localListenPort, 19997);
const psWrapped = wrapCommandWithPivot("python certipy.py find -dc-ip 10.97.0.5", "10.97.0.5", "powershell");
assert.ok(psWrapped.command.startsWith('$env:ALL_PROXY="socks5://127.0.0.1:19997"; '));
const bashWrapped = wrapCommandWithPivot("python certipy.py find -dc-ip 10.97.0.5", "10.97.0.5", "bash");
assert.ok(bashWrapped.command.startsWith('ALL_PROXY="socks5://127.0.0.1:19997" '));
const cleanupAfterPivot = await cleanupPivotConfigs();
assert.ok(cleanupAfterPivot.failedCount === 0);

const origCwd = process.cwd();
const blockedDir = mkdtempSync(join(tmpdir(), "pix-art-ro-"));
try {
	writeFileSync(join(blockedDir, ".pix"), "lock", "utf8");
	process.chdir(blockedDir);
	const rawArt = `Authorization: Bearer secretLeak987654321 13812345678 ${"A".repeat(2400)}`;
	const artFail = saveArtifact("bash", "cat dump.txt", rawArt);
	assert.equal(artFail.isSaved, false);
	assert.doesNotMatch(artFail.summaryText, /secretLeak987654321|13812345678/);
} finally {
	process.chdir(origCwd);
	rmSync(blockedDir, { recursive: true, force: true });
}

const credBefore = getAllCredentials().length;
const credLocal = recordCredential({ account: "admin", domain: "LOCAL", type: "ntlm_hash", value: "aad3:111", originHostId: "h1" });
const credCorp = recordCredential({ account: "admin", domain: "CORP", type: "ntlm_hash", value: "aad3:222", originHostId: "h2" });
const credLocalDup = recordCredential({ account: "admin", domain: "LOCAL", type: "ntlm_hash", value: "aad3:111", originHostId: "h1" });
assert.notEqual(credLocal.id, credCorp.id);
assert.equal(credLocal.id, credLocalDup.id);
assert.equal(getAllCredentials().length, credBefore + 2);

console.log("Engineering hardening checks passed (modular split, hygiene gate, matrix swarm, pacing, active verifier, cleanup, P1/P2 robustness).");
