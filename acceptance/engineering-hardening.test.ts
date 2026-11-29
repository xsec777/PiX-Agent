import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import registerPix from "../extension/index.ts";
import { recordEndpoint, updateEndpointStatus, recordCredential, recordPivotSession, getAllEndpoints } from "../extension/state.ts";
import { sniffAndHydrate } from "../extension/sniffer.ts";
import { buildGroundTruth } from "../extension/exporter.ts";
import { flushLiveMatrix } from "../extension/live-matrix.ts";
import { currentDelayMs } from "../extension/pacing.ts";
import { globalAdaptiveThrottler } from "../extension/throttler.ts";
import { globalWorkerPool } from "../extension/worker-pool.ts";
import { executeDifferentialProbe } from "../extension/verifier.ts";
import { renderReport } from "../extension/report.ts";
import { ensureProxychainsConfig, cleanupPivotConfigs } from "../extension/pivot-router.ts";

// 1. Modular extension registration contract
const hooks: string[] = [];
const commands: string[] = [];
const tools: string[] = [];
registerPix({
	on(name: string) { hooks.push(name); },
	registerCommand(name: string) { commands.push(name); },
	registerTool(def: { name: string }) { tools.push(def.name); },
} as any);
assert.equal(hooks.length, 7);
assert.deepEqual(commands, ["mode", "auth", "task", "pix", "toolbox", "facts", "matrix", "ledger", "report", "cleanup"]);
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

console.log("Engineering hardening checks passed (modular split, hygiene gate, matrix swarm, pacing, active verifier, cleanup).");
