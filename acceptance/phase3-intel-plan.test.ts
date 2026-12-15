/**
 * phase3-intel-plan.test.ts — Phase 3 双层资产/证据分片、跨 Worker 轨迹检索与依赖型 AttackPlan 验收套件
 */

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	getAllEndpoints,
	getEndpointDetail,
	getWorkspaceCoverage,
	inheritWorkspaceAssets,
	readStateSnapshot,
	recordCredential,
	recordEndpoint,
	recordHost,
	recordPivotSession,
	resetState,
	updateEndpointStatus,
	writeStateSnapshot,
} from "../extension/state.ts";
import { readWorkspaceAssets } from "../extension/asset-store.ts";
import { buildGroundTruth } from "../extension/exporter.ts";
import { listTraceSummaries, recordTrace, searchTraces } from "../extension/trace-store.ts";
import { finalizeShellOutput } from "../extension/hooks/tool-pipeline.ts";
import {
	addPlanStep,
	addPlanSteps,
	getReadyPlanSteps,
	removePlanStep,
	renderPlanBoard,
	updatePlanStep,
} from "../extension/plan-store.ts";
import { buildSection } from "../extension/rules.ts";

console.log("==================================================================");
console.log("🧠  PiX Phase 3: 双层图谱、轨迹检索与依赖待办验收套件");
console.log("==================================================================\n");

const origCwd = process.cwd();
const tmpDir = mkdtempSync(join(tmpdir(), "pix-phase3-"));
const prevProfile = process.env.PIX_PROFILE;

try {
	process.env.PIX_PROFILE = "operator";
	process.chdir(tmpDir);

	// -------------------------------------------------------------------------
	// 1. 证据/索引分离、pix-state.json 紧凑化与无损还原 + 跨会话命名防撞
	// -------------------------------------------------------------------------
	console.log("[断言 1/4] pix-state.json 证据正文分离 (.pix/evidence/) 与无损按需还原...");
	resetState("pent");
	const bigReq = "POST /api/orders HTTP/1.1\r\nHost: 10.10.1.10\r\n\r\n" + "A".repeat(12000);
	const bigResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"leak\":\"" + "B".repeat(20000) + "\"}";

	const ep1 = recordEndpoint({
		url: "https://10.10.1.10/api/orders",
		method: "POST",
		params: ["order_id"],
		discoveredFrom: "katana",
	});
	for (let i = 1; i <= 4; i++) {
		updateEndpointStatus(ep1.id, "probing", {
			action: `第 ${i} 轮越权探测`,
			evidenceRequest: `GET /api/orders?id=${i}`,
			evidenceResponse: `HTTP/1.1 403 Attempt ${i}`,
		});
	}
	updateEndpointStatus(ep1.id, "confirmed", {
		vuln: "IDOR Order Data Leakage",
		action: "确认水平越权读取他人订单",
		evidenceRequest: bigReq,
		evidenceResponse: bigResp,
		diffSignature: "status=200 + order payload length=20KB",
	});

	writeStateSnapshot(undefined, tmpDir);

	const stateFile = join(tmpDir, "pix-state.json");
	assert.equal(existsSync(stateFile), true, "应写出 pix-state.json");
	const stateSize = statSync(stateFile).size;
	assert.ok(stateSize < 8192, `大报文拆分后 pix-state.json 应保持紧凑 (<8KB)，实际 ${stateSize}B`);

	const evFiles = readdirSync(join(tmpDir, ".pix", "evidence"));
	assert.equal(evFiles.length, 1, "应生成 1 份独立证据文件");
	const diskSnap = readStateSnapshot();
	assert.ok(diskSnap !== null, "readStateSnapshot 应能正常读取紧凑化状态");
	const diskEp = diskSnap!.state.endpoints[0];
	assert.ok(diskEp.evidenceFile?.startsWith(".pix/evidence/"), "紧凑索引必须保留 evidenceFile 指向");
	assert.ok(diskEp.evidenceRequest?.includes("…[offloaded -> .pix/evidence/"), "磁盘索引内嵌报文应截断附带指针");

	// 将内存替换成仅剩磁盘紧凑副本的场景，验证按需还原与导出零丢包
	getAllEndpoints()[0].evidenceRequest = diskEp.evidenceRequest;
	getAllEndpoints()[0].evidenceResponse = diskEp.evidenceResponse;
	getAllEndpoints()[0].testHistory = diskEp.testHistory;

	const detailById = getEndpointDetail(ep1.id, tmpDir);
	const detailByUrl = getEndpointDetail("https://10.10.1.10/api/orders", tmpDir);
	assert.ok(detailById !== null && detailByUrl !== null);
	assert.equal(detailById!.evidenceRequest?.length, bigReq.length, "按需读取必须无损还原完整 12KB 请求包");
	assert.equal(detailById!.evidenceResponse?.length, bigResp.length, "按需读取必须无损还原完整 20KB 响应包");
	assert.equal(detailById!.testHistory.length, 5, "按需读取必须保留全部 5 条历史流转");

	const truth = buildGroundTruth({ maskSecrets: false });
	assert.equal(truth.endpoints[0].evidenceResponse?.length, bigResp.length, "Ground Truth 导出不得丢失拆分出去的大证据");

	// 模拟新会话同样分配 ep_1 ID 但指向不同 URL，验证不会覆盖前会话证据
	resetState("pent");
	const otherEp1 = recordEndpoint({ url: "https://other-host.test/different", method: "GET" });
	updateEndpointStatus(otherEp1.id, "confirmed", {
		vuln: "Reflected XSS",
		evidenceRequest: "GET /different?q=<svg>",
		evidenceResponse: "HTTP/1.1 200 OK <svg>",
	});
	writeStateSnapshot(undefined, tmpDir);
	assert.equal(readdirSync(join(tmpDir, ".pix", "evidence")).length, 2, "同 ep_1 不同 URL 必须落入不同 hash 文件防止互盖");
	assert.equal(getEndpointDetail("https://10.10.1.10/api/orders", tmpDir)?.evidenceRequest?.length, bigReq.length);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 2. 跨会话全局工作区资产继承与覆盖率统计 (.pix/workspace-assets.json)
	// -------------------------------------------------------------------------
	console.log("[断言 2/4] 跨会话工作区资产继承、凭据策略与主机/端点覆盖率统计...");
	rmSync(join(tmpDir, ".pix"), { recursive: true, force: true });
	resetState("redt");
	const hostA = recordHost({
		ips: ["10.10.1.10"],
		hostname: "10.10.1.10",
		networkScope: "dmz",
		isCompromised: true,
		compromiseVector: "IDOR + Admin Bypass",
		services: [{ port: 443, protocol: "https" }],
	});
	recordHost({
		ips: ["10.10.2.20"],
		hostname: "db01.internal",
		networkScope: "internal",
		services: [{ port: 3306, protocol: "mysql" }],
	});
	recordPivotSession({
		sourceHostId: hostA.id,
		tunnelType: "socks5",
		localListenPort: 1080,
		egressSubnets: ["10.10.2.0/24"],
	});
	recordCredential({
		account: "ops_admin",
		domain: "CORP",
		type: "plaintext",
		value: "SecretOperatorPass#99",
		originHostId: hostA.id,
		privilegeScope: "domain_admin",
	});
	const wsEp1 = recordEndpoint({ url: "https://10.10.1.10/api/orders", method: "POST" });
	updateEndpointStatus(wsEp1.id, "confirmed", {
		vuln: "Order IDOR",
		evidenceRequest: "POST /api/orders",
		evidenceResponse: "HTTP/1.1 200 OK",
	});
	recordEndpoint({ url: "https://10.10.1.10/api/health", method: "GET" });
	writeStateSnapshot(undefined, tmpDir);

	const wsRaw = readWorkspaceAssets(tmpDir);
	assert.equal(wsRaw.hosts.length, 2);
	assert.equal(wsRaw.credentials[0].value, "SecretOperatorPass#99", "operator 本地配置下工作区资产应保持明文");

	// 重置为全新空白会话，按需继承
	resetState("redt");
	assert.equal(getAllEndpoints().length, 0);
	const inherited = inheritWorkspaceAssets({ cwd: tmpDir });
	assert.equal(inherited.addedHosts, 2);
	assert.equal(inherited.addedSessions, 1);
	assert.equal(inherited.addedCredentials, 1);
	assert.equal(inherited.addedEndpoints, 2);
	assert.equal(inherited.coverage.totalHosts, 2);
	assert.equal(inherited.coverage.compromisedHosts, 1);
	assert.equal(inherited.coverage.hostsWithEndpoints, 1);
	assert.equal(inherited.coverage.hostCoveragePercentage, 50);
	assert.equal(inherited.coverage.totalEndpoints, 2);
	assert.equal(inherited.coverage.closedEndpoints, 1);
	assert.equal(inherited.coverage.endpointCoveragePercentage, 50);

	// 二次重复继承应幂等去重
	const inheritedAgain = inheritWorkspaceAssets({ cwd: tmpDir });
	assert.equal(inheritedAgain.addedHosts, 0);
	assert.equal(inheritedAgain.addedEndpoints, 0);

	const covStandalone = getWorkspaceCoverage(tmpDir);
	assert.equal(covStandalone.endpointCoveragePercentage, 50);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 3. 跨 Worker 轨迹落盘与全文检索 (.pix/traces + .pix/artifacts)
	// -------------------------------------------------------------------------
	console.log("[断言 3/4] 跨 Worker 轨迹与石碑产物全文检索 (searchTraces)...");
	recordTrace(
		{
			source: "worker",
			workerId: "w-trace-alpha",
			endpointId: "ep_1",
			targetUrl: "https://10.10.1.10/api/orders",
			toolName: "exec_probe",
			kind: "probe_output",
			command: "curl -i https://10.10.1.10/api/orders",
			content: "HTTP/1.1 500 Internal Error\nX-Internal-Gateway: 172.16.99.5:8080/internal-admin",
		},
		tmpDir,
	);
	recordTrace(
		{
			source: "worker",
			workerId: "w-trace-beta",
			endpointId: "ep_2",
			targetUrl: "https://10.10.1.10/api/users",
			toolName: "exec_probe",
			kind: "probe_output",
			content: "Debug stack trace: mysql_real_connect at /srv/app/db.php:42",
		},
		tmpDir,
	);
	mkdirSync(join(tmpDir, ".pix", "artifacts"), { recursive: true });
	writeFileSync(
		join(tmpDir, ".pix", "artifacts", "art_leak99.log"),
		"config dump line 1\naws_access_key=AKIA_FAKE_TRACE_999\nconfig dump line 3\n",
		"utf8",
	);

	// 经过 finalizeShellOutput 的正常命令输出也应自动写入 trace
	finalizeShellOutput({
		toolName: "bash",
		cmd: "echo trace-check",
		text: "PIPELINE_AUTO_TRACE_SIGNATURE=OK",
		isError: false,
		cwd: tmpDir,
	});

	const summaries = listTraceSummaries(tmpDir);
	assert.ok(summaries.length >= 3, "应列出各 Worker 及主控轨迹文件摘要");

	const hitWorker = searchTraces({ query: "172.16.99.5", scope: "workers", cwd: tmpDir });
	assert.equal(hitWorker.totalMatches, 1);
	assert.equal(hitWorker.hits[0].workerId, "w-trace-alpha");

	const hitArtifact = searchTraces({ query: "AKIA_FAKE_TRACE_999", scope: "artifacts", cwd: tmpDir });
	assert.equal(hitArtifact.totalMatches, 1);
	assert.equal(hitArtifact.hits[0].sourceType, "artifact");

	const hitRegex = searchTraces({
		query: "172\\.16\\.\\d+\\.\\d+|AKIA_FAKE_TRACE|PIPELINE_AUTO_TRACE",
		regex: true,
		scope: "all",
		cwd: tmpDir,
	});
	assert.equal(hitRegex.totalMatches, 3, "正则联合检索应跨轨迹与石碑产物同时命中 3 处");

	// 畸形正则不得抛异常，应平滑降级字面量搜索
	const badRegexSafe = searchTraces({ query: "500 (unclosed [bracket", regex: true, cwd: tmpDir });
	assert.equal(badRegexSafe.totalMatches, 0);
	console.log("  → 通过 ✓");

	// -------------------------------------------------------------------------
	// 4. 跨轮依赖型 AttackPlan (循环依赖拦截 / 前置依赖阻塞 / 证据门禁 / Prompt 投影)
	// -------------------------------------------------------------------------
	console.log("[断言 4/4] 依赖型 AttackPlan DAG 校验、证据门禁与 rules.ts 注入投影...");
	const batchPlan = addPlanSteps([
		{
			id: "step_1",
			title: "外网暴露面测绘",
			objective: "完成子域/端口及 SPA 接口提取入账",
			requiredEvidence: "至少 1 条确认主机与端点台账",
		},
		{
			id: "step_2",
			title: "边界打点破门",
			objective: "利用发现高危接口拿下 DMZ 机器立足点",
			dependsOn: ["step_1"],
			requiredEvidence: "WebShell 或 RCE 回显证据",
		},
		{
			id: "step_3",
			title: "内网横向穿透",
			objective: "借助 socks5 跳板探测 10.10.2.0/24",
			dependsOn: ["step_2"],
		},
	]);
	assert.equal(batchPlan.ok, true, "合法 DAG 批量建链应成功");

	// 循环依赖硬拦截
	const cycleRes = updatePlanStep("step_1", { dependsOn: ["step_3"] });
	assert.equal(cycleRes.ok, false, "形成循环依赖 step_1 -> step_3 -> step_2 -> step_1 必须被拦截");
	assert.ok(cycleRes.error?.includes("循环依赖"));

	// 自依赖拦截
	const selfCycle = addPlanStep({ id: "step_self", title: "x", objective: "y", dependsOn: ["step_self"] });
	assert.equal(selfCycle.ok, false);

	// 前置依赖未完成时强行推进 step_2 必须被阻塞
	const skipAhead = updatePlanStep("step_2", { status: "in_progress" });
	assert.equal(skipAhead.ok, false, "step_1 未完成时绝不允许推进 step_2");
	assert.ok(skipAhead.unsatisfiedDependencies?.some((d) => d.includes("step_1")));

	// 启动 step_1，校验缺少 evidenceSummary 时不许结案 completed
	assert.equal(updatePlanStep("step_1", { status: "in_progress" }).ok, true);
	const noEvComplete = updatePlanStep("step_1", { status: "completed" });
	assert.equal(noEvComplete.ok, false, "声明 requiredEvidence 时缺证据不得完成");

	// 提交证据完成 step_1 -> step_2 自动变为 READY，且 rules.ts 注入下一就绪步骤
	assert.equal(
		updatePlanStep("step_1", { status: "completed", evidenceSummary: "已入账 10.10.1.10 与 2 个接口" }).ok,
		true,
	);
	const readyAfter1 = getReadyPlanSteps();
	assert.equal(readyAfter1.length, 1);
	assert.equal(readyAfter1[0].id, "step_2", "step_1 完成后 step_2 应自动解锁为 READY");

	// 仍被依赖的步骤禁止直接删除
	assert.equal(removePlanStep("step_1").ok, false);

	const section = buildSection();
	assert.ok(section.includes("【跨轮依赖攻击规划 (AttackPlan)】"), "Prompt section 必须投影 AttackPlan 状态");
	assert.ok(section.includes("step_2"), "Prompt section 必须突出当前就绪的 step_2");
	assert.ok(section.includes("主机覆盖率"), "Prompt section 应展示工作区主机覆盖率");
	assert.ok(renderPlanBoard().includes("▶ READY"), "看板渲染应标出 READY 步骤");
	console.log("  → 通过 ✓");

	console.log("\n==================================================================");
	console.log("🎉  Phase 3 全部 4 组双层图谱/轨迹/规划验收断言 100% 绿色通过！");
	console.log("==================================================================\n");
} finally {
	resetState();
	if (prevProfile === undefined) delete process.env.PIX_PROFILE;
	else process.env.PIX_PROFILE = prevProfile;
	process.chdir(origCwd);
	rmSync(tmpDir, { recursive: true, force: true });
}
