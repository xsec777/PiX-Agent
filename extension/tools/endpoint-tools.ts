/**
 * tools/endpoint-tools.ts — Web/API 接口台账、导出、石碑切片、主动复测与变异引擎工具集
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
	getAllEndpoints,
	getEndpointDetail,
	normalizeEndpointUrl,
	persist,
	recordEndpoint,
	updateEndpointStatus,
	type EndpointStatus,
} from "../state.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";
import { verifyL4Falsification } from "../gate.ts";
import { globalEscalationPromoter } from "../escalation.ts";
import { exportGroundTruthJson, exportGroundTruthMarkdown, exportTargetsCsv } from "../exporter.ts";
import { readArtifactSlice } from "../artifacts.ts";
import { evaluateDifferential, executeDifferentialProbe, type ProbeHttpMethod } from "../verifier.ts";
import { generateMutations } from "../mutator.ts";
import { ingestApiReconCapture } from "../sniffer.ts";

export function registerEndpointTools(pi: ExtensionAPI): void {
	pi.registerTool({
		name: "record_endpoint",
		label: "登记接口资产台账",
		description:
			"向接口台账登记发现的 Web/API 端点（URL、方法、参数、来源）。自动录入状态机，确保接口 100% 逐条闭环测试，杜绝抽样遗漏。",
		parameters: Type.Object({
			url: Type.String({ description: "完整接口 URL 或相对路径，例如 'https://target.com/api/v1/user'" }),
			method: Type.Optional(
				Type.Union(
					[
						Type.Literal("GET"),
						Type.Literal("POST"),
						Type.Literal("PUT"),
						Type.Literal("DELETE"),
						Type.Literal("PATCH"),
						Type.Literal("HEAD"),
						Type.Literal("OPTIONS"),
					],
					{ description: "HTTP 请求方法，默认 GET" },
				),
			),
			params: Type.Optional(Type.Array(Type.String(), { description: "提取到的参数名列表，如 ['id', 'token']" })),
			authRequired: Type.Optional(Type.Boolean({ description: "是否需要登录鉴权" })),
			discoveredFrom: Type.Optional(Type.String({ description: "提取来源工具或途径（如 'rotor-goddess', 'katana', 'JS逆向'）" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const ep = recordEndpoint(params as any);
			persist(pi);
			emitMatrixUpdate("record_endpoint");
			return {
				content: [
					{
						type: "text",
						text: `接口已入账台账：${ep.id} [${ep.method}] ${ep.url}（状态=${ep.status}，参数=${(ep.params || []).join(", ") || "无"}）`,
					},
				],
				details: { endpointId: ep.id },
			};
		},
	});

	pi.registerTool({
		name: "update_endpoint",
		label: "流转接口测试状态",
		description:
			"推进接口台账的七态状态机：discovered -> probing(探针中) -> bypassing(变异绕过中) -> escalating(纵深利用中) -> confirmed(坐实漏洞)/rejected(L4充分证伪)/blocked(不可抗力留痕)。",
		parameters: Type.Object({
			idOrUrl: Type.String({ description: "接口 ID（如 ep_1）或完整 URL" }),
			status: Type.Union(
				[
					Type.Literal("discovered"),
					Type.Literal("probing"),
					Type.Literal("bypassing"),
					Type.Literal("escalating"),
					Type.Literal("confirmed"),
					Type.Literal("rejected"),
					Type.Literal("blocked"),
				],
				{ description: "流转目标状态" },
			),
			vulnerability: Type.Optional(Type.String({ description: "若证实存在漏洞，记录关联漏洞名称/类型" })),
			evidenceRequest: Type.Optional(Type.String({ description: "原始复现 HTTP 请求包 (Raw HTTP Request)" })),
			evidenceResponse: Type.Optional(Type.String({ description: "关键响应差分证据切片 (Response Snippet)" })),
			diffSignature: Type.Optional(Type.String({ description: "差分特征标识 (如状态码/回显特征/时延)" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			if (params.status === "rejected") {
				const allEps = getAllEndpoints();
				const normalizedTarget = normalizeEndpointUrl(params.idOrUrl);
				const currentEp = allEps.find(
					(e) => e.id === params.idOrUrl || e.url === params.idOrUrl || normalizeEndpointUrl(e.url) === normalizedTarget,
				);
				if (currentEp) {
					const l4Check = verifyL4Falsification(currentEp);
					if (!l4Check.allowed) {
						return {
							content: [{ type: "text", text: l4Check.reason! }],
							details: { blocked: true },
						};
					}
				}
			}

			const ep = updateEndpointStatus(params.idOrUrl, params.status as EndpointStatus, {
				vuln: params.vulnerability,
				evidenceRequest: params.evidenceRequest,
				evidenceResponse: params.evidenceResponse,
				diffSignature: params.diffSignature,
			});
			if (!ep) {
				return {
					content: [{ type: "text", text: `未找到接口「${params.idOrUrl}」，请先通过 record_endpoint 登记。` }],
					details: {},
				};
			}
			persist(pi);
			emitMatrixUpdate("update_endpoint");
			const escDecision = globalEscalationPromoter.evaluateEscalation(ep);
			const escNote = escDecision.shouldEscalate
				? `\n⬆️ [SmartTier 升档建议] ${escDecision.reason}（建议指派旗舰模型接管深度变异）`
				: "";
			return {
				content: [
					{
						type: "text",
						text: `接口 ${ep.id} 状态已流转为 [${ep.status}]（已测 ${ep.testedTimes} 次）${params.vulnerability ? ` 漏洞: ${params.vulnerability}` : ""}${escNote}`,
					},
				],
				details: { endpointId: ep.id, status: ep.status, escalation: escDecision },
			};
		},
	});

	pi.registerTool({
		name: "export_facts",
		exposure: "deferred",
		label: "导出客观事实底表",
		description: "一键将已确认的资产拓扑、凭据、端点状态机与漏洞原始请求响应包导出为独立的结构化事实底表（JSON / Markdown / targets.csv），解耦数据收集与报告格式。",
		parameters: Type.Object({
			format: Type.Optional(Type.Union([Type.Literal("json"), Type.Literal("md"), Type.Literal("csv")], { description: "导出格式，默认 json" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			if (params.format === "md") {
				const res = exportGroundTruthMarkdown();
				return {
					content: [{ type: "text", text: `客观事实底表已导出至：\n${res.file}\n\n预览片段：\n${res.text.slice(0, 500)}...` }],
					details: { file: res.file },
				};
			}
			if (params.format === "csv") {
				const res = exportTargetsCsv();
				return {
					content: [{ type: "text", text: `目标流转表 (CSV) 已导出至：\n${res.file}\n包含 ${res.count} 个端点记录，已格式化适配下游渗透工具直接消费。` }],
					details: { file: res.file, count: res.count },
				};
			}
			const res = exportGroundTruthJson();
			return {
				content: [
					{
						type: "text",
						text: `结构化事实快照（JSON）已导出至：\n${res.file}\n（包含 ${res.data.statistics.confirmedFindingsCount} 项漏洞、${res.data.statistics.hostsCount} 台主机、${res.data.statistics.endpointsCount} 个端点），可供任意自定义模板水合填充。`,
					},
				],
				details: { file: res.file, statistics: res.data.statistics },
			};
		},
	});

	pi.registerTool({
		name: "get_artifact",
		label: "切片读取已下沉的大产物文件",
		description: "当渗透工具输出过大被石碑机制下沉至 .pix/artifacts/ 时，可通过本工具按行切片精准读取详细内容，防止全局上下文爆炸。",
		parameters: Type.Object({
			artifactPath: Type.String({ description: "产物文件路径，如 .pix/artifacts/art_xxxx.log" }),
			offset: Type.Optional(Type.Integer({ description: "起始行号（从 0 开始），默认 0" })),
			limit: Type.Optional(Type.Integer({ description: "读取行数（默认 50，最大 200）" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			try {
				const res = readArtifactSlice(params.artifactPath, params.offset ?? 0, Math.min(params.limit ?? 50, 200), ctx?.cwd);
				return {
					content: [
						{
							type: "text",
							text: `【产物切片】文件: ${res.filePath} (总行数: ${res.totalLines} | 当前区间: ${res.offset}~${res.offset + res.limit} | 更多: ${res.hasMore})\n\n${res.content}`,
						},
					],
					details: { totalLines: res.totalLines, hasMore: res.hasMore },
				};
			} catch (err: any) {
				return {
					content: [{ type: "text", text: `读取产物失败: ${err.message}` }],
					details: {},
				};
			}
		},
	});

	pi.registerTool({
		name: "verify_finding",
		label: "二次差分自动复测校验",
		description:
			"当怀疑存在 SQL 注入、未授权越权或逻辑绕过时，支持两种模式：1) 传入两次真假探针响应做机械差分；2) 省略响应字段时直接主动发送 HTTP 双探针实测（支持 Header/Cookie/Body {{PAYLOAD}} 占位符及 SOCKS5 跳板自动透传）并返回客观差分结果，杜绝模型幻觉。",
		parameters: Type.Object({
			targetUrl: Type.String({ description: "测试目标完整 URL（支持 {{PAYLOAD}} 占位符）" }),
			method: Type.Optional(
				Type.Union(
					[
						Type.Literal("GET"),
						Type.Literal("POST"),
						Type.Literal("PUT"),
						Type.Literal("PATCH"),
						Type.Literal("DELETE"),
						Type.Literal("HEAD"),
					],
					{ description: "HTTP 方法，默认 GET" },
				),
			),
			vulnType: Type.Union(
				[
					Type.Literal("sqli_boolean"),
					Type.Literal("sqli_time"),
					Type.Literal("auth_bypass"),
					Type.Literal("idor"),
					Type.Literal("generic"),
				],
				{ description: "漏洞类型" },
			),
			truePayload: Type.String({ description: "真探针 (触发异常或延时或绕过的 Payload)" }),
			trueStatus: Type.Optional(Type.Integer({ description: "真探针返回的 HTTP 状态码（省略时由引擎主动发包实测）" })),
			trueBody: Type.Optional(Type.String({ description: "真探针返回的响应体内容或错误片段" })),
			trueTimeMs: Type.Optional(Type.Integer({ description: "真探针耗时毫秒数" })),
			falsePayload: Type.Optional(Type.String({ description: "假探针 (对照组 Payload)" })),
			falseStatus: Type.Optional(Type.Integer({ description: "假探针返回的 HTTP 状态码" })),
			falseBody: Type.Optional(Type.String({ description: "假探针返回的响应体内容" })),
			falseTimeMs: Type.Optional(Type.Integer({ description: "假探针耗时毫秒数" })),
			headers: Type.Optional(Type.Record(Type.String(), Type.String(), { description: "可选自定义请求头（值支持 {{PAYLOAD}} 占位符，如 Cookie / X-Forwarded-For）" })),
			bodyTemplate: Type.Optional(Type.String({ description: "POST/PUT/PATCH 模板（支持 JSON/表单与 {{PAYLOAD}} 占位符）" })),
			socksProxy: Type.Optional(Type.String({ description: "可选显式 SOCKS5 代理（如 socks5://127.0.0.1:1080），省略时自动匹配活跃跳板" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const probe = {
				targetUrl: params.targetUrl,
				method: params.method as ProbeHttpMethod | undefined,
				vulnType: params.vulnType as any,
				truePayload: params.truePayload,
				falsePayload: params.falsePayload,
				headers: params.headers,
				bodyTemplate: params.bodyTemplate,
				socksProxy: params.socksProxy,
			};
			const verdict =
				params.trueStatus !== undefined
					? evaluateDifferential(
							probe,
							{
								status: params.trueStatus,
								body: params.trueBody || "",
								timeMs: params.trueTimeMs ?? 0,
							},
							params.falseStatus !== undefined
								? {
										status: params.falseStatus,
										body: params.falseBody || "",
										timeMs: params.falseTimeMs || 0,
								  }
								: undefined,
					  )
					: await executeDifferentialProbe(probe);

			return {
				content: [
					{
						type: "text",
						text:
							`【PiX 机械差分复验报告】结论: ${verdict.verdict.toUpperCase()} (置信度: ${verdict.confidence})\n` +
							`分析概要: ${verdict.summary}\n` +
							(verdict.diffSignature ? `差分特征: ${verdict.diffSignature}\n` : "") +
							(verdict.verdict === "confirmed"
								? `✓ 证据已坐实！请立即调用 update_endpoint 将该端点流转为 confirmed，并绑定 evidenceRequest/evidenceResponse！`
								: verdict.verdict === "rejected"
									? `✗ 证据充分证伪！真假请求无任何差分，可流转为 rejected 排除。`
									: `? 差分未达门槛！建议流转为 bypassing 调整参数再次变异。`),
					},
				],
				details: { ...verdict },
			};
		},
	});

	pi.registerTool({
		name: "mutate_payload",
		label: "自适应变异生成器",
		description:
			"当遇到 403 阻断、WAF 拦截或端点处于 bypassing 状态时，通过本工具生成 5 级变异 Payload（涵盖双重 URL 编码、Unicode、内联注释、请求头伪造、分块走私等），用于实质穷尽变异维度。",
		parameters: Type.Object({
			rawPayload: Type.String({ description: "被拦截或需要变异的原始 Payload" }),
			category: Type.Optional(
				Type.Union(
					[
						Type.Literal("sqli"),
						Type.Literal("cmdi"),
						Type.Literal("path_traversal"),
						Type.Literal("auth_bypass"),
						Type.Literal("generic"),
					],
					{ description: "漏洞类别，默认 generic" },
				),
			),
			maxLevel: Type.Optional(Type.Integer({ description: "允许生成的最高变异等级 (1~5)，默认 4" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const list = generateMutations(params.rawPayload, params.category as any, params.maxLevel ?? 4);
			const formatted = list.map((m, idx) => {
				let hStr = "";
				if (m.suggestedHeaders) {
					hStr = ` (附带请求头: ${JSON.stringify(m.suggestedHeaders)})`;
				}
				return `${idx + 1}. [L${m.level} - ${m.name}] ${m.technique}\n   Payload: ${m.payload}${hStr}`;
			});

			return {
				content: [
					{
						type: "text",
						text: `【PiX 自适应变异引擎】针对「${params.rawPayload}」生成了 ${list.length} 个候选变异向量：\n\n${formatted.join("\n\n")}\n\n【纪律提示】：请选用上述变异向量继续测试端点，测试结果及时调用 update_endpoint 回写状态机。`,
					},
				],
				details: { count: list.length, mutations: list },
			};
		},
	});

	pi.registerTool({
		name: "retest_finding",
		exposure: "deferred",
		label: "复测历史漏洞并更新状态",
		description:
			"针对历史 confirmed/bypassing 端点执行主动二次差分复测，核实漏洞是否依然可复现或已被修复，并自动更新端点台账与测试履历。",
		parameters: Type.Object({
			idOrUrl: Type.String({ description: "端点 ID（如 ep_1）或完整 URL" }),
			truePayload: Type.String({ description: "复测使用的真探针载荷" }),
			falsePayload: Type.Optional(Type.String({ description: "复测使用的假探针载荷" })),
			vulnType: Type.Optional(
				Type.Union([
					Type.Literal("sqli_boolean"),
					Type.Literal("sqli_time"),
					Type.Literal("auth_bypass"),
					Type.Literal("idor"),
					Type.Literal("generic"),
				]),
			),
			method: Type.Optional(
				Type.Union([
					Type.Literal("GET"),
					Type.Literal("POST"),
					Type.Literal("PUT"),
					Type.Literal("PATCH"),
					Type.Literal("DELETE"),
					Type.Literal("HEAD"),
				]),
			),
			headers: Type.Optional(Type.Record(Type.String(), Type.String())),
			bodyTemplate: Type.Optional(Type.String()),
			socksProxy: Type.Optional(Type.String()),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			const existing = getEndpointDetail(params.idOrUrl, ctx.cwd);
			if (!existing) {
				return {
					content: [{ type: "text", text: `未找到端点「${params.idOrUrl}」，请先通过 record_endpoint 入账后再复测。` }],
					details: { found: false },
				};
			}

			const method = (params.method || existing.method || "GET") as ProbeHttpMethod;
			const verdict = await executeDifferentialProbe({
				targetUrl: existing.url,
				method,
				vulnType: (params.vulnType as any) || "generic",
				truePayload: params.truePayload,
				falsePayload: params.falsePayload,
				headers: params.headers,
				bodyTemplate: params.bodyTemplate,
				socksProxy: params.socksProxy,
			});

			const nextStatus: EndpointStatus =
				verdict.verdict === "confirmed"
					? "confirmed"
					: verdict.verdict === "rejected"
						? "rejected"
						: "bypassing";

			const updated = updateEndpointStatus(existing.id, nextStatus, {
				vuln: verdict.verdict === "confirmed" ? existing.vulnerabilities?.[0] || "Retested Confirmed Vulnerability" : undefined,
				action: `retest_finding 复测 (${verdict.verdict})`,
				evidenceRequest: verdict.evidenceRequest,
				evidenceResponse: verdict.evidenceResponse,
				diffSignature: verdict.diffSignature || (verdict.verdict === "rejected" ? "RetestFixed" : undefined),
			});

			persist(pi);
			emitMatrixUpdate("retest_finding");

			return {
				content: [
					{
						type: "text",
						text:
							`🔁 [retest_finding 复测完成] 端点 ${existing.id} (${method} ${existing.url})\n` +
							`- 复测判定: ${verdict.verdict.toUpperCase()} -> 台账流转至 [${updated?.status ?? nextStatus}]\n` +
							`- 摘要: ${verdict.summary}`,
					},
				],
				details: { verdict, endpointId: existing.id, newStatus: updated?.status ?? nextStatus },
			};
		},
	});

	pi.registerTool({
		name: "import_api_recon",
		exposure: "deferred",
		label: "批量导入 SPA API 测绘结果",
		description:
			"直接导入 api-recon 三门中和录制产出的 site_map.json 或 api_merged.txt（支持传文件路径 filePath 或内联内容 rawContent），自动过滤静态资源并批量写入 EndpointLedger 待测状态机。",
		parameters: Type.Object({
			filePath: Type.Optional(Type.String({ description: "site_map.json 或 api_merged.txt 路径（相对工作区或绝对路径）" })),
			rawContent: Type.Optional(Type.String({ description: "若不读文件，可直接传入 JSON 或文本内容" })),
			baseUrl: Type.Optional(Type.String({ description: "相对路径补全基准 URL，如 https://app.target.com" })),
			source: Type.Optional(Type.String({ description: "来源标记，默认 api-recon" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx): Promise<AgentToolResult<any>> {
			let rawContent = params.rawContent || "";
			if (!rawContent && params.filePath) {
				const fullPath =
					params.filePath.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(params.filePath)
						? params.filePath
						: join(ctx.cwd, params.filePath);
				if (!existsSync(fullPath)) {
					return {
						content: [{ type: "text", text: `捕获文件不存在: ${params.filePath}` }],
						details: { importedCount: 0 },
					};
				}
				rawContent = readFileSync(fullPath, "utf8");
			}
			if (!rawContent.trim()) {
				return {
					content: [{ type: "text", text: "请提供 filePath 或 non-empty rawContent。" }],
					details: { importedCount: 0 },
				};
			}

			const res = ingestApiReconCapture({
				rawContent,
				baseUrl: params.baseUrl,
				source: params.source,
			});
			persist(pi);
			emitMatrixUpdate("import_api_recon");

			return {
				content: [
					{
						type: "text",
						text:
							`✅ [api-recon 批量灌库完成] 新增端点 ${res.importedCount} 个、更新已存在端点 ${res.updatedCount} 个（过滤静态/无效 ${res.skippedCount} 条）。\n` +
							`已写入 EndpointLedger 状态机，请调用 dispatch_workers 或 spawn_worker 开始逐条闭环测试！`,
					},
				],
				details: res,
			};
		},
	});
}
