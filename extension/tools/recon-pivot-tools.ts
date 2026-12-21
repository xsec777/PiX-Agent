/**
 * tools/recon-pivot-tools.ts — 4D 超图资产、跳板、凭据、战术检索与代理路由工具集
 */

import type { AgentToolResult, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { persist, recordCredential, recordHost, recordPivotSession } from "../state.ts";
import { emitMatrixUpdate } from "../live-matrix.ts";
import { readTacticalSOP, searchTactics } from "../tactical-loader.ts";
import { wrapCommandWithPivot } from "../pivot-router.ts";
import { registerToolboxTool } from "../toolbox.ts";

export function registerReconPivotTools(pi: ExtensionAPI): void {
	registerToolboxTool(pi);

	pi.registerTool({
		name: "record_host",
		label: "记录攻防主机资产",
		description: "向四维超图登记主机资产信息（外网暴露资产/双网卡DMZ/内网资产；IP、系统、所属域、是否域控、是否已攻破提权、突破途径、开放端口服务列表）。自动映射到画板拓扑。",
		parameters: Type.Object({
			ips: Type.Array(Type.String(), { description: "主机 IP 列表（含多网卡）" }),
			hostname: Type.Optional(Type.String({ description: "主机名（NetBIOS/FQDN）" })),
			os: Type.Optional(Type.String({ description: "操作系统及版本，如 Windows Server 2019 / Linux" })),
			domain: Type.Optional(Type.String({ description: "所属 Windows 域，如 corp.local" })),
			networkScope: Type.Optional(
				Type.Union([Type.Literal("external"), Type.Literal("dmz"), Type.Literal("internal")], {
					description: "网络区域：external=外网边界 / dmz=双网卡隔离区 / internal=内网核心",
				}),
			),
			isDC: Type.Optional(Type.Boolean({ description: "是否为域控制器 (Domain Controller)" })),
			isCompromised: Type.Optional(Type.Boolean({ description: "是否已获取执行权限/立足点 (PWNED)" })),
			compromiseVector: Type.Optional(
				Type.String({ description: "边界突破途径/利用漏洞：如 'Shiro反序列化', '文件上传WebShell', '未授权RCE'" }),
			),
			services: Type.Optional(
				Type.Array(
					Type.Object({
						port: Type.Integer({ description: "端口号" }),
						protocol: Type.String({ description: "协议/服务名，如 smb, http, rdp, kerberos, ldap" }),
						banner: Type.Optional(Type.String({ description: "指纹/Banner 摘要" })),
					}),
					{ description: "开放服务列表" },
				),
			),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const host = recordHost(params as any);
			persist(pi);
			emitMatrixUpdate("record_host");
			const scopeDesc = host.networkScope === "external" ? "外网边界" : host.networkScope === "dmz" ? "DMZ跳板" : "内网核心";
			return {
				content: [
					{
						type: "text",
						text: `已入账主机：${host.id} [${host.ips.join("/")}]（区域=${scopeDesc}）${host.isDC ? " (DC)" : ""}${host.isCompromised ? " (⚡PWNED)" : ""}，开放服务 ${host.services.length} 个`,
					},
				],
				details: { hostId: host.id },
			};
		},
	});

	pi.registerTool({
		name: "record_pivot",
		label: "登记内网跳板与隧道",
		description: "登记打通的内网隧道/跳板（如 Chisel/FRP/Socks5/SSH 动态代理）。登记后，向对应内网网段发送的命令将自动获知并透明走代理通道。",
		parameters: Type.Object({
			sourceHostId: Type.String({ description: "驻留的受控主机 ID（如 host_10_10_1_20）" }),
			tunnelType: Type.Union(
				[
					Type.Literal("socks5"),
					Type.Literal("ssh_tun"),
					Type.Literal("frp"),
					Type.Literal("cmd_pipe"),
					Type.Literal("webshell"),
				],
				{ description: "隧道类型" },
			),
			localListenPort: Type.Integer({ description: "本机监听的代理端口，如 10808" }),
			egressSubnets: Type.Array(Type.String(), { description: "可路由达到的内网网段，如 ['10.10.1.0/24', '172.16.0.0/16']" }),
			status: Type.Optional(Type.Union([Type.Literal("active"), Type.Literal("dead")], { description: "跳板状态" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const sess = recordPivotSession(params as any);
			persist(pi);
			emitMatrixUpdate("record_pivot");
			return {
				content: [
					{
						type: "text",
						text: `已建立内网跳板：${sess.id}（类型=${sess.tunnelType}，本地端口=${sess.localListenPort}，可达网段=${sess.egressSubnets.join(", ")}）`,
					},
				],
				details: { sessionId: sess.id },
			};
		},
	});

	pi.registerTool({
		name: "record_cred",
		label: "登记已收割凭据",
		description: "向凭据金库登记提取到的密码、NTLM Hash、Kerberos 票据或 SSH 私钥。用于横向移动矩阵与凭据喷洒。",
		parameters: Type.Object({
			account: Type.String({ description: "账号/用户名" }),
			domain: Type.Optional(Type.String({ description: "域名或本地主机名" })),
			type: Type.Union(
				[
					Type.Literal("plaintext"),
					Type.Literal("ntlm_hash"),
					Type.Literal("kerberos_ticket"),
					Type.Literal("ssh_key"),
					Type.Literal("api_key"),
				],
				{ description: "凭据类型" },
			),
			value: Type.String({ description: "密码明文、Hash 或票据内容" }),
			originHostId: Type.String({ description: "从哪台主机收割到的凭据 ID" }),
			privilegeScope: Type.Optional(
				Type.Union(
					[
						Type.Literal("local_admin"),
						Type.Literal("domain_admin"),
						Type.Literal("domain_user"),
						Type.Literal("guest"),
					],
					{ description: "权限等级" },
				),
			),
			validTargets: Type.Optional(Type.Array(Type.String(), { description: "已验证可登录的主机 ID 列表" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const cred = recordCredential(params as any);
			persist(pi);
			emitMatrixUpdate("record_cred");
			return {
				content: [
					{
						type: "text",
						text: `凭据已入库：${cred.id} [${cred.type}] ${cred.domain ? cred.domain + "\\" : ""}${cred.account} (${cred.privilegeScope})`,
					},
				],
				details: { credId: cred.id },
			};
		},
	});

	pi.registerTool({
		name: "consult_tactics",
		label: "查阅红队战术与规约",
		description: "按需即时查阅内网横向、AD域控、隧道穿透、测绘管线等实战 SOP 规约与绕过字典。绝不膨胀全局上下文。",
		parameters: Type.Object({
			query: Type.String({
				description: "战术关键词，如: 'kerberos', 'pth', 'adcs', 'lateral', 'tunnel', 'waf', 'subdomain', 'privesc', 'ledger'",
			}),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const matches = searchTactics(params.query, 3);
			if (matches.length === 0) {
				return {
					content: [{ type: "text", text: `未找到与 '${params.query}' 相关的战术专题。可尝试关键词: kerberos, lateral, tunnel, adcs, ntlm, privesc, recon.` }],
					details: { count: 0 },
				};
			}
			const sections = matches.map((m) => {
				const sop = readTacticalSOP(m, 2000);
				return `### 【${m.theater.toUpperCase()}】${m.title}\n*来源：${m.filePath}*\n\n${sop}`;
			});
			return {
				content: [{ type: "text", text: `已动态加载 ${matches.length} 个相关战术专题：\n\n${sections.join("\n\n---\n\n")}` }],
				details: { count: matches.length },
			};
		},
	});

	pi.registerTool({
		name: "pivot_exec",
		exposure: "deferred",
		label: "生成跳板代理路由命令",
		description: "自动检查目标 IP 是否位于内网，若是且已建跳板，自动将其包装为 proxychains 代理链执行命令。",
		parameters: Type.Object({
			command: Type.String({ description: "待执行的原命令，例如: 'nxc smb 10.10.1.20 -u admin -p pass'" }),
			targetIp: Type.Optional(Type.String({ description: "目标 IP 地址（若不提供则自动从 command 中解析）" })),
		}),
		async execute(_toolCallId, params): Promise<AgentToolResult<any>> {
			const res = wrapCommandWithPivot(params.command, params.targetIp);
			if (res.viaPivot) {
				const methodDesc = res.strategy === "native" ? "原生注入 --proxy 代理参数" : "proxychains 代理链包裹";
				return {
					content: [
						{
							type: "text",
							text: `已路由至跳板 ${res.viaPivot.id}（本地端口 ${res.viaPivot.localListenPort}，模式=${methodDesc}）。请在 bash 中执行以下命令：\n\`\`\`bash\n${res.command}\n\`\`\``,
						},
					],
					details: { routed: true, viaPivot: res.viaPivot.id, command: res.command, strategy: res.strategy },
				};
			}
			return {
				content: [
					{
						type: "text",
						text: `未发现适用的内网跳板路由（目标非内网或尚未建立对应网段隧道）。原生执行命令：\n\`\`\`bash\n${res.command}\n\`\`\``,
					},
				],
				details: { routed: false, command: res.command },
			};
		},
	});
}
