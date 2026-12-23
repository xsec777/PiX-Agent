/**
 * PiX — 假设驱动、自带渗透工具箱的 Pi Agent 发行版（扩展总装入口）
 *
 * 模块分层：
 *   hooks/     生命周期与工具控制面管线（session.ts / tool-pipeline.ts）
 *   commands/  斜杠命令（pix-commands.ts）
 *   tools/     工具注册（graph-tools / recon-pivot-tools / endpoint-tools / cred-scope-tools / swarm-tools / exec-tools / intel-tools）
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { registerSessionHooks } from "./hooks/session.ts";
import { registerToolPipelineHooks } from "./hooks/tool-pipeline.ts";
import { registerPixCommands } from "./commands/pix-commands.ts";
import { registerGraphTools } from "./tools/graph-tools.ts";
import { registerReconPivotTools } from "./tools/recon-pivot-tools.ts";
import { registerEndpointTools } from "./tools/endpoint-tools.ts";
import { registerCredScopeTools } from "./tools/cred-scope-tools.ts";
import { registerSwarmTools } from "./tools/swarm-tools.ts";
import { registerExecTools } from "./tools/exec-tools.ts";
import { registerIntelTools } from "./tools/intel-tools.ts";

export default function (pi: ExtensionAPI): void {
	registerSessionHooks(pi);
	registerToolPipelineHooks(pi);
	registerPixCommands(pi);
	registerGraphTools(pi);
	registerReconPivotTools(pi);
	registerEndpointTools(pi);
	registerCredScopeTools(pi);
	registerSwarmTools(pi);
	registerExecTools(pi);
	registerIntelTools(pi);
}
