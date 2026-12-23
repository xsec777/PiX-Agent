<div align="center">

# PiX-Agent

**假设驱动、自带纯 CLI 执行网关与隔离 Swarm 运行时的自主渗透测试 Agent 发行版**

基于 [@earendil-works/pi-coding-agent](https://www.npmjs.com/package/@earendil-works/pi-coding-agent) 扩展机制构建 · 不修改上游源码 · 插件化集成

[![CI](https://github.com/xsec777/PiX-Agent/actions/workflows/ci.yml/badge.svg)](https://github.com/xsec777/PiX-Agent/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-v5.1.0-10B981?style=flat-square)](./CHANGELOG.md)
[![pi](https://img.shields.io/badge/pi-1.5.0-2563EB?style=flat-square)](./extension/package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=flat-square&logo=typescript&logoColor=white)](./extension/tsconfig.json)
[![Tool Cards](https://img.shields.io/badge/Tool%20Cards-38%20(37%20tested)-059669?style=flat-square)](#工具箱注册表38-张工具卡)
[![Acceptance Suites](https://img.shields.io/badge/Offline%20Suites-31-22C55E?style=flat-square)](./.github/workflows/ci.yml)
[![Live Matrix](https://img.shields.io/badge/Live%20Matrix-30142-7C3AED?style=flat-square)](./docs/matrix-architecture.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)](./LICENSE)

**[中文](./README.md) · [English](./README.en.md)**

</div>

---

## 项目简介

PiX-Agent 将资深安全工程师的工作纪律固化为可扩展的运行时机制：**假设驱动的 4D 超图状态机**、**七态端点台账**、**全链路安全门禁与脱敏**、**真实内存隔离的 Pi-Swarm 子会话集群**、**RunLease 异步后台执行与纯 CLI 工具网关**、**单向只读遥测看板（`:30142`）** 以及 **双模混合报告流水线**。

当前最新版本 **`v5.1.0`** 核心能力概览：
- **统一安全门禁（P0）**：打通 `mcp__pentrack__*` 钩子镜像链路；统一 Shell（`bash`/`powershell`/`bg_exec`/`exec_probe`）与结构化网关（`cli_exec`）的红线与护栏校验及 `ADSafetyGate` 防锁号记账；闭合 `TaskEnvelope` 裸 IP/裸域名越界绕过并支持跳板路由按主机名解析。
- **差分复验去噪与真实延迟加载（P1）**：`verifier.ts` 强制时间盲注基线对比与报错排误并归一化动态噪声；`swarm-runtime.ts` 动态读取 `AdaptiveThrottler` 并发窗口；`asset-store.ts` 与 `state.ts` 接入文件互斥锁与 `workspaceCwd` 传递；`tool-search-helper.ts` 将 **15 个**低频工具标记为 `exposure: "deferred"` 按需加载以瘦身首轮 Schema。
- **RunLease 异步底座与双 Profile**：`execution-manager.ts` 提供有界等待转后台（`bg_exec`/`exec_wait`/`exec_kill`）、UTF-8/GBK 双解码及跨平台进程树清理；`runtime-config.ts` 默认启用开源安全脱敏 Profile `public_ci`（可显式切换 `PIX_PROFILE=operator`）。
- **Pi-Swarm 子会话集群**：`swarm-runtime.ts` 基于 `@earendil-works/pi-coding-agent` 1.5 `createAgentSession` 实现隔离 Worker 子会话、`AsyncLocalStorage` 上下文归属与 `bypassing` 自动升档至 `SmartTier`。
- **双层证据存储与混合报告**：正文下沉 `.pix/evidence/`（`asset-store.ts`、`trace-store.ts`、`plan-store.ts`）；`report-engine.ts` + `executive-summary.ts` 在 `report.ts` 中组装数据面与摘要（发布前仍须人工复核）。
- **工程洁净与 CWD 解耦（P2）**：桌面端 `app/main.js` 优先加载定制 `pi-web-source`（存在 `.next` 时）；全部 **31 组**离线测试脱离 `process.cwd()` 耦合。

> [!NOTE]
> 代码仓库本身仅含源码与文档（不含外部 `tools/` 二进制）；外部工具通过 `PIX_TOOLS_ROOT` 或本地 `tools/` 目录挂载。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Host["Pi Host 运行时"]
        CLI["Pi CLI / TUI"]
        WEB["pi-web :30141"]
        APP["Electron 桌面壳 (app/)"]
    end
    subgraph Ext["PiX 扩展层 (extension/)"]
        HOOKS["hooks/session.ts · tool-pipeline.ts"]
        GUARD["guard.ts · ad-safety.ts · tunnel-gate.ts"]
        STATE["state.ts · asset-store.ts · trace-store.ts · plan-store.ts"]
        EXEC["cli-runner.ts · execution-manager.ts · cleanup-watchdog.ts"]
        SWARM["swarm-runtime.ts · worker-pool.ts · throttler.ts · model-tiering.ts"]
        REP["report-engine.ts · executive-summary.ts · exporter.ts"]
        TB["toolbox.ts · toolbox-data.ts (38 张卡)"]
    end
    Host --> HOOKS
    HOOKS --> GUARD
    HOOKS --> STATE
    HOOKS --> EXEC
    HOOKS --> SWARM
    EXEC --> TB
    STATE -->|"只读快照"| MATRIX["Live Matrix SSE :30142<br/>GET / HEAD / OPTIONS"]
    STATE --> REP
```

---

## 前置要求与快速开始

| 环境 | 要求 | 说明 |
| --- | --- | --- |
| **Node.js** | ≥ 22 LTS | Pi / 扩展 / 离线测试运行时（`pix-doctor` 对 20.x 给告警、≥ 22 通过） |
| **Python** | 3.10+ | 可选 Python 工具与 `scripts/patch-piweb.py`（支持 `--restore` 回滚备份） |
| **Git** | 任意版本 | 拉取与更新仓库 |
| **Npcap**（可选） | 最新版 | Windows 下 `nmap` / `masscan` 抓包驱动 |

### 启动与运维脚本（Windows）

| 脚本 | 用途 |
| --- | --- |
| [`PiX-Web.cmd`](./PiX-Web.cmd) | 同步扩展并启动 `pi-web`（`:30141`）与 Live Matrix（`:30142`） |
| [`PiX-Stop.cmd`](./PiX-Stop.cmd) | 停止由 PiX 拉起的后台服务进程 |
| [`PiX.cmd`](./PiX.cmd) | 在当前工作区启动 Pi CLI |
| `node scripts/pix-doctor.mjs` | 运行环境自检（追加 `--probe-tools` 可探活外部 CLI 工具） |
| `node scripts/install.mjs --status` | 校验已部署扩展与仓库源码一致性 |
| `python scripts/patch-piweb.py --restore` | 回滚 `pi-web` 界面补丁备份 |

### 模型配置（`~/.pi/agent/models.json`）

```json
{
  "providers": {
    "my-provider": {
      "baseUrl": "https://your-llm-gateway.example/v1",
      "models": [
        {
          "id": "your-model-id",
          "name": "Your Model",
          "compat": {
            "supportsDeveloperRole": false
          }
        }
      ]
    }
  }
}
```

### 离线类型检查与验收验证

```bash
npm --prefix extension ci --ignore-scripts --no-fund --no-audit
node extension/node_modules/typescript/bin/tsc -p extension/tsconfig.json
node --experimental-strip-types acceptance/matrix.test.ts
node scripts/pix-doctor.mjs
```

完整 CI 共执行 **33 项检查**（TypeScript 严格检查 + **31 组**离线测试套件 + `pix-doctor`），详见 [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)。

---

## 命令与工具参考

### 11 个斜杠命令（`extension/commands/pix-commands.ts`）

| 命令 | 用途 |
| --- | --- |
| `/mode pent \| redt` · `/mode adaptive on\|off` | 切换作业模式（默认 `pent`）/ 自适应节奏开关 |
| `/auth <目标...> --source <来源>` | 登记书面授权测试范围 |
| `/task <任务书.md>` | 登记红队演练任务书 |
| `/matrix` · `/ledger` | 终端闭环进度看板，支持 `/matrix <ep_id>` 查看单端点详情 |
| `/swarm` | 查看 Pi-Swarm 子会话与并发调度状态 |
| `/pix` · `/pix export` | 状态总览 / 双 Mermaid 关系图落盘 |
| `/facts` · `/facts json` · `/facts csv` | 导出 Ground Truth 事实底表 |
| `/report` | 生成混合报告草稿 |
| `/cleanup` | 执行本地临时资源与进程清理 |
| `/toolbox export` | 导出全部工具卡 Markdown 手册 |

### 35 个注册工具（含 15 个 `exposure: "deferred"` 延迟加载工具）

| 分组 | 工具列表 |
| --- | --- |
| **执行网关（6）** | `cli_exec`, `bg_exec`, `exec_status`*, `exec_wait`, `exec_kill`*, `exec_list`* |
| **端点与验证（8）** | `record_endpoint`, `update_endpoint`, `export_facts`*, `get_artifact`, `verify_finding`, `mutate_payload`, `retest_finding`*, `import_api_recon`* |
| **超图与状态（7）** | `record_fact`, `record_capability`, `record_failure`, `get_state`, `get_task`, `export_map`, `update_node` |
| **情报与规划（4）** | `get_endpoint_detail`*, `inherit_assets`*, `search_traces`*, `manage_plan`* |
| **资产/跳板/工具箱（6）** | `record_host`, `record_pivot`, `record_cred`, `consult_tactics`, `pivot_exec`*, `toolbox` |
| **Swarm 集群（3）** | `spawn_worker`*, `dispatch_workers`*, `worker_submit`* |
| **凭据范围分析（1）** | `analyze_credential_target`* |

> 注：带 `*` 的 **15 个工具**在 `v5.1.0` 中声明 `exposure: "deferred"`，可通过 `tool-search-helper.ts` 提供的 `tool_search` 按需激活以降低首轮上下文 Token 开销。

### 工具箱注册表（38 张工具卡）

`extension/toolbox-data.ts` 共收录 **38 张**纯 CLI 工具卡：**37 张已实测（`tested: true`）**、**1 张扩展位（`ssh-tunnel`, `tested: false`）**。

| 分类 | 数量 | 工具卡 ID |
| --- | :---: | --- |
| **recon** | 14 | `subfinder`, `oneforall`, `crt.sh`, `httpx`, `ehole`, `nmap`, `masscan`, `dirsearch`, `ffuf`, `urlfinder`, `linkfinder`, `katana`, `waybackurls`, `rotor-goddess` |
| **intranet** | 15 | `fscan`, `netexec`, `impacket`, `chisel`, `frp`, `proxychains`, `ssh-tunnel` (`tested: false`), `socat`, `linpeas`, `winpeas`, `nc`, `certipy`, `bloodhound`, `pypykatz`, `ligolo-ng` |
| **reverse** | 4 | `capa`, `radare2`, `yara-x`, `strings-bin` |
| **exploit** | 2 | `nuclei`, `sqlmap` |
| **crypto** | 2 | `jwt-tool`, `jwtcrack` |
| **cloud** | 1 | `kubectl-ro` |

---

## 说明与文档索引

- 文档总索引：[`docs/README.md`](./docs/README.md)
- 领域术语表：[`CONTEXT.md`](./CONTEXT.md)
- 架构决策记录（12 份 ADR）：[`docs/adr/README.md`](./docs/adr/README.md)
- 机制与只读遥测看板白皮书：[`docs/matrix-architecture.md`](./docs/matrix-architecture.md)
- V3 阶段架构与边界记录：[`docs/v3-architecture-whitepaper.md`](./docs/v3-architecture-whitepaper.md)
- 扩展模块说明：[`extension/README.md`](./extension/README.md)
- 安全策略与合规边界：[`SECURITY.md`](./SECURITY.md)
- 贡献指南与行为准则：[`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
- 变更日志与第三方许可：[`CHANGELOG.md`](./CHANGELOG.md) · [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)

## 合规声明与许可

PiX-Agent 仅面向**已获明确书面授权的安全评估、离线靶场研究与红蓝队演练**使用。`pent` 模式以 `/auth` 为范围边界，`redt` 模式以 `/task` 任务书为边界。严禁用于未授权测试、拒绝服务或非法用途。项目采用 [MIT License](./LICENSE)。
