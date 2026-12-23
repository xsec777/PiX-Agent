# PiX 扩展层 (`extension/`)

PiX 核心扩展层（部署至 `~/.pi/agent/extensions/pix/`），`v5.1.0` 已按职责完成模块化拆分（**58** 个 `.ts` 文件）。

## 目录分层

- `index.ts` — 扩展总装入口：挂载生命周期钩子、斜杠命令与 7 组工具模块
- `hooks/`
  - `session.ts` — 会话启动恢复、状态继承、`workspaceCwd` 传递与快照防碰撞
  - `tool-pipeline.ts` — 工具前后置管线：统一安全门禁、代理路由注入、证据归档、镜像同步与传感器
- `commands/`
  - `pix-commands.ts` — 11 个斜杠命令（`/mode`、`/auth`、`/task`、`/pix`、`/toolbox`、`/facts`、`/matrix`、`/ledger`、`/swarm`、`/report`、`/cleanup`）
- `tools/`（共 35 个注册工具，含 `toolbox.ts` 注册的 `toolbox` 与 15 个 `exposure: "deferred"` 工具）
  - `exec-tools.ts` — `cli_exec`、`bg_exec`、`exec_status`、`exec_wait`、`exec_kill`、`exec_list`
  - `endpoint-tools.ts` — `record_endpoint`、`update_endpoint`、`export_facts`、`get_artifact`、`verify_finding`、`mutate_payload`、`retest_finding`、`import_api_recon`
  - `graph-tools.ts` — `record_fact`、`record_capability`、`record_failure`、`get_state`、`get_task`、`export_map`、`update_node`
  - `intel-tools.ts` — `get_endpoint_detail`、`inherit_assets`、`search_traces`、`manage_plan`
  - `recon-pivot-tools.ts` — `record_host`、`record_pivot`、`record_cred`、`consult_tactics`、`pivot_exec`（并调用 `toolbox.ts` 注册 `toolbox`）
  - `swarm-tools.ts` — `spawn_worker`、`dispatch_workers`、`worker_submit`
  - `cred-scope-tools.ts` — `analyze_credential_target`

## 关键运行时模块

- **安全与边界**：`guard.ts`（统一 Shell/CLI 护栏）、`ad-safety.ts`（防锁号记账）、`tunnel-gate.ts`、`redaction.ts`、`pii-masker.ts`、`runtime-config.ts`（`public_ci` / `operator` Profile）
- **状态与存储**：`state.ts`、`asset-store.ts`（文件互斥锁与 `.pix/evidence/`）、`trace-store.ts`、`plan-store.ts`、`artifacts.ts`
- **执行与 Swarm**：`cli-runner.ts`、`execution-manager.ts`、`cleanup-watchdog.ts`、`swarm-runtime.ts`、`worker-context.ts`、`worker-pool.ts`、`throttler.ts`、`model-tiering.ts`、`escalation.ts`、`termination.ts`、`watchdog.ts`、`worker-result.ts`
- **验证与报告**：`verifier.ts`、`mutator.ts`、`sniffer.ts`、`sensor.ts`、`pacing.ts`、`pivot-router.ts`、`tactical-loader.ts`、`tool-search-helper.ts`、`gate.ts`、`report.ts`、`report-engine.ts`、`executive-summary.ts`、`exporter.ts`、`live-matrix.ts`、`matrix-view.ts`、`mermaid.ts`、`mirror.ts`
- **工具注册表**：`toolbox.ts`、`toolbox-data.ts`（38 张卡：37 已实测 + `ssh-tunnel` 未实测）

> 注：早期 `v1.x` 的「读卡硬门禁」已于 `v2.0.0` 废止（当前 `gate.ts` 负责结案与超时注入等相关检查，历史 `checkCardGate` 保留导出但不再拦截工具调用）。

安装/同步：在仓库根目录运行 `node scripts/install.mjs`。项目总览见 [`../README.md`](../README.md)。
