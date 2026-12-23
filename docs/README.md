# PiX-Agent 文档索引

本目录汇聚 PiX-Agent 的架构设计、运行边界与演进决策记录。当前代码基线为 **`v5.1.0`**。

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [`../README.md`](../README.md) · [`../README.en.md`](../README.en.md) | 项目总览、v5.1.0 能力清单、11 命令、35 工具与 38 工具卡说明 |
| [`../CONTEXT.md`](../CONTEXT.md) | 核心领域术语表（Planner / Worker / TaskEnvelope / EndpointLedger 等） |
| [`./adr/README.md`](./adr/README.md) | 12 份架构决策记录（ADR-0001 至 ADR-0012）及 v5.1.0 实现状态 |
| [`./matrix-architecture.md`](./matrix-architecture.md) | 接口状态机、闭环门禁与只读 Live Matrix（`:30142`）架构 |
| [`./v3-architecture-whitepaper.md`](./v3-architecture-whitepaper.md) | V3 阶段历史边界快照（记录当时未接线原语，多项已在 v5.0–v5.1 落地） |
| [`../extension/README.md`](../extension/README.md) | 扩展层模块化目录说明（`hooks/`、`commands/`、`tools/` 及核心运行时） |
| [`../CHANGELOG.md`](../CHANGELOG.md) | 版本演进日志 |
| [`../SECURITY.md`](../SECURITY.md) | 安全策略、授权红线与问题反馈 |
| [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | 38 张工具卡对应的上游项目与许可证汇总 |

## v5.1.0 运行时架构总览

```mermaid
flowchart TD
    Host["Pi Host (TUI / pi-web :30141 / Electron app)"] --> Hooks["extension/hooks/<br/>session.ts · tool-pipeline.ts"]
    Hooks --> Security["安全与脱敏<br/>guard.ts · ad-safety.ts · tunnel-gate.ts · redaction.ts · pii-masker.ts"]
    Hooks --> Tools["35 个注册工具 (15 个 deferred)<br/>exec / endpoint / graph / intel / recon-pivot / swarm / cred-scope"]
    Tools --> Exec["RunLease 异步与 CLI 网关<br/>execution-manager.ts · cli-runner.ts · toolbox.ts"]
    Tools --> Swarm["Pi-Swarm 隔离运行时<br/>swarm-runtime.ts · worker-context.ts · worker-pool.ts · throttler.ts"]
    Tools --> Store["双层状态与证据存储<br/>state.ts · asset-store.ts · trace-store.ts · plan-store.ts · artifacts.ts"]
    Store --> Matrix["scripts/matrix-server.mjs (:30142)<br/>只读 SSE / API (GET/HEAD/OPTIONS)"]
    Store --> Report["report-engine.ts · executive-summary.ts · exporter.ts"]
```
