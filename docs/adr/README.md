# 架构决策记录（ADR）

这些 ADR 记录 PiX-Agent 的核心架构决策。下方状态列已按当前 **`v5.1.0`** 源码核对更新；各 ADR 正文保留其初版决策背景，便于追溯演进脉络。

| ADR | `v5.1.0` 实现状态 |
| --- | --- |
| [0001 主从会话隔离派发](0001-planner-worker-session-spawning.md) | 已实现：`swarm-runtime.ts` + `tools/swarm-tools.ts`（`spawn_worker` / `dispatch_workers`） |
| [0002 SDK 内存级子会话](0002-in-process-subsession-runtime.md) | 已实现：基于 `@earendil-works/pi-coding-agent` 1.5 `createAgentSession` 与 `worker-context.ts` |
| [0003 双档模型调度](0003-dual-tier-model-scheduling-and-escalation.md) | 已实现：`model-tiering.ts` + `escalation.ts` 接入 `swarm-runtime.ts`（`bypassing` 触发升档） |
| [0004 自适应并发池](0004-adaptive-throttled-worker-pool.md) | 已实现：`worker-pool.ts` + `throttler.ts` 动态读取窗口与等待预算 |
| [0005 Worker 四态终结契约](0005-worker-state-driven-termination-contract.md) | 已实现：`termination.ts` + `worker_submit` 工具接线 |
| [0006 证据脱敏闸门](0006-deterministic-evidence-hygiene-gate.md) | 已实现：`redaction.ts` + `pii-masker.ts` + `public_ci` 默认 Profile（`runtime-config.ts`） |
| [0007 事实迁移](0007-in-context-fact-learning-over-pattern-engine.md) | 已实现：`state.ts` 4D 超图 + `asset-store.ts` 跨会话资产继承（`inherit_assets`） |
| [0008 完全匹配去重](0008-exact-match-endpoint-deduplication.md) | 已实现：`normalizeEndpointUrl` 规范化与 `state.ts` 去重 |
| [0009 账号防锁定门禁](0009-account-lockout-policy-probing-and-safety-buffer.md) | 已强化：`ad-safety.ts` 统一覆盖 Shell 与 `cli_exec` 记账防绕过；真实域控策略探测仍需按现场条件配合 |
| [0010 授权隧道与清账](0010-taskbook-authorized-ephemeral-tunneling-and-cleanup.md) | 已强化：`tunnel-gate.ts` + `guard.ts` 统一拦截、`cleanup-watchdog.ts` 跨平台进程树清理（含 POSIX zombie 检测） |
| [0011 混合报告流水线](0011-hybrid-reporting-pipeline-and-ground-truth-isolation.md) | 已接线：`report.ts` 调用 `report-engine.ts` + `executive-summary.ts`（输出仍需人工复核） |
| [0012 只读遥测看板](0012-unidirectional-passive-telemetry-dashboard.md) | 已实现：`scripts/matrix-server.mjs`（`:30142`，`GET`/`HEAD`/`OPTIONS`，含 `/api/artifact`、`/api/traces`、`/api/plan`、`/api/endpoint`） |

参见[文档总索引](../README.md)、[机制白皮书](../matrix-architecture.md)与[领域术语](../../CONTEXT.md)。
