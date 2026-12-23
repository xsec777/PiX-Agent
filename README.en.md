# PiX-Agent

<div align="center">

**Hypothesis-Driven Autonomous Security Testing Agent Distribution for the Pi Framework**

[![CI](https://github.com/xsec777/PiX-Agent/actions/workflows/ci.yml/badge.svg)](https://github.com/xsec777/PiX-Agent/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-v5.1.0-10B981?style=flat-square)](./CHANGELOG.md)
[![pi](https://img.shields.io/badge/pi-1.5.0-2563EB?style=flat-square)](./extension/package.json)
[![Offline Suites](https://img.shields.io/badge/Offline%20Suites-31-22C55E?style=flat-square)](./.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)](./LICENSE)

**[中文](./README.md) · [English](./README.en.md)**

</div>

PiX-Agent extends [`@earendil-works/pi-coding-agent`](https://www.npmjs.com/package/@earendil-works/pi-coding-agent) **without modifying upstream source code**, turning disciplined security-assessment workflows into runtime guardrails, state machines, and structured tooling.

<img src="assets/architecture.svg" alt="PiX-Agent v5.1.0 System Architecture" width="100%">

## What's Included in `v5.1.0`

- **Unified Guardrails & Safety Gates**: Consistent Shell and structured `cli_exec` guardrails (`guard.ts`), `ADSafetyGate` lockout accounting (`ad-safety.ts`), `TaskEnvelope` hostname/IP boundary checks, and redaction-first default profile `public_ci` (`runtime-config.ts`).
- **Pi-Swarm Runtime & RunLease Async Execution**: In-process isolated Worker subsessions (`swarm-runtime.ts`), dynamic `AdaptiveThrottler` windowing, `bg_exec` / `exec_wait` / `exec_kill` background management (`execution-manager.ts`), and cross-platform process-tree cleanup (`cleanup-watchdog.ts`).
- **Differential Verification & Dual-Layer Storage**: Baseline-aware noise normalization (`verifier.ts`), file-locked workspace asset storage (`asset-store.ts`), trace/DAG planning (`trace-store.ts`, `plan-store.ts`), and deferred loading for **15** of **35** registered tools (`tool-search-helper.ts`).
- **Tooling Catalog & Read-Only Telemetry**: **38** CLI tool cards (**37** `tested: true`, **1** `ssh-tunnel` untested), **11** slash commands, read-only Live Matrix SSE dashboard (`:30142`, `GET`/`HEAD`/`OPTIONS`), and hybrid reporting pipeline (`report-engine.ts`, `executive-summary.ts`).

## Verify Locally

```bash
npm --prefix extension ci --ignore-scripts --no-fund --no-audit
node extension/node_modules/typescript/bin/tsc -p extension/tsconfig.json
node --experimental-strip-types acceptance/matrix.test.ts
node scripts/pix-doctor.mjs
```

See [`README.md`](./README.md), [`docs/README.md`](./docs/README.md), [`SECURITY.md`](./SECURITY.md), [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md), and [`CHANGELOG.md`](./CHANGELOG.md).

## License & Legal

Intended strictly for **authorized security assessments and isolated lab environments**. Released under the [MIT License](./LICENSE).
