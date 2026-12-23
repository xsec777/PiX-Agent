# Contributing Guide

欢迎贡献安全护栏加固、离线回归测试、工具卡校正与文档改进。

## 开发与验证流程

```bash
npm --prefix extension ci --ignore-scripts --no-fund --no-audit
node extension/node_modules/typescript/bin/tsc -p extension/tsconfig.json
node --experimental-strip-types acceptance/matrix.test.ts
node scripts/pix-doctor.mjs
```

## 贡献规范

1. **零真实目标与密钥**：所有测试夹具与文档示例仅允许使用 RFC 2606/5737 域名/IP 及合成占位凭据。
2. **保持离线测试可复现**：新增测试不得依赖外网、`process.cwd()` 特定路径或个人本地目录。
3. **文档与实现同步**：增删工具、命令、工具卡或测试套件时，同步更新 `README.md`、`README.en.md`、`extension/README.md` 与 `CHANGELOG.md`。
4. **第三方工具许可**：若涉及 `extension/toolbox-data.ts` 工具变更，同步核对 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)。
