# 构建与发布清单 (`docs/release.md`)

- **当前状态**：GitHub 与 Mooncakes 均已正式发布（MoonWire `v0.1.0` / `TZH-nh/moonwire@0.1.0`）
- **模块名与版本**：`TZH-nh/moonwire` `@0.1.0`（Mooncakes checksum: `d70a460db1bcce15952d25ae819a6418e57ca67362a9ca062624da0e6c765cc9`）
- **包代码冻结提交 SHA**：`3299e0e4fc71c7b56bcfc383405078aa3a53599c`（对应 GitHub Tag/Release `v0.1.0` 与 Mooncakes `0.1.0` 归档源码）
- **工具链版本**：`moon 0.1.20261126` / `moonc v1.0.0-rc1+3c0520448` / `moonrun 0.1.20261126`
- **正式 GitHub 仓库**：https://github.com/TZH-nh/moonwire （默认分支：`main`）
- **GitHub Release (`v0.1.0`)**：https://github.com/TZH-nh/moonwire/releases/tag/v0.1.0
- **Mooncakes 包页面 (`0.1.0`)**：https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0
- **包代码冻结 SHA 公开 CI**：https://github.com/TZH-nh/moonwire/actions/runs/46408857756 （`ubuntu-latest` / `macos-latest` / `windows-latest` 全绿通过）

## 分发边界与包归档验证

1. **归档构建与清单**：`moon package --list` 打包生成 `_build/publish/TZH-nh-moonwire-0.1.0.zip`，包含 **62** 个公开分发文件。
2. **分发卫生核查**：
   - `.gitignore` 与 `.moonignore` 同步排除 `/release-local/`、`/_build/`、`/.mooncakes/`、`/.repos/`、`/.git/`、`/.github/` 等私有、本地工具链与构建目录；
   - `.moonignore` 额外排除参赛申报书 `/submission-proposal.md`；
   - 已对全部 Git 跟踪文件及归档文件执行敏感信息扫描（`leaks: []`），不含本机用户名路径、个人邮箱、凭据令牌或 GPL 第三方抓包二进制。
3. **本地 zip 归档消费验证**：解压 `_build/publish/TZH-nh-moonwire-0.1.0.zip` 至独立目录并在 `consumer/smoke` 中通过 `wasm-gc` 与 `js` 后端测试（`1 / 1 PASS`）。
4. **Mooncakes 公开 Registry 独立消费验证**：在未设置任何本地 `moon.work` 重定向的隔离目录 `_build/consumer-checks/registry-0-1-0` 中执行 `moon update && moon add TZH-nh/moonwire@0.1.0`，从公网下载包并验证 `X25519`+Base64、双端 `Device` `Noise_IKpsk2` 握手与 ICMP 加解密、`wg-quick` 审计及 PCAP 解密：
   - `moon check --deny-warn`: **PASS**
   - `moon test --target wasm-gc`: **4 / 4 PASS**
   - `moon test --target wasm`: **4 / 4 PASS**
   - `moon test --target js`: **4 / 4 PASS**
   - `moon test --target native`: **4 / 4 PASS**
