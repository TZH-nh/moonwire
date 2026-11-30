# 本地构建与待发布清单 (`docs/release.md`)

- **当前状态**：本地交付完成 / 待指定账号发布（Local Ready — Pending Publish Authorization）
- **本地模块名与版本**：`moonwire/moonwire` `@0.1.0`
- **工具链版本**：`moon 0.1.20261126` / `moonc v1.0.0-rc1+3c0520448` / `moonrun 0.1.20261126`
- **正式 GitHub 仓库**：`<待指定 owner/repo>`
- **正式 Mooncakes Namespace**：`<待指定 namespace/moonwire>`
- **公开 CI 状态**：工作流已配置于 `.github/workflows/ci.yml`（覆盖 `ubuntu-latest` / `macos-latest` / `windows-latest`），待推送至公开 GitHub 仓库后运行核实。
- **Registry 远程安装状态**：待用户授权发布至 `mooncakes.io` 后执行远程确切版本独立安装验证。

## 本地包归档与独立消费者验证记录

1. **归档构建**：执行 `moon package` 生成 `_build/publish/moonwire-moonwire-0.1.0.zip`（解压核对实际包含 **62** 个公开分发文件）。
2. **分发边界核查**：
   - `.gitignore` 与 `.moonignore` 同步排除 `/release-local/`、`/_build/`、`/.mooncakes/`、`/.repos/`、`/.git/`、`/.github/` 等私有与构建目录；
   - `.moonignore` 额外排除申报草稿 `/submission-proposal.md`；
   - 已扫描全部跟踪文件与归档文件，不含本机用户名路径、个人邮箱、凭据令牌或 GPL 第三方抓包二进制。
3. **本地归档独立消费验证**：将 `moonwire-moonwire-0.1.0.zip` 解压至独立隔离目录，并由外部消费者工程 `consumer/smoke` 在 `wasm-gc` 与 `js` 后端编译并执行完整 `Device` 握手与加解密测试通过。
