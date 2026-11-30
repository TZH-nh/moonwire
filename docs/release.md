# 构建与发布清单 (`docs/release.md`)

- **当前状态**：GitHub 仓库发布准备就绪（`https://github.com/TZH-nh/moonwire`）；Mooncakes 未授权暂不发布
- **模块名与版本**：`TZH-nh/moonwire` `@0.1.0`
- **工具链版本**：`moon 0.1.20261126` / `moonc v1.0.0-rc1+3c0520448` / `moonrun 0.1.20261126`
- **正式 GitHub 仓库**：https://github.com/TZH-nh/moonwire
- **正式 Mooncakes Namespace**：`TZH-nh/moonwire`（待用户另行授权 Mooncakes 发布时使用）
- **公开 CI 配置**：工作流已配置于 `.github/workflows/ci.yml`（覆盖 `ubuntu-latest` / `macos-latest` / `windows-latest`）。
- **Registry 远程安装状态**：待用户授权发布至 `mooncakes.io` 后执行远程确切版本独立安装验证。

## 本地包归档与独立消费者验证记录

1. **归档构建**：执行 `moon package` 生成 `_build/publish/TZH-nh-moonwire-0.1.0.zip`（包含 **62** 个公开分发文件）。
2. **分发边界核查**：
   - `.gitignore` 与 `.moonignore` 同步排除 `/release-local/`、`/_build/`、`/.mooncakes/`、`/.repos/`、`/.git/`、`/.github/` 等私有与构建目录；
   - `.moonignore` 额外排除申报草稿 `/submission-proposal.md`；
   - 已扫描全部跟踪文件与归档文件，不含本机用户名路径、个人邮箱、凭据令牌或 GPL 第三方抓包二进制。
3. **本地归档独立消费验证**：将包归档解压至独立隔离目录，并由外部消费者工程 `consumer/smoke` 在 `wasm-gc` 与 `js` 后端编译并执行完整 `Device` 握手与加解密测试通过。
