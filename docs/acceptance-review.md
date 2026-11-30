# 验收准备复核 (`docs/acceptance-review.md`)

- **材料日期**：2026-11-30
- **适用赛期**：待用户最终投递时核对目标月份/季度赛期截止时间与官方报名入口
- **项目与版本**：`MoonWire` `0.1.0`（模块名 `TZH-nh/moonwire`，默认分支 `main`）
- **目标账号与公开链接**：
  - GitHub 仓库：https://github.com/TZH-nh/moonwire （Owner：`TZH-nh`）
  - GitHub Release (`v0.1.0`)：https://github.com/TZH-nh/moonwire/releases/tag/v0.1.0
  - Mooncakes 公开包：https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0

## 1. 规则来源与标准边界说明
- **参考赛事与技能核查来源**：MoonBit Hackathon 2026 主页（https://moonbitlang.github.io/Hackathon2026/ ，2026-11-29 检索）及本地 `moonbit-hackathon-delivery` / `moonbit-monthly-contest` 核查清单（包含一页 Markdown 申报书 8 项要素与有效提交记录规范）。
- **技术自查与官方审核区分**：本报告确认本项目已完成全部**可核验的工程技术验收门槛与申报材料准备**；正式报名资格、当期截止时间核对及最终评审结论均属于赛事主办方。

## 2. 总体状态
- **初审/申报材料**：已准备就绪（见 [submission-proposal.md](../submission-proposal.md) 与 [project-proposal.md](../project-proposal.md)）
- **技术交付与公网发包**：**全部通过并已完成**（GitHub 公开仓库 + 三平台 CI 绿标 + `v0.1.0` Release + Mooncakes `0.1.0` 发布 + 四后端 Registry 独立消费通过）
- **官方报名与评审**：待用户核对拟参与的具体当期赛事入口后亲自提交报名表单并等待官方评审结果

## 3. 证据核对表

| 检查项 | 对应文件 / 命令 / 公开链接 | 实际结果 | 备注 |
|---|---|---|---|
| MoonBit 核心实现纯度 | `crypto/` `packet/` `replay/` `routing/` `config/` `protocol/` `pcap/` | 7 个核心库包 100% 纯 MoonBit、零 C FFI（共 19 个库源文件，5,162 SLOC） | 仅 `cmd/moonwire` 在 `native` 依赖 `moonbitlang/async` |
| 格式与严格静态检查 | `moon fmt --check` / `moon check --deny-warn` (`wasm-gc` & `native`) | 0 warnings, 0 errors | 本地与 CI 均通过 |
| 公开接口审阅 | `moon info` 生成各包 `pkg.generated.mbti` | 全部 8 个子包与根门面包 `.mbti` 已入库 | 共 9 个 `.mbti` 文件 |
| 多后端与 Release 测试 | `moon test --target wasm-gc/wasm/js/native` (debug & release) | 四后端均 **18 / 18 PASS**（17 库测试 + 1 README 文档测试） | 已分开统计库与消费者计数 |
| 外部独立密码与 UDP 对拍 | `node scripts/verify_with_openssl.mjs interop ...` | 与 OpenSSL 3.0.16 完成真实 Windows UDP 双向握手与 ICMP 互通 | `scripts/verify_with_openssl.mjs` |
| 真实内核样本离线验收 | `moonwire inspect-pcap` 对照 Wireshark Linux 内核抓包 | `wireguard-ping-tcp.pcap` (22/22) 与 `wireguard-psk.pcap` (4/4) 全量认证解密通过 | 仅在忽略目录本地核验，未再分发 GPL 样本 |
| GitHub Actions 公开 CI | https://github.com/TZH-nh/moonwire/actions/runs/46408857756 （SHA `3299e0e`） | `ubuntu-latest` / `macos-latest` / `windows-latest` 三平台全通过 | `v0.1.0` 与文档更新后终态 CI 均会再次核验 |
| 许可证与分发卫生 | [LICENSE](../LICENSE) (Apache-2.0)、[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)、`moon package --list` | 62 个公开分发文件，敏感信息扫描 `leaks: []` | `.moonignore` 排除 `submission-proposal.md` 与 `release-local/` |
| Mooncakes 发包与 Registry 独立消费 | https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0 ；`_build/consumer-checks/registry-0-1-0` | `moon add TZH-nh/moonwire@0.1.0` 后 `wasm-gc`/`wasm`/`js`/`native` 全部 **4 / 4 PASS** | 脱离本地源码覆盖目录直接从 Registry 消费 |

## 4. 本期新增贡献、边界与人工待办
- **本期真实新增贡献**：从零完成 `MoonWire` 全部密码原语、报文编解码、`Noise_IKpsk2` 握手与 Cookie 状态机、RFC 6479 防重放窗口、Cryptokey Routing 基数树、`wg-quick` 审计器、Libpcap/Keylog 解密器、Native UDP CLI、自动化测试及 OpenSSL 对拍工具（AI 辅助编写并经独立 oracle、Linux 内核抓包及公网 Registry 消费实测）。
- **明确不支持的能力**：不提供操作系统内核级虚拟网卡挂载（Windows `wintun.dll` / Linux `/dev/net/tun`），不执行 `wg-quick` Shell 脚本钩子。
- **剩余人工操作**：请由参赛者本人确认当期赛事报名入口、截止日期并提交个人报名资料。
