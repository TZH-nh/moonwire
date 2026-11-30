# 验收准备复核 (`docs/acceptance-review.md`)

- **材料日期**：2026-11-30
- **适用赛期**：待按用户拟投递的具体月度/季度赛期核对（本地未预设绑定特定月份报名表单）
- **项目与版本**：`MoonWire` `0.1.0`（本地占位模块名 `moonwire/moonwire`，默认分支 `main`）
- **目标账号**：GitHub 账号与 Mooncakes namespace 均 `<待用户指定>`（遵循本机约定，不沿用任何历史账号）

## 1. 规则来源与标准边界说明
- **参考赛事公开信息**：MoonBit Hackathon 2026 主页（https://moonbitlang.github.io/Hackathon2026/ ，2026-11-29 检索），通用要求包含公开仓库持续有效开发、MoonBit 为主实现、清晰 README、可运行示例、必要自动化测试及开源许可合规。
- **质量自查与官方规则区分**：下表中的跨四后端矩阵、OpenSSL 跨进程对拍、Linux 内核抓包解密与归档独立消费属于本项目工程质量控制标准，不替代当期赛事官方最终评审结论。

## 2. 总体状态
- **初审/申报材料**：本地可编辑草稿已准备（见 [project-proposal.md](../project-proposal.md) 与 [submission-proposal.md](../submission-proposal.md)）
- **本地技术交付**：已完成并独立验证通过
- **远端发布与赛事报名**：未执行（待用户提供目标仓库、账号及明确上传/报名授权）

## 3. 证据核对表

| 检查项 | 对应文件 / 命令 | 实际结果 | 未完成 / 待外部执行项 |
|---|---|---|---|
| MoonBit 核心实现纯度 | `crypto/` `packet/` `replay/` `routing/` `config/` `protocol/` `pcap/` | 7 个核心库包 100% 纯 MoonBit、零 C FFI | 无 |
| 格式与严格静态检查 | `moon fmt` / `moon check --deny-warn` (`wasm-gc` & `native`) | 0 warnings, 0 errors | 远端公开 CI 待推送后运行 |
| 公开接口审阅 | `moon info` 生成各包 `pkg.generated.mbti` | 全部子包与根门面包 `.mbti` 已生成并入库 | 无 |
| 多后端与 Release 测试 | `moon test --target wasm-gc/wasm/js/native` (debug & release) | 四后端均 **18 / 18 PASS** | 无 |
| 外部独立密码与 UDP 对拍 | `node scripts/verify_with_openssl.mjs interop ...` | 与 OpenSSL 3.0.16 完成真实 Windows UDP 双向握手与 ICMP 互通 | 无 |
| 真实内核样本离线验收 | `moonwire inspect-pcap` 对照 Wireshark Linux 内核抓包 | `wireguard-ping-tcp.pcap` (22/22) 与 `wireguard-psk.pcap` (4/4) 全量认证解密通过 | 无 |
| 许可证与分发卫生 | `LICENSE` (Apache-2.0)、`THIRD_PARTY_NOTICES.md`、`moon package --list` | 无 GPL 样本混入归档，无本机路径或凭据泄漏 | 正式 `repository` 字段待发布前填入 |
| 实际归档独立消费 | 解压 `moonwire-moonwire-0.1.0.zip` 由外部工程编译测试 | 独立消费者 `wasm-gc` / `js` 测试通过 | Registry 远程版本安装待发包后执行 |

## 4. 本期新增贡献与边界限制
- **本期真实新增贡献**：从零完成 `MoonWire` 全部密码原语、报文编解码、`Noise_IKpsk2` 握手与 Cookie 状态机、RFC 6479 防重放窗口、Cryptokey Routing 基数树、`wg-quick` 审计器、Libpcap/Keylog 解密器、Native UDP CLI、自动化测试及 OpenSSL 对拍工具（AI 辅助编写并经完整独立 oracle 实测验证）。
- **明确不支持的能力**：不提供操作系统内核级虚拟网卡挂载（Windows `wintun.dll` / Linux `/dev/net/tun`），不执行 `wg-quick` Shell 脚本钩子。
