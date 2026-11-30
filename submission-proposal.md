# MoonWire 项目申报书

- **项目名称**：MoonWire (`TZH-nh/moonwire`)
- **版本与许可**：`0.1.0` / `Apache-2.0`
- **公开 GitHub ID**：`TZH-nh`
- **参赛仓库链接**：https://github.com/TZH-nh/moonwire （默认分支：`main`；Release：[`v0.1.0`](https://github.com/TZH-nh/moonwire/releases/tag/v0.1.0)）
- **Mooncakes 包页面**：https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0
- **材料日期**：2026-11-30

## 1. 项目简介
`MoonWire` 是纯 MoonBit 实现的用户态 **Sans-IO WireGuard 协议引擎、多节点配置静态审计器与离线 PCAP 抓包解密套件**。针对内核态 WireGuard 依赖管理员特权与系统虚拟网卡（`wg0` / `wintun.dll`）的痛点，本项目在零 C FFI 条件下完整实现标准 WireGuard 密码握手、抗 DoS Cookie 挑战、防重放滑动窗口与 Cryptokey Routing，让任意 MoonBit 应用在用户态即可构建加密隧道与排障工具。

## 2. 方向、通用性与生态查重
- **方向与通用性**：基础网络协议与安全通信基础设施。7 个核心库包仅依赖 `moonbitlang/core`，在 `wasm-gc`、`wasm`、`js`、`native` 四后端行为一致；Native CLI (`cmd/moonwire`) 在普通用户权限下即可通过标准 UDP Socket 与外部 WireGuard 对端加密互通。
- **生态查重与新增**：截至 2026-11-30 检索 `mooncakes.io` 与 GitHub，尚未发现面向 `wireguard`、`boringtun` 或 `wg-quick` 的 MoonBit 协议实现。社区已有通用组件（如 `ppyj663/noise`、`moonbitlang/x/crypto`、`moonbitstack/mooncrypt`）未覆盖 WireGuard 专有的 `Noise_IKpsk2` 固定序言混合、`TAI64N` 防重放、`mac1`/`mac2` 与 `XChaCha20-Poly1305` Cookie 挑战、RFC 6479 滑动窗口、IPv4/IPv6 基数路由树及 Wireshark keylog 抓包解密链路。

## 3. 三个完整预期使用场景
1. **无特权应用内嵌安全接入**：容器、桌面或嵌入式应用在无 `root`/管理员权限、无法挂载系统虚拟网卡时，直接调用 `Device::route_and_encapsulate` 与 `receive_wire`，将内层 IPv4/IPv6 报文封装进普通 UDP 数据报，与标准 WireGuard 节点双向加密通信。
2. **多节点 `wg-quick` 拓扑与路由静态审计**：运维工程师或 CI 输入多节点 `wg0.conf`，`moonwire check-config` 解析密钥与 CIDR 路由树，输出精确路由冲突、子网遮蔽、非规范主机位、自环公钥与无 Endpoint 不可达等缺陷报告。
3. **离线抓包解剖与 Wireshark Keylog 解密排障**：安全与网络人员提供 `.pcap` 抓包文件与可选 `wg.keylog_file` 密钥日志，`moonwire inspect-pcap` 离线验证握手 `mac1`、派生会话密钥，并还原内层 IPv4/IPv6（ICMP/TCP/UDP）明文摘要。

## 4. 核心功能、演进计划与明确边界
- **已实现并交付（`v0.1.0`）**：
  - **密码原语**（`crypto`）：`X25519`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`、`BLAKE2s` / `HKDF-BLAKE2s`、`SipHash-2-4`、常量时间比较、Hex/WireGuard Base64。
  - **WireGuard 状态机**（`packet` / `replay` / `protocol`）：Type 1–4 报文编解码、`Noise_IKpsk2` 双向握手（含 PSK）、`TAI64N` 时间戳、`Cookie Reply` 挑战、三槽位密钥轮换与 120s/180s/Keepalive 定时器、RFC 6479 2048 包防重放窗口。
  - **路由与工具链**（`routing` / `config` / `pcap` / `cmd/moonwire`）：IPv4/IPv6 LPM 基数树与入站源 IP 反欺骗、`wg-quick` 审计、Libpcap/Keylog 解密及 `genkey`/`pubkey`/`check-config`/`inspect-pcap`/`udp-demo`/`udp-client` CLI。
- **后续维护计划**：扩展 PCAPng 与外层 IPv6 抓包解剖、按需提供独立 OS TUN 适配包、持续跟进 MoonBit 1.0 正式版工具链兼容。
- **明确排除边界**：本项目核心定位为用户态 Sans-IO 引擎，不捆绑 `wintun.dll` / `/dev/net/tun` 内核驱动，也不执行 `wg-quick` Shell 钩子命令。

## 5. 项目分类、参考来源与许可证
- **分类**：基于公开协议规范独立编写的纯 MoonBit 原创参考实现（Apache-2.0 开源）。
- **规范与参考出处**：依据 WireGuard 白皮书（Jason A. Donenfeld）、Noise Protocol Framework（Public Domain）及 RFC 7693 / 7748 / 8439 / 6479 实现；Sans-IO 分层架构参考 Cloudflare [`boringtun`](https://github.com/cloudflare/boringtun)（BSD-3-Clause）与 [`WireGuard/wireguard-go`](https://github.com/WireGuard/wireguard-go)（MIT），未复制任何第三方源码，详见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。

## 6. 工具链、验证证据与真实开发声明
- **工具链与测试**：基于 `moon 0.1.20261126` / `moonc v1.0.0-rc1+3c0520448`。源码库（19 个实现文件 / `5,162` SLOC，含 17 项库单测与 1 项文档测试）在 `wasm-gc`、`wasm`、`js`、`native` 均 **18 / 18 PASS**（`--deny-warn` 零警告）；`v0.1.0` 包冻结提交（`3299e0e`）与 `main` 分支均通过 GitHub Actions `ubuntu-latest` / `macos-latest` / `windows-latest` 三平台 CI（Run [`46408857756`](https://github.com/TZH-nh/moonwire/actions/runs/46408857756)）。
- **独立发布包与外部对拍**：在无本地源覆盖的隔离工程中执行 `moon add TZH-nh/moonwire@0.1.0`，上述四后端全部 **4 / 4 PASS**；通过 Node.js OpenSSL 3.0.16（`scripts/verify_with_openssl.mjs`）完成跨进程真实 UDP 握手与 ICMP 互通，并离线全量解密 Wireshark 官方 Linux 内核 WireGuard 实测抓包。
- **开发与 AI 披露**：`main` 分支按真实开发阶段持续提交；开发过程使用 AI 辅助编码与对拍脚本生成，所有协议状态机、规范向量、OpenSSL 互通及发布包消费测试均经人工核验与逐项复现，作者对代码与证据真实性承担全部责任。

## 7. 三分钟复现演示与材料入口
```powershell
moon run cmd/moonwire --target native -- check-config fixtures/sample-audit-issues.conf
moon run cmd/moonwire --target native -- inspect-pcap fixtures/openssl-wg-session.pcap --keylog fixtures/openssl-wg-session.keys
moon build --target native cmd/moonwire && node scripts/verify_with_openssl.mjs interop _build/native/debug/build/cmd/moonwire/moonwire.exe
```
- **核心核对材料**：[README.md](./README.md)、[docs/test-evidence/verification-report.md](./docs/test-evidence/verification-report.md)、[docs/acceptance-review.md](./docs/acceptance-review.md)、[docs/release.md](./docs/release.md)、[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
