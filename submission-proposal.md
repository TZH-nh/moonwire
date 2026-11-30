# 项目申报书

## 1. 项目名称
**MoonWire**（MoonBit 模块：`TZH-nh/moonwire@0.1.0`；开源许可证：`Apache-2.0`；公开 GitHub ID：`TZH-nh`；材料日期：`2026-11-30`）

## 2. 项目简介
`MoonWire` 是纯 MoonBit 实现的用户态 **Sans-IO WireGuard 协议引擎、多节点配置静态审计器与离线 PCAP 抓包解密套件**。针对内核态 WireGuard 依赖 `root`/管理员权限与系统虚拟网卡驱动（`wg0` / `wintun.dll`）的痛点，本项目在零 C FFI 条件下完整实现标准 WireGuard 密码握手、Cookie 抗 DoS 挑战、RFC 6479 防重放窗口及 IPv4/IPv6 Cryptokey Routing，使任意 MoonBit 应用无需系统网卡特权即可构建标准 WireGuard 安全隧道与诊断工具。

## 3. 项目方向与通用性说明
- **项目方向**：基础网络协议与安全通信基础设施（通用协议核心库 + 用户态 CLI）。
- **通用性与生态查重**：7 个核心库包仅依赖 `moonbitlang/core`，在 `wasm-gc`、`wasm`、`js`、`native` 四大后端行为一致；Native CLI（`cmd/moonwire`）在普通用户权限下通过标准 UDP Socket 与外部 WireGuard 节点加密互通。截至 2026-11-30 检索 `mooncakes.io` 与 GitHub，尚未发现既有 MoonBit WireGuard 协议实现，补齐了 `Noise_IKpsk2` 专有状态机、防重放窗口、路由基数树与抓包解密生态缺口。

## 4. 预期使用场景
1. **无特权应用内嵌加密隧道**：容器或桌面应用在无法挂载内核 `wg0` 网卡时，输入业务 IPv4/IPv6 数据包并调用 `Device::route_and_encapsulate` 与 `receive_wire`，直接通过普通 UDP 数据报与远端标准 WireGuard 网关双向加密通信。
2. **多节点 `wg-quick` 拓扑静态审计**：运维工程师或 CI 流水线输入多对端 `wg0.conf` 配置，`moonwire check-config` 构建 IPv4/IPv6 路由树并输出 `AllowedIPs` 精确冲突、子网遮蔽、非规范主机位、自环公钥与无 Endpoint 不可达缺陷报告。
3. **离线抓包解剖与 Keylog 解密排障**：网络与安全人员提供 `.pcap` 抓包与可选 `wg.keylog_file` 密钥日志，`moonwire inspect-pcap` 离线验证握手 `mac1`、派生会话密钥，并输出内层 IPv4/IPv6（ICMP/TCP/UDP）明文解析摘要。

## 5. 拟实现的核心功能
- **已实现并验证（`v0.1.0`）**：
  - 纯 MoonBit 密码原语集（`crypto`）：`X25519`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`、`BLAKE2s`/`HKDF-BLAKE2s`、`SipHash-2-4`、常量时间比较及 Hex/Base64。
  - WireGuard 协议状态机（`packet`/`replay`/`protocol`）：Type 1–4 报文编解码、`Noise_IKpsk2` 双向握手（含 PSK）、`TAI64N` 时间戳、`Cookie Reply` 挑战、三槽位密钥确认与 120s/180s/Keepalive 定时器、RFC 6479 2048 包防重放窗口。
  - 路由与工具链（`routing`/`config`/`pcap`/`cmd/moonwire`）：IPv4/IPv6 最长前缀匹配基数树与入站源 IP 反欺骗、`wg-quick` 静态审计、Libpcap/Wireshark Keylog 解密及 Native UDP 互通 CLI。
- **后续扩展计划**：PCAPng 与外层 IPv6 抓包解析、按需独立扩展 OS TUN 适配包、持续适配 MoonBit 1.0 正式版工具链。
- **明确非目标**：不捆绑 `wintun.dll` / `/dev/net/tun` 内核虚拟网卡驱动，不执行 `wg-quick` 宿主 Shell 钩子命令。

## 6. 项目分类（原创 / 移植 / 参考已有开源项目）
**基于公开协议规范独立实现的纯 MoonBit 原创参考实现（非源码移植，设计层面参考已有开源实现）**。全部 MoonBit 源码与测试均为从零独立编写，AI 辅助完成了部分编码与交叉对拍脚本，作者对全部状态机逻辑、密码正确性及实测证据逐项核验并承担完整维护责任。

## 7. 参考项目名称、来源链接和许可证
本项目未复制任何第三方源代码；协议规范与架构参考来源如下：
- **WireGuard 白皮书 & 规范**（Jason A. Donenfeld）：https://www.wireguard.com/papers/wireguard.pdf ；**Noise Protocol Framework**：https://noiseprotocol.org/noise.html （Public Domain）及 IETF RFC 7693 / 7748 / 8439 / 6479；
- **Cloudflare `boringtun`**：https://github.com/cloudflare/boringtun （`BSD-3-Clause`，仅参考 Sans-IO 状态机与宿主 I/O 解耦架构）；
- **`WireGuard/wireguard-go`**：https://github.com/WireGuard/wireguard-go （`MIT`，仅参考握手边界行为与 `AllowedIPs` 路由语义）。

## 8. GitHub 仓库链接与交付验证
- **GitHub 仓库链接**：https://github.com/TZH-nh/moonwire （默认分支：`main`；Release：[`v0.1.0`](https://github.com/TZH-nh/moonwire/releases/tag/v0.1.0)；包含 **15** 次按真实研发里程碑演进的有效 commits，无空提交或凑数拆分）
- **Mooncakes 公开包**：https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0
- **核心验收摘要**：本地与三平台 GitHub Actions CI（`ubuntu-latest` / `macos-latest` / `windows-latest`）通过 `--deny-warn` 检查及四后端 `18 / 18 PASS`；`moon add TZH-nh/moonwire@0.1.0` 独立 Registry 消费者四后端 `4 / 4 PASS`；通过 OpenSSL 3.0.16 本地 UDP 跨进程双向互通及 Wireshark 官方 Linux 内核抓包 100% 离线认证解密核验。
