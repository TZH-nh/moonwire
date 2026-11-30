# MoonWire 项目申报书

- **项目名称**：MoonWire
- **版本**：0.1.0
- **公开 GitHub ID**：`TZH-nh`
- **GitHub 仓库链接**：https://github.com/TZH-nh/moonwire （默认分支：`main`；Release：`v0.1.0`）
- **Mooncakes 包页面**：https://mooncakes.io/docs/TZH-nh/moonwire@0.1.0
- **材料日期**：2026-11-30

## 1. 项目简介
`MoonWire` 是纯 MoonBit 实现的用户态 **Sans-IO WireGuard 协议引擎、多节点配置静态审计器与离线 PCAP 抓包解密套件**。它在零 C FFI 条件下完整实现了 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 握手、Cookie 抗 DoS 挑战、RFC 6479 防重放滑动窗口、会话自动轮换及 IPv4/IPv6 Cryptokey Routing，使任意 MoonBit 应用无需管理员特权或内核网卡即可完成标准 WireGuard 加密通信与协议排障。

## 2. 项目方向与通用性
- **方向**：基础网络协议与安全通信基础设施（通用库 + CLI 工具）。
- **通用性**：核心协议库（`crypto`、`packet`、`replay`、`routing`、`config`、`protocol`、`pcap`）仅依赖 `moonbitlang/core`，在 `wasm-gc`、`wasm`、`js`、`native` 四大后端行为一致；Native CLI 支持在普通用户权限下直接通过标准 UDP Socket 与外部 WireGuard 实现跨进程加密互通。

## 3. 三个完整使用场景
1. **无特权应用内嵌安全接入**：容器、桌面端或跨平台客户端在不具备 `root`/管理员权限、无法创建系统级 `wg0` 虚拟网卡的环境中，直接调用 `MoonWire` 的 `Device::route_and_encapsulate` 与 `receive_wire`，将业务 IPv4/IPv6 报文封装进普通 UDP 数据报与远端标准 WireGuard 网关双向加密通信。
2. **多节点 `wg-quick` 拓扑与路由静态合规审计**：运维与 CI 流水线输入生产网 `wg0.conf` 配置文件，`moonwire check-config` 解析密钥与 CIDR 路由树，自动检出跨节点 `AllowedIPs` 精确冲突、子网遮蔽、非规范主机位、自环公钥与不可达节点配置错误。
3. **离线抓包解剖与 Wireshark Keylog 解密排障**：安全与网络工程师提供 `.pcap` 抓包文件及可选的 Wireshark `wg.keylog_file` 密钥日志，`moonwire inspect-pcap` 离线验证握手 `mac1`、派生会话密钥，并将加密的 `TransportData` 还原为内层 IPv4/IPv6（ICMP/TCP/UDP）明文摘要。

## 4. 核心功能与交付范围
- **已完整实现并验证**：
  - 固定密码原语集：`X25519`、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`、`BLAKE2s` / `HKDF-BLAKE2s`、`SipHash-2-4` 及常量时间比较；
  - 协议状态机：四类 WireGuard 报文编解码、`Noise_IKpsk2` 双向握手（含 PSK）、`TAI64N` 防重放时间戳、`Cookie Reply` 抗 DoS 挑战、三槽位密钥确认与 120s/180s 轮换定时器、RFC 6479 2048 包防重放窗口；
  - 路由与工具链：IPv4/IPv6 最长前缀匹配基数树、入站反向源 IP 防欺骗校验、`wg-quick` 静态审计器、Libpcap + Wireshark Keylog 解密器及 Native UDP 互通 CLI。
- **明确排除边界（非目标）**：不捆绑操作系统内核虚拟网卡驱动（Windows `wintun.dll` 或 Linux `/dev/net/tun`），不执行 `wg-quick` 中的宿主 Shell 钩子命令。

## 5. 项目分类、参考来源与许可证
- **分类**：公开协议规范的纯 MoonBit 参考实现（本项目以 Apache-2.0 开源）。
- **标准与架构参考**：依据 Jason A. Donenfeld《WireGuard: Next Generation Kernel Network Tunnel》白皮书、Noise Protocol Framework（Public Domain）及 RFC 7693 / 7748 / 8439 / 6479 规范独立实现；Sans-IO 状态切分思想参考 Cloudflare `boringtun`（BSD-3-Clause）与 `WireGuard/wireguard-go`（MIT），未复制第三方源码，详见 `THIRD_PARTY_NOTICES.md`。

## 6. 验证证据与真实开发说明
- **多后端、CI 与独立对照验证**：本地及 GitHub Actions（`ubuntu-latest` / `macos-latest` / `windows-latest`）四后端测试与 `--deny-warn` 全通过；`moon add TZH-nh/moonwire@0.1.0` 独立 Registry 消费者四后端通过；经 Node.js OpenSSL 3.0.16 跨进程 UDP 互通及 Wireshark Linux 内核 WireGuard 抓包 100% 离线解密核验。
- **开发与维护声明**：仓库持续按真实功能演进提交（详见 `main` 分支记录）；开发过程中使用 AI 辅助编码与测试对拍，所有协议状态机、密码实现、边界限制与测试证据均经逐项核实并可复现。
