# MoonWire 立项调研与工程设计方案 (`project-proposal.md`)

- **项目名称**：`MoonWire`
- **模块标识（本地开发占位）**：`moonwire/moonwire`（正式发布前按目标 GitHub / Mooncakes 账号更新）
- **项目类型**：协议规范参考实现（100% 纯 MoonBit Sans-IO 核心 + Native 零特权 UDP 互通与离线抓包审计 CLI）
- **开源许可**：Apache-2.0（见 [LICENSE](./LICENSE) 与 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)）
- **调研核对日期**：2026-11-30

---

## 1. 用户任务、痛点与生态缺口

### 1.1 解决的真实问题
Linux 内核态 WireGuard 依赖 `root` / `CAP_NET_ADMIN` 权限与系统级虚拟网卡（`wg0`），无法在无特权容器、Windows 普通用户进程、嵌入式沙箱或浏览器 WASM 环境内直接嵌入使用。工业界在 Rust 与 Go 生态分别构建了 Cloudflare `boringtun` 与官方 `wireguard-go`（支撑 Tailscale `tsnet` 与 Cloudflare WARP）。

`MoonWire` 为 MoonBit 生态补齐这一基础设施：
1. **应用内嵌零特权加密隧道**：MoonBit 程序无需管理员权限或安装系统驱动（如 `wintun.dll`），即可在进程内完成标准 WireGuard 握手、防重放校验、密钥轮换与内层 IPv4/IPv6 报文加解密，通过普通 UDP Socket 与任意标准 WireGuard 节点通信；
2. **多节点配置与路由静态审计**：离线解析 `wg` / `wg-quick` 配置，通过 IPv4/IPv6 基数树静态检测多 Peer 间的 `AllowedIPs` 网段遮蔽、重复公钥、无效 CIDR 与保活配置缺陷；
3. **离线抓包解剖与解密排障**：直接解析 `.pcap` 中的 WireGuard 四类报文、校验已知静态公钥的 `mac1`，并支持加载 Wireshark WireGuard keylog 文件离线解密握手载荷与传输层内嵌的 IPv4/IPv6（ICMP/TCP/UDP）明文报文。

### 1.2 MoonBit 生态查重结论（截至 2026-11-30 公开索引）
在 `mooncakes.io` 与 `github.com` 检索 `wireguard`、`boringtun`、`wg-quick` 等关键词，已检索范围内未发现任何 MoonBit WireGuard 协议实现。社区虽已有通用 Noise 握手包（`ppyj663/noise`）及密码基础组件（`moonbitlang/x/crypto`、`moonbitstack/mooncrypt`），但均未覆盖 WireGuard 特有的 `Noise_IKpsk2` 固定序言混合、`mac1`/`mac2` 与 `XChaCha20-Poly1305` Cookie 抗 DoS 机制、`TAI64N` 单调防重放时间戳、RFC 6479 传输滑动窗口、Cryptokey Routing 基数树及 Wireshark keylog 抓包解密链路。

---

## 2. 模块架构与运行环境边界

| 包路径 | 目标后端 | 核心职责 |
|---|---|---|
| `moonwire/moonwire` (根包) | `native`, `wasm-gc`, `wasm`, `js` | 统一公开门面（Facade），导出常用类型与高层 API |
| `moonwire/moonwire/crypto` | 全后端 | 自包含纯 MoonBit 实现 `BLAKE2s`（含 Keyed/HMAC/HKDF）、`ChaCha20-Poly1305`、`XChaCha20-Poly1305`、`X25519`、`SipHash-2-4` 与 WireGuard Base64/Hex 密钥编码 |
| `moonwire/moonwire/packet` | 全后端 | WireGuard 4 类报文（Initiation 148B / Response 92B / CookieReply 64B / TransportData）安全编解码，及内层 IPv4/IPv6/ICMPv4/UDP 包头解析、构造与校验和计算 |
| `moonwire/moonwire/replay` | 全后端 | RFC 6479 滑动位图防重放窗口（容忍乱序、拒绝重复与过旧序号） |
| `moonwire/moonwire/routing` | 全后端 | IPv4（32-bit）/ IPv6（128-bit）最长前缀匹配基数树（Cryptokey Routing）、反向源地址校验与网段遮蔽冲突检测 |
| `moonwire/moonwire/config` | 全后端 | `wg` / `wg-quick` INI 配置解析、规范化导出与多节点拓扑静态审计 |
| `moonwire/moonwire/protocol` | 全后端 | `Noise_IKpsk2` 握手状态机、`TAI64N` 时间戳、`CookieGenerator`/`CookieValidator`、会话槽位（Current/Previous/Next）轮换定时器及多 Peer Sans-IO `Device`/`PeerTunnel` 引擎 |
| `moonwire/moonwire/pcap` | 全后端 | 标准 Libpcap 读写器、UDP/Ethernet/Linux SLL/Loopback 链路层剥离、Wireshark WireGuard keylog 解析与离线报文解密器 |
| `moonwire/moonwire/cmd/moonwire` | `native` | 命令行工具：`genkey`、`pubkey`、`check-config`、`inspect-pcap`、`demo-tunnel`（含 Windows `127.0.0.1` 真实 UDP 回路互通与 `.pcap`+`.keys` 导出） |

**明确排除边界**：
- 不绑定操作系统内核虚拟网卡（不包含 Windows `wintun.dll` 驱动调用或 Linux `/dev/net/tun` `ioctl` 封装），不宣称未在无 Linux 服务器条件下实测过的内核 TUN 挂载能力；
- 不自动执行 `wg-quick` 中的宿主 Shell 钩子（`PreUp`/`PostUp`/`PreDown`/`PostDown` 仅作为元数据解析与审计保留）。

---

## 3. 目标能力与独立验收矩阵

| 目标能力 | 上游 / 标准依据 | 本次实现范围与异常边界 | 独立验收方式 |
|---|---|---|---|
| 密码原语集 | RFC 7693 / RFC 7748 / RFC 8439 / XChaCha20 / SipHash | 完整算法、常数时间 `cswap`、X25519 全零共享密钥拒收、AEAD 篡改拒收 | IETF RFC 官方向量 + Python OpenSSL (`cryptography`) 交叉对拍 |
| 四类报文与内层 IP | WireGuard §5.4 / RFC 791 / RFC 8200 | 严格长度/保留位/填充规则，截断与非法版本包确定性报错 | 往返编码测试 + 畸形帧负向测试 + OpenSSL/Wireshark 抓包帧解析 |
| `Noise_IKpsk2` 握手与 Cookie | WireGuard §5.4.2–§5.4.7 | 双向握手、PSK 混合、`TAI64N` 回退拒收、`mac1`/`mac2` 验证、过载 Cookie Reply 挑战闭环 | 与独立 Python OpenSSL WireGuard 参考实现双向字节级对拍 + Wireshark 真实抓包校验 |
| 传输加密、防重放与轮换 | WireGuard §5.4.6 / §6、RFC 6479 | 16B MTU 对齐填充、防重放窗口、120s Rekey / 180s Reject / Keepalive 状态演进 | 乱序/重放攻击矩阵 + 确定性虚拟时钟全周期状态机验证 |
| Cryptokey Routing & 配置审计 | WireGuard §4、`wg(8)` | IPv4/IPv6 最长前缀查找、入站源 IP 反欺骗拒收、`wg-quick` 遮蔽/冲突诊断 | 复杂前缀重叠测试 + 源地址伪造拦截测试 + CLI 审计报告验证 |
| PCAP 离线解剖与 Keylog 解密 | Libpcap / Wireshark `wg.keys` | 支持 Ethernet / Null-Loopback / Raw IP / Linux SLL 封装的 WireGuard UDP 流识别与解密 | 解析解密 Wireshark 官方 Linux 内核实测抓包（置于忽略目录本地核验）及 OpenSSL 生成抓包 |
| Windows 本机 UDP 真实互通 | `moonbitlang/async` UDP | 本机双 Peer 真实 UDP Socket 握手、Cookie 挑战、ICMP Echo 往返及抓包导出 | Windows `native` 实测通过 + OpenSSL 独立脚本双向 UDP 实测核验 |

---

## 4. 实施里程碑

1. **阶段 1**：工程骨架、许可声明与立项方案初始化；
2. **阶段 2**：`crypto` 纯 MoonBit 密码学原语实现与 RFC 官方测试向量验证；
3. **阶段 3**：MVP 纵向闭环——`packet` 报文编解码 + `Noise_IKpsk2` 双向握手与首包传输加解密；
4. **阶段 4**：`replay` RFC 6479 防重放窗口、`Cookie Reply` 抗 DoS 挑战与会话定时器轮换；
5. **阶段 5**：`routing` IPv4/IPv6 基数树、多 Peer Sans-IO `Device` 引擎与 `config` 配置静态审计；
6. **阶段 6**：`pcap` 离线解密分析器、`cmd/moonwire` CLI、Windows 真实 UDP 互通与外部独立对照验证（OpenSSL 对拍 + Wireshark 真实内核抓包核验）；
7. **阶段 7**：多后端检查（`native` / `wasm-gc` / `wasm` / `js`）、`.mbti` 接口审阅、包归档卫生核查与 `docs/test-evidence/` 整理。
