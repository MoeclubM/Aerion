# 协议实现检查

本轮检查覆盖协议入口、认证、TCP 转发、UDP 分片、连接生命周期及配置拒绝行为。自测互通可以发现内部回归，但不能替代与各协议官方实现的互通验证；CI 使用固定版本的 Sudoku 官方 Go 对端、Xray v26.11.9、AnyTLS-Go v0.0.13 和 Mieru v3.40.0 验证对应路径。

## AnyTLS 与 Mieru 专项检查

- AnyTLS 可通过原生配置 `preconnect = true` 或 CLI `--preconnect` 在启动阶段建立一个 TLS 会话。首次请求仍需等待目标流 SYNACK。比较冷启动时应计入提前完成的握手时间。上行满缓冲读取为 32 KiB 减帧头长度，避免额外生成仅含帧尾的 TLS 记录。
- Mieru UDP 只在首个候选地址的数据报通过解码后才绑定发送目标。接收 ACK 无需再次锁定发送器，发送端缓存双栈目标地址。心跳间隔在每次心跳后重新随机化，数据包只更新空闲截止时间。实测 RTT 低于 8 ms 且未处于丢包恢复时，最多连续发送 8 包，每包仍检查对端窗口与拥塞窗口。
- Shadowsocks 客户端在原有 32 KiB 下行缓冲中合并已经就绪的解密记录。遇到等待时立即返回已读数据，后续错误和 EOF 仍需交付。上行每次读取最多 32766 字节，恰好容纳两个经典 AEAD 记录，避免每满 32 KiB 单独加密最后两个字节。

- [AnyTLS-Go 接收端](https://github.com/anytls/anytls-go/blob/v0.0.13/cmd/server/inbound_tcp.go) 从首次读取解析认证前缀。`protocol.rs` 将原来的三次写入合并，复用写帧缓冲。客户端 `await_stream_open` 按序保留 SYNACK 前的多帧数据，拒绝失败的开流。服务端按流拼接目标、UOT v2 请求和首包，分开处理同一 TLS 上的错误和正常流。
- `src/mieru.rs` 中客户端原来只保存认证结果，转发不记账。现在两端均统计 SOCKS 有效载荷，空闲 TCP 和 UDP 都响应撤销。登记会话和空闲回收共用同一把表锁，已经交付发送队列的 CONNECT 不会重放。达到并发限制时拒绝新流，保留现有流。
- TCP 发送直接转移完整分片的所有权。UDP 复用封包缓冲并保留重传原文，按顺序合并就绪数据。接收窗口重开、乱序缺口补齐和丢失关闭包都有独立回归。反向数据携带相同确认号不再触发快速重传。
- [互通测试](../tests/underlay.rs) 固定官方客户端和服务端，分别与 Aerion 对接。三条路径各测两个角色，每个角色覆盖 TCP 1 至 131,073 字节、UDP 1 至 4,096 字节及来源地址。额外的 Aerion 双端测试覆盖四流并发、双端计量、撤销、丢弃双向首个加密 UDP 包和 Linux 上 0 至 65,497 字节 SOCKS UDP 有效载荷。
- 手动触发 `ci.yml` 时指定 `performance_suite=network` 与 `performance_base`。同一 Linux 运行器分目录编译两份 release，隔离网络命名空间，仅对代理跳点双向应用 netem。三个交替对照轮次均校验原始字节。64 字节往返每轮 20 次，记录 p50 与 p95。大包按单次有效载荷除以完整回显耗时计算，四流指标包含开流和退出。原始样本、队列统计和版本摘要随构件保存。
- 回环大包为 8 MiB。广域网每向 20 ms、50 Mbit/s，大包 1 MiB。移动网络每向 45 ms、12 Mbit/s、随机丢包 0.5%，窄带每向 12 ms、2 Mbit/s，二者大包均为 256 KiB。为区分单次回显与持续传输，首个大包后在同一连接连续传输三次，按三次总字节数除以总回显耗时计量。移动网络连续测试每次 1 MiB，其余环境沿用本组大包大小。随机丢包位置每轮不同。该测试衡量受控条件下的端到端性能，不能代替运营商网络长期实测。

[六轮 AnyTLS 帧基准](https://github.com/MoeclubM/Aerion/actions/runs/48993223295) 对比 `e00f89e` 与 `a6ee2b1`，使用 rustls 和 8 / 64 KiB 内存管道。64 字节帧中位吞吐提升 3.2% 至 4.0%，1 KiB 帧提升 2.9% 至 6.2%，32 KiB 帧变化 0.0% 至 2.1%。[三轮端到端对照](https://github.com/MoeclubM/Aerion/actions/runs/48993218879) 中，40 ms RTT 下的 Mieru UDP 大包回显从 5.38 提升到 29.39 Mbit/s，窄带从 0.84 提升到 1.55 Mbit/s。AnyTLS 回环大包则下降 7.7%。移动网络的 Mieru TCP 单次 256 KiB 结果从 7.20 降至 2.03 Mbit/s，[上一版对照](https://github.com/MoeclubM/Aerion/actions/runs/48991739950) 则从 3.70 升至 4.42 Mbit/s，不能将随机丢包下的短样本视为稳定增益。

## 传输层复查

| 路径 | 已确认的行为与修正 | 验证范围 |
| --- | --- | --- |
| XHTTP | `vless_transport.rs` 原先直接拒绝分离上传。`vless_xhttp/sessions.rs` 按监听器关联 GET 和 POST，处理先到上传、重复序号、乱序、超时和断连。`upload.rs` 限制并发并复用空响应连接，不重放结果不确定的 POST。`stream-up` 的 POST 返回 200 后先断开时，继续接收 GET 尾部并校验终止块 | VLESS 和 VMess 均通过 SOCKS 入口与 Xray v26.11.9 在明文回环 TCP 上双向测试两种分离模式，每组校验 320,017 字节。Aerion 自身另测 TLS 和 Trojan |
| VLESS / VMess 首包 | 旧客户端在启动上传前等待响应头。[Xray 的 VLESS 入站](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/inbound/inbound.go) 调用 [SetFlushNext](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/buf/writer.go)，[VMess 入站](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vmess/inbound/inbound.go) 在首个目标回包后才刷新。现在上行可先发数据，下行验证响应头后才交付负载。VMess 请求头从四次写合为一次 | 目标收满请求才响应，另测截断及错误版本 |
| VLESS mux | `vless_mux.rs` 原先以 `yield_now` 等待注册，未保证先后顺序。现在显式通知，注册失败也释放任务。单 TCP 流只发一次结束帧，关联响应撤销，UDP 由 IPv4 单栈改为双栈 | 同一关联跨 IPv4 和 IPv6 回环、空闲撤销和单次结束帧 |
| HTTP/2 与 gRPC | `vless_h2.rs` 过去将接收任务失败仅写入日志，读取方看到 EOF。现在读取方收到 HTTP 错误、非零 gRPC 状态及截断帧错误。发送使用 h2 流量控制，去掉额外的写管道和 gRPC 载荷复制 | 并发流、超过初始窗口的双向传输、错误尾部和不完整帧 |
| WebSocket | `vless_websocket.rs` 原先忽略 Ping，首次发送复制整帧。现在复用发送缓冲，序列化 Pong 与数据，校验掩码方向、控制帧和连续分片 | 小缓冲背压、分片之间插入 Ping、双向掩码及错误帧 |
| VLESS / VMess UDP | `vless.rs` 原先每次上传后等待一个响应。`vmess.rs` 旧接收任务在 EOF 时仅退出内层异步块。现在共享 `udp_tunnel.rs`，按 SOCKS 端点与目标隔离收发任务，每个关联最多 64 条隧道，每条排队 16 包，空闲 120 秒回收。队列满时仅丢弃受影响的数据报 | 无回应目的地、同一目标多回包、用户撤销、UDP 记账及 SOCKS 端到端 |
| Trojan UDP | `trojan.rs` 原先用地址变更与分帧读取竞争，地址更新会取消半帧。现在读取完成后取最新地址，并在用户撤销时结束两侧任务 | 1 字节缓冲中途连续更新地址，校验完整回包 |
| Hysteria2 / TUIC | `hysteria2.rs` 与 `tuic.rs` 原先把客户端认证结果保存在 `_session`，转发没有使用。现按 TCP 和 UDP 的有效载荷记账，空闲连接响应撤销。登记 UDP 关联时跳过仍在使用的 ID，TUIC 单向流共享用户表 | HY2 和 TUIC 两端流量、空闲撤销、活跃 ID 冲突，TUIC 的 `native` 分片和 `quic` 单向流都通过真实 QUIC 回环验证 |
| AnyTLS UDP | `client.rs` 原先逐帧解包，现在按 UOT 声明长度从连续字节提取完整数据报，未完成的数据留到下一帧，截断时报错。HY2、TUIC 与 AnyTLS 都在发出上行之前更新 SOCKS 回包端点 | 65,535 字节 UOT 负载跨帧，尾部与下一包共用一帧 |

[WebSocket 对照基准](https://github.com/MoeclubM/Aerion/actions/runs/48981195286) 在同一 Linux runner 上比较 `0758ab2` 与 `7b8335e`，交替运行六轮 release 内存管道基准。16、32、64 KiB 帧在 8 KiB 管道下的中位数提高 6.7% 至 7.6%，在 64 KiB 管道下提高 17.2% 至 28.2%。512 字节管道的变化为 −1.9% 至 +0.5%。这组数字只测 WebSocket 写入路径，不能外推公网吞吐量。

## 检查结果

| 协议或公共层 | 本轮结果 | 仍有的边界 |
| --- | --- | --- |
| 公共转发与记账 | 转发从 `core.rs` 拆到 `relay.rs`，保留原有公开接口；空闲或阻塞中的转发响应撤销，关闭两侧写半部；上下行共用原子配额计数 | 首个方向结束后关闭整个隧道，遵守现有 first-finisher 行为 |
| AnyTLS | 心跳保留正在读取的帧；撤销关闭控制连接；FIN 清理待开流；客户端完成流后立即回收注册项，取消开流或转发任务时关闭不可安全复用的会话；流 ID 耗尽不会回绕；监听停止后释放空闲会话池 | 多路复用流读写仍经过有界队列；不能假定各流完全独立 |
| Hysteria2 | 数据报任务使用弱引用；最后一个客户端释放时关闭 QUIC；分片数量和总长度有上限，并定期回收 | Gecko / Brutal 及 masquerade 未实现 |
| TUIC v5 | 分片锁不跨 DNS、限速或网络发送持有；与 HY2 共用有界重组器 | 官方对端互通仍需独立验证 |
| VMess | 加密器和认证长度密钥按连接复用；读取使用栈上小缓冲和原地解密；TCP 与各服务端 UDP 转发响应空闲撤销；客户端 TCP 实际计账；请求与响应、两种 AEAD、填充及认证长度有回归覆盖 | Xray 互通覆盖 AES-128-GCM 和两种分离上传，其他组合与长连接边界仍需独立验证 |
| Shadowsocks | 畸形或未授权 UDP 包不再终止监听；接收缓冲复用；回包统一 IPv4 映射地址；TCP 与 UDP 监听任务生命周期绑定；客户端 TCP 实际计账并使用公共转发 | TCP 多用户记账缺少依赖库暴露的认证用户身份，当前显式拒绝；SIP003 插件未实现 |
| Naive | TCP 与 H3 监听互相监督，子监听失败向调用方返回，父任务结束时取消子监听；三种 HTTP TCP 转发均响应空闲撤销并关闭两侧写半部；客户端 TCP / UDP 实际计账；UDP 对端更新不会打断分帧读取；H3 请求发送器保留至隧道结束，避免库提前关闭连接；连接驱动与有上限的 UDP 子任务随隧道释放 | 协议测试覆盖不等于 Chromium/naiveproxy 官方互通证明 |
| VLESS / Vision / REALITY | 复用修正后的公共 TCP 转发；Vision 专用转发响应空闲撤销；XUDP 对端更新不会打断分帧读取；现有传输、UUID 与 Vision 测试作为回归检查 | XHTTP 仅使用 HTTP/1.1，Reverse 与 ML-KEM 解密未实现 |
| Trojan | 复用修正后的公共 TCP 转发；现有 TCP / UDP / 传输测试作为回归检查 | HTTPS fallback 对象仍显式拒绝 |
| Mieru | 两种 underlay 均验证官方双向 TCP 和 UDP，覆盖慢消费、并发、首包丢失和撤销 | 非零 low-entropy 等尚未支持的整形配置仍显式拒绝 |
| HTTP / SOCKS / 直连 | SOCKS 只选择客户端实际提供的认证方式，并验证保留字节；现有 CONNECT 和路由测试作为回归检查 | HTTP CONNECT 不提供原生 UDP；直连维持 TCP 半关闭语义 |
| TLS / ECH / 配置兼容 | 保留不支持字段的显式报错及现有解析测试 | 客户端 ECH 未实现；生成的 uTLS ClientHello 不代表 rustls 线上握手完全匹配官方指纹 |

## 架构与性能

- `core.rs` 负责用户、会话、计数和限制；`relay.rs` 负责字节流转发与关闭。现有 `core::relay_*` 路径通过重导出保持兼容。
- `udp_fragments.rs` 只负责分片数据的长度限制、重复检测和重组。HY2 / TUIC 各自保留地址、会话和协议元数据规则。每连接最多保留 64 个待重组包，每包最多 65,535 字节；缓存仍有超时。
- 重组器维护剩余分片计数，避免每次到包扫描全部分片；完成时按总长度预分配一次输出缓冲。
- VMess 的 KDF、ChaCha 密钥派生及 AES 密钥扩展从每块执行改成每连接执行；入站解密复用接收缓冲，长度与填充缓冲不再逐块堆分配。
- UDP 接收队列满时丢弃该数据报，避免一个慢会话阻塞整条 QUIC 连接；TCP 字节流仍使用背压，不采用丢包方式。
- 删除未接入的重复 XUDP 服务端转发与仅被该路径调用的 DNS 缓存函数；实际服务端仍通过 `vless_mux.rs` 处理 TCP / UDP mux。
- Naive HTTP/2 / HTTP/3 在 TCP 目标连接成功后才返回 CONNECT 成功；连接失败返回 502，未启用 UOT 返回 403。

## 验证范围

默认 `ci.yml` 覆盖格式检查、编译检查、单元与网络测试、Windows / Linux / macOS、iOS device / simulator、Android arm64，以及 Sudoku、Xray、AnyTLS 和 Mieru 官方互通。Linux 另运行不启用可选服务端 ECH 的完整库测试及 VMess 认证长度加密的 release 微基准；该结果衡量密钥缓存开销，不是整条代理链路吞吐率。

在 [CI 37157293608](https://github.com/MoeclubM/Aerion/actions/runs/37157293608) 中，同一 Linux runner 对 4,096 次认证长度加密的测量为：AES 从 3.51 ms 降至 0.56 ms，ChaCha 从 9.36 ms 降至 5.62 ms。微基准测量短且含输出缓冲分配，数值会随机器及调度变化，不作为端到端吞吐承诺。

所有未实现能力继续显式报错。未提供上游互通或生产流量验证的分支，不据此宣称完全符合官方协议。
