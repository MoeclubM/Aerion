# 协议实现检查

本轮检查覆盖协议入口、认证、TCP 转发、UDP 分片、连接生命周期及配置拒绝行为。自测互通可以发现内部回归，但不能替代与各协议官方实现的互通验证；CI 使用固定版本的 Sudoku 官方 Go 对端和 Xray v26.11.9 验证对应路径。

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
| Mieru | 检查现有 stream / packet underlay、会话关闭及 UDP over stream 路径，保留现有回归测试 | 非零 low-entropy 等尚未支持的整形配置仍显式拒绝 |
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

默认 `ci.yml` 覆盖格式检查、编译检查、单元与网络测试、Windows / Linux / macOS、iOS device / simulator、Android arm64，以及 Sudoku 官方互通。Linux 另运行不启用可选服务端 ECH 的完整库测试及 VMess 认证长度加密的 release 微基准；该结果衡量密钥缓存开销，不是整条代理链路吞吐率。

在 [CI 37157293608](https://github.com/MoeclubM/Aerion/actions/runs/37157293608) 中，同一 Linux runner 对 4,096 次认证长度加密的测量为：AES 从 3.51 ms 降至 0.56 ms，ChaCha 从 9.36 ms 降至 5.62 ms。微基准测量短且含输出缓冲分配，数值会随机器及调度变化，不作为端到端吞吐承诺。

所有未实现能力继续显式报错。未提供上游互通或生产流量验证的分支，不据此宣称完全符合官方协议。
