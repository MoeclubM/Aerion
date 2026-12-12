# Aerion Agent Notes

- 禁止使用本地构建/本地测试作为验收手段；不要运行 `cargo build`、`cargo check`、`cargo test`、`cargo fmt --check` 等本地构建验证命令。
- 后续改动必须直接使用 GitHub Actions workflow 验证；默认 workflow 是 `.github/workflows/ci.yml`。
- workflow 需要覆盖格式检查、`cargo check`、`cargo test`，并监控 Windows / Linux / macOS / iOS target 结果。
- 触发 workflow 后必须使用 `gh run list` / `gh run watch` / `gh run view --log-failed` 监控结果；失败必须继续修复并重新触发，不能把失败留给用户。
- 提交前不要依赖本地 `target/` 缓存结果；本地缓存可清理，最终以干净 workflow 结果为准。
- 代理核心协议实现不得添加 mock、fake success 或静默降级；未实现能力需要显式报错。
- VLESS / VMess / Trojan 的 HTTP/1.1 XHTTP/SplitHTTP 已接入 `stream-one`、`stream-up`、`packet-up`。分离上传必须按监听器共享独立会话表，保持有界队列、乱序重组和断连回收。CI 通过真实 SOCKS 入口验证 VLESS 和 VMess 与固定版本 Xray 双向分离上传互通。
- Mieru 当前实现 TCP stream underlay、UDP packet underlay、Mieru v3 加密元数据帧、SOCKS CONNECT 与 UDP packet-over-stream、会话心跳（5s ± 1s）、空 underlay / 已关闭会话回收，以及 SOCKS 结束时关闭出站 TCP；traffic-pattern padding / nonce-pattern shaping 仍需后续补齐。
- AnyTLS mux 流在任一侧 FIN 时中止双向转发并关闭出站 TCP 写半部；客户端空闲 TLS 会话超时后必须真正 shutdown，不能只从池里丢掉。
- TCP 字节流转发（含 HY2 / TUIC / Vision / VMess / Naive / VLESS mux）对齐官方 first-finisher：任一方向结束后关闭两侧写半部，避免 CLOSE-WAIT。
