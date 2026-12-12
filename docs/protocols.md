# Protocols

Aerion implements both client and server stacks unless noted. Local client inbounds are SOCKS5 CONNECT and, where the protocol allows it, UDP ASSOCIATE.

Unsupported options fail at config time. See [limitations.md](limitations.md).

## Capability matrix

| Protocol | Client | Server | TCP | UDP | Notes |
| --- | :---: | :---: | :---: | :---: | --- |
| AnyTLS | yes | yes | mux over TLS | UoT v2 / legacy magic | Padding scheme update; multi-user `users` |
| Hysteria2 | yes | yes | QUIC stream `0x401` | native datagrams | Salamander obfs; BBR / NewReno |
| Mieru | yes | yes | stream underlay | packet underlay | XChaCha20-Poly1305; SOCKS UDP over stream |
| Naive | yes | yes | HTTP/1.1, H2, H3 CONNECT | UoT when enabled | Basic auth; optional extra headers |
| HTTP proxy | yes | inbound CONNECT | CONNECT | — | Plain HTTP or TLS-wrapped HTTPS upstream |
| SOCKS | yes | local inbound | CONNECT | ASSOCIATE | No-auth or username/password |
| Direct / block | yes | — | yes | yes | mihomo `direct`/`reject`, sing-box `direct`/`block`, Xray `freedom`/`blackhole` |
| Shadowsocks | yes | yes | AEAD / 2022 | SS UDP + UoT | SIP003 plugins fail explicitly |
| Trojan | yes | yes | TLS stream | UDP over stream | WS / HTTPUpgrade / H2 / gRPC / XHTTP |
| TUIC v5 | yes | yes | QUIC bidi | native datagram or uni stream | UUID + password exporter token |
| VLESS | yes | yes | TCP / WS / H2 / gRPC / XHTTP | UDP + XUDP + Mux | TLS, REALITY, Vision |
| VMess | yes | yes | same transports as VLESS | chunk / packetaddr / xudp | AEAD header; `none` / AES-GCM / ChaCha / `auto` / `zero` |

## Transport and TLS extras

- **VLESS / Trojan / VMess stream transports:** raw TCP, WebSocket, HTTPUpgrade, HTTP/2, gRPC, HTTP/1.1 XHTTP/SplitHTTP with `stream-one`, `stream-up` and `packet-up`. See [configuration and limits](config.md#xhttp).
- **VLESS and VMess startup**. The local SOCKS CONNECT reply follows a successful upstream transport connection and request flush. Some peers buffer their response header until the destination responds. The client validates it before delivering any downstream data. A later rejection closes the stream and the SOCKS reply alone does not confirm destination reachability.
- **REALITY:** server ClientHello auth (X25519, AES-GCM session id, short_id, camouflage dest) and a client TLS 1.3 path with a custom ClientHello builder.
- **uTLS helpers:** map mihomo names (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, randomized) to ClientHello profiles. Exact Go uTLS JA3 parity applies to generated raw hellos, not to rustls’ built-in handshake.
- **ECH:** server-side keys when built with the default `server-ech` feature (BoringSSL). Client `echConfigList` is not implemented.
- **Android:** outbound sockets can go through Aerion’s socket-protector hook.

## Protocol notes

### AnyTLS

TLS session with frame multiplexing, SOCKS5 CONNECT / UDP ASSOCIATE, UoT detection, heartbeats, and padding-scheme negotiation. Server accepts a primary password plus optional `users`. Mux streams abort both directions when either side FINs, and the server shuts down the outbound TCP write half so the target does not sit in CLOSE-WAIT. Client idle TLS sessions (30s, pool size 16) are actually closed rather than dropped; a 5s sweeper reaps expired entries. Accepted and dialed TCP sockets use nodelay plus 15s keepalive.

Authentication uses one TLS write for the hash, length and padding. The TLS connection and stream-open phases each have a 15 s deadline. The server reassembles split targets and UoT headers per stream. For v2 the client accepts up to 32 early PSH frames totalling at most 1 MiB before SYNACK. An interrupted frame write invalidates the TLS connection. UDP ASSOCIATE waits for the remote UoT stream to open.

### Hysteria2

QUIC + HTTP/3 `POST https://hysteria/auth`, TCP request id `0x401`, UDP session/packet/fragment fields, Salamander obfs, BBR / NewReno, configurable auth timeout, single password plus extra credentials. TCP relay matches official `copyTwoWay`: the first finished direction closes both the QUIC stream and the outbound TCP.

### Mieru

TCP stream and native UDP packet underlays, Mieru v3 metadata, XChaCha20-Poly1305, password hashing with time-window keys, SOCKS CONNECT and UDP packet-over-stream, traffic-pattern TCP fragmentation and padding. Session heartbeat is 5s ± 1s; write failure closes the session (`closeSessionRequest`). Closed sessions are reaped every 5s, and a TCP underlay with no remaining sessions is shut down on the same interval. SOCKS CONNECT relay closes both the Mieru session and the outbound TCP when either side FINs. Nonzero low-entropy patterns fail explicitly.

Client and server count SOCKS payload bytes on both underlays. A new session denied by a user limit is closed independently. The client may retry registration after an idle close, before sending the SOCKS request. It never retries an ambiguous CONNECT. TCP uses up to 32 KiB per write, with 8 KiB client records for a SOCKS open taking at least 8 ms. That measurement includes remote target setup.

For UDP, cumulative acknowledgments on reverse DATA still update receive credit. Only standalone duplicate ACKs trigger fast retransmit. The sender caps CUBIC by the receive window and a queue-delay estimate. A reopened zero window is advertised immediately and again after the retransmission timeout if there is no intervening traffic. UDP close requests allow two retries while the session is still registered.

### Naive

Local SOCKS CONNECT over HTTPS CONNECT. HTTP/1.1, HTTP/2, and HTTP/3 on both sides. Basic auth, SNI checks, extra headers, optional UoT UDP, randomized padding chunks. CONNECT tunnels stop both directions when either side FINs.

### Shadowsocks

TCP and UDP relay through `shadowsocks-rust` (AEAD, AEAD extra, AEAD-2022, AEAD-2022 extra). Shadowsocks 2022 AES-128/AES-256 supports multiple users over TCP, UDP, and UoT, with per-user accounting and core limits. Server users use `name:base64-key`; clients use `server-key:user-key`. The ChaCha20 variant supports a single user. SIP003 UoT over the TCP stream is implemented; SIP003 *plugins* are not.

### Trojan

TLS core, TCP CONNECT, UDP ASSOCIATE over the Trojan stream, multi-user passwords, and the shared VLESS transport set. Fallback to a camouflage destination uses bidirectional copy with write-half shutdown.

### TUIC

TUIC v5 over QUIC/TLS with `h3` ALPN, exporter token from UUID + password, TCP CONNECT, UDP via datagrams or uni streams, fragmentation, dissociate, heartbeat, Cubic / BBR / NewReno, `ProxyCore` accounting. TCP CONNECT uses the shared first-finisher split relay.

### VLESS

Raw TCP, TLS, or REALITY. TCP / WS / HTTPUpgrade / H2 / gRPC / XHTTP. TCP command, length-prefixed UDP, Vision (`xtls-rprx-vision`), XUDP on `v1.mux.cool:666`, Mux relay, multi-user UUIDs. Mux `STATUS_END` and Vision TCP close both directions (Xray `Session.Close` / first-finisher).

### VMess

AEAD request/response header, same stream transports as VLESS, TCP with `none` or chunked AES-128-GCM / ChaCha20-Poly1305, UDP including `packetaddr` and `xudp`, multi-user UUIDs. TCP body relay closes both sides when either FINs.
