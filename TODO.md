从应用往下，一条消息依次经过这些层：

应用           relayd/sdk：客户端（agent）和目标服务的 Go 接入
───────────────────── relayd 进程 ─────────────────────
L6 Ingress     接入：连接准入、TLS、握手、认证
L3 Routing     策略：目标、ACL、逐消息鉴权、限流
L2 Relay       转发：每条流的双向泵、终止传播
L1 Egress      上游：连接池、拨号、熔断、重试
──────── 每条连接共用（客户端侧和目标侧完全一样）────────
L5 Session     多路复用、流控、keepalive、drain
L4 Protocol    帧格式、信封、控制帧、错误模型
Transport      分帧 I/O、写串行化、超时、TLS

控制面（配置、热更新、指标、admin）横跨所有层，但不在转发路径上。

SDK（relayd/sdk，docs/sdk.md）

- 客户端：Dial 一次，所有流共用一条连接。Open 用于流式回答，Call 用于一问一答，Ping 用于探活。
- 自动重连：断线或收到 GOAWAY 后，下一次 Open 建新连接，并发调用共享同一次拨号。Open 在还没发出数据时最多重试一次。
- 目标端：
  - 用 Serve 或 ListenAndServe 加一个 Handler 提供服务。
  - Admit 可以在接受流之前拒绝。
  - handler 返回就表示回答完成：SDK 自动半关闭，并最多等 5 秒对方的 CLOSE。
  - handler 里的 panic 会被恢复，变成 internal 错误。
  - s.Caller() 拿到 relayd 认证过的调用方身份。
- 错误：*sdk.Error 带协议错误码和是否可重试；连不上或连接断开是 ErrUnavailable；用 sdk.Retryable 判断能否重试。
- TLS：ClientTLS / ServerTLS。客户端默认校验地址里的主机名。

L6 Ingress：接入与认证（docs/ingress-and-auth.md）

- 准入在 TLS 之前：全局连接上限（默认 10000）、每 IP 上限和握手速率（默认每个 CPU 每秒 500 次，超出的连接不做 TLS 直接关闭）。accept 出错（比如文件描述符耗尽）会退避重试，进程不退出。
- 握手：显式 TLS 握手加 HELLO / HELLO_ACK，全程有截止时间（默认 5 秒）。认证前的帧上限是 4 KiB 头、8 KiB 载荷。
- 认证：
  - token 只存 SHA-256 摘要，可以热更新和轮换。
  - mTLS 用证书身份：优先 URI SAN（支持 SPIFFE），否则用 CN。
  - 两者都配置时是双因子，以证书身份作为 subject。
- 失败分类：按 tls、timeout、closed、version、protocol、unauthorized 计数。连接层的告警日志按每秒 20 条采样。
- 优雅下线：关闭监听，向每个会话发 GOAWAY，等待 grace；到期后用可重试的 shutting_down 重置剩下的流。

L3 Routing：策略（docs/routing.md）

- 只有逻辑目标名：客户端不能提供地址，所以 relayd 不会被当成开放代理，也没有 SSRF。
- 访问控制：allow_targets / allow_methods 加按身份的 ACL 规则。规则可以按 subject、target、method、agent_id 匹配，支持 * 通配。
- 逐消息鉴权：同一条流里 target 和 agent_id 不能变；换 method 要重新鉴权；CLOSE 的头也会检查。
- 限流：
  - 打开流按 (subject, target) 限速，超出直接拒绝为 rate_limited，默认 100/s、突发 200。
  - 消息数和字节数按 subject 整形：超了就等待，不丢消息；默认关闭。
  - 限流的 key 里没有客户端能随意改的字段。
- 其他：指标标签数量有上限，策略里没列出的 method 一律记为 _other。可以挂 interceptor 做额外准入，比如接配额服务。

L2 Relay：转发（docs/relay.md）

- 准入流水线：策略 → 目标存在 → 打开限速 → interceptor → 打开上游流（默认 10 秒，包含拨号、握手和 OPEN_ACK）→ 回复客户端 OPEN_ACK。
- 改写上游头：剥掉保留扩展，盖上认证身份 0x8001。客户端没给 trace_id 就生成一个，并回给客户端。
- 双向泵：两个方向各一个泵，受两侧流控约束。只读头，不读载荷。
- 终止一定传到另一侧：
  - 客户端走了：目标收到 CANCEL peer_gone。
  - 目标挂了：客户端先收到已经到达的帧，再收到 ERROR target_unavailable。
  - 拒绝某条消息：客户端收到 ERROR，目标收到 CANCEL。
- 半关闭：半关闭后没有宽限计时，长回答会完整送达。流空闲超时可选。
- 可观测：错误只带错误码，不带内部细节。每条流都有一个 result 指标和一行日志。

L1 Egress：上游（docs/egress.md）

- 连接池：每个目标一个池，连接多路复用，选负载最低的连接。每个端点最多 max_conns 条（默认 4），新连接在多个端点间轮询拨号。
- 拨号：由连接池负责，不受调用方的 ctx 影响；每个目标同一时间只拨一个连接。
- 熔断：按端点计算，连续 3 次失败就打开；退避从 1 秒开始翻倍，到 30 秒封顶；恢复时只放一个探测连接。熔断期间切到其他端点。
- 打开重试：连接已满、目标正在下线，或连接在应答前断开，会重试一次。目标已经接受的流绝不重试。
- 其他：
  - 每个目标有独立的 TLS 配置（默认校验逻辑目标名）、客户端证书和 token。
  - 会处理目标发来的 GOAWAY。
  - relayd 关闭时整个池会 drain。

L5 Session：会话（docs/session.md）

- 多路复用：一条连接上跑多条全双工流，默认每个方向 100 条。用 OPEN / OPEN_ACK 建流，CLOSE 半关闭，ERROR / CANCEL 重置。
- 流控：每条流按字节流控（WINDOW_UPDATE，默认窗口 1 MiB，最小 16 KiB），外加进程级缓冲预算（默认 1 GiB，超出报 resource_exhausted）。流与流之间没有队头阻塞。
- 写调度：控制帧排队，并优先于数据写出；读循环从不阻塞，也从不写。
- keepalive 和回收：发出的 PING 必须在超时内得到应答（默认间隔 30 秒、超时 15 秒）。没有流的会话空闲 300 秒后回收。
- 下线：GOAWAY 和 Drain：不再接新流，等现有流完成，到期后重置剩下的。
- 完成语义：本方发过 CLOSE，并且消费者收到了对方的 CLOSE，流才算完成。迟到的帧和未知流都有明确的处理规则。

L4 Protocol：编解码（docs/protocol.md）

- 帧结构：12 字节前缀（魔数 RL、版本、帧类型、头长度、载荷长度），后面是二进制头和载荷。
- 头字段：
  - 标识和路由：message_id、trace_id、session_id、agent_id、method、target、stream_id、seq。
  - content_type：raw / JSON / Protobuf / text，只作提示。
  - is_final 标志和其他标志位。
  - TLV 扩展：0x8000 以上保留给 relayd。
- 13 种帧：DATA、DELTA、CLOSE、ERROR、CANCEL、OPEN、OPEN_ACK、WINDOW_UPDATE、PING、PONG、GOAWAY、HELLO、HELLO_ACK。
- HELLO 协商：最大载荷（默认 16 MiB，最高可配到 1 GiB）、流控窗口、最大流数、keepalive 间隔。
- 错误模型：错误码加可重试标记。控制帧载荷不超过 4 KiB，超长的重置帧会被截短。
- 版本与安全：只接受 v2，其他版本直接拒绝。解码器按恶意输入设计：先检查长度上限，载荷缓冲随数据到达逐步增长。有 fuzz 测试。

Transport：传输（docs/transport.md）

- 连接：在 net.Conn 上做分帧 I/O，支持 TCP 明文或 TLS。TLS 握手显式进行、带截止时间，不在 accept 循环里做。
- 写：一把写锁串行化，等锁时尊重 ctx。载荷 ≤16 KiB 的小帧，头和载荷合并成一次写；大帧按 64 KiB 分块写。
- 写进度超时（默认 15 秒）：一直没有进展就断开，慢客户端拖不住写方。
- 读：4 KiB 缓冲，第一次读时才分配。记录最后一次收到字节的时间，keepalive 靠它判断对方还活着。
- 帧上限：每条连接单独设置，可动态调整：认证前收紧，握手后用协商值。超过对方上限的帧在本地直接报 frame_too_large，不会发出去。

控制面（docs/configuration.md、docs/operations.md）

- 配置：YAML 或 JSON，未知字段报错，有问题就拒绝启动。非 dev 模式强制要求两侧 TLS、客户端认证和有限的连接数。-check-config 会实际加载证书。
- 热更新（SIGHUP）：客户端 token、策略、目标凭据（token_file）、日志级别、证书。证书另外每 60 秒自动检查一次。
- Admin 接口：/healthz、/readyz、/metrics（Prometheus 格式，无第三方依赖），pprof 可选。
- 关机流程：/readyz 先返回 503 → 等 shutdown_delay → 发 GOAWAY → 等 grace → 强制关闭，总时长有上限。

各层明确还没做的

- 传输：只有 TCP + TLS，没有 WebSocket、SSE、gRPC、QUIC（D2）。非 Go 应用目前只能自己实现协议。
- 协议：头只有二进制编码，没有 JSON / Protobuf 编码的头（D3）。
- 投递：至多一次，单条流内有序，不重放、不续传（D8）。
- 部署：单实例，会话在内存里，没有集群（D14）。
- 上游：没有主动健康检查，只靠真实拨号的结果和熔断。
- 安全与可观测：
  - 没有 CRL / OCSP。
  - 放在 L4 负载均衡器后面时，每 IP 限制看到的是负载均衡器的地址（没有 PROXY protocol）。
  - 没有 OpenTelemetry 链路追踪。

