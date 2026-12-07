# 测试夹具

## `http_dns.pcap`

由 `tools/fixtures/make_http_dns.py` 生成的 8 帧最小捕获，用于 M1 导入、过滤、详情、流追踪的回归测试。重新生成：

```bash
python tools/fixtures/make_http_dns.py
```

| 帧 | 内容 |
|---|---|
| 1 | TCP 49152 → 80 SYN |
| 2 | TCP 80 → 49152 SYN/ACK |
| 3 | TCP ACK |
| 4 | HTTP GET `/index.html`（Host: example.com） |
| 5 | HTTP/1.1 200 OK（text/html） |
| 6 | TCP FIN/ACK（客户端） |
| 7 | TCP FIN/ACK（服务端） |
| 8 | DNS 查询 `example.com` A（UDP 5353 → 53） |

所有 IP 均含 `10.0.0.1`（客户端）；TCP 流索引为 0。

### 期望结果（以 tshark 4.6.6 对拍）

| 过滤器 | 帧号 | 说明 |
|---|---|---|
| `tcp.port == 80` | 1–7 | 双向端口 |
| `ip.addr == 10.0.0.1` | 1–8 | 源或目的 |
| `ip.addr == 10.0.0.0/8` | 1–8 | CIDR |
| `http` | 4,5 | 协议存在 |
| `dns` | 8 | 协议存在 |
| `tcp.flags.syn == 1` | 1,2 | 位字段 |
| `tcp.stream eq 0` | 1–7 | 流索引 |
| `!(arp || icmp)` | 1–8 | 逻辑非 |
| `http.request.method == "GET"` | 4 | 字符串字段 |
| `http.response.code == 200` | 5 | 数值字段 |
| `tcp.len > 0` | 4,5 | 传输层 payload |
| `tcp.port != 80` | 空 | 存在性 + 多值语义 |
| `tcp.flags.syn != 1` | 3–7 | 非 SYN 的 TCP |
| `dns.qry.name contains "example"` | 8 | 字符串 contains |
| `frame contains 47:45:54` | 4 | 字节串 `GET` |

### 设计验证点

- EK key 映射：`ip_ip_src`、`tcp_tcp_stream`、`http_http_request_method`。
- `tcp.payload` 重组：帧 4/5 的 HTTP 文本。
- pcap 偏移索引：单帧 PDML 提取。
- 过滤器语义：`!=` 要求字段存在；`frame contains` 使用字节串而非字符串。
