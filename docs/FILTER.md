# SharkQL 显示过滤器设计

> 状态：M0 设计稿 · 关联：[产品与系统设计](DESIGN.md) · [插件架构](ARCHITECTURE.md)
>
> 目标：让用户继续写 Wireshark 显示过滤器；SharkQL 在支持的子集内把它编译成 DuckDB SQL，并获得可度量的加速。不支持的语法必须显式报错或显式回退，不能静默给出错误结果。
>
> 本文只讨论**显示过滤器**；实时抓包的 BPF 捕获过滤器是另一套语法，透传给 `tshark -f`，不在这里编译。

---

## 1. 设计目标

1. **语法熟悉**：尽量兼容 Wireshark display filter，用户不需要学新语言。
2. **类型安全**：字段类型来自 `tshark -G fields`；值在编译期解析、检查。
3. **SQL 可解释**：输出参数化 SQL + 模式（SQL / 回退）+ 警告；可复制、可 `EXPLAIN`。
4. **语义可对拍**：同一表达式的帧集合与 `tshark -Y` 一致（支持子集内）。
5. **性能可回退**：SQL 快路径覆盖高频过滤器；冷门语法走 tshark，不阻塞产品可用性。
6. **对 AI 友好**：同一解析器用于校验、生成、解释；错误信息可被模型理解。

---

## 2. 语法

### 2.1 EBNF

```ebnf
filter      = expr EOF ;

expr        = or_expr ;
or_expr     = and_expr { ("||" | "or") and_expr } ;
and_expr    = not_expr { ("&&" | "and") not_expr } ;
not_expr    = ("!" | "not") not_expr | primary ;

primary     = "(" expr ")"
            | predicate ;

predicate   = protocol
            | field
            | field cmp value
            | field ("contains" | "matches") value
            | field "in" "{" value { "," value } "}"
            | field "[" slice "]" [ cmp value ]
            | field "&" number [ cmp number ]
            | "frame" "contains" value ;

cmp         = "==" | "!=" | ">" | "<" | ">=" | "<="
            | "eq" | "ne" | "gt" | "lt" | "ge" | "le" ;

slice       = number [ ":" number ] ;

value       = string | number | ip | cidr | mac | bytes | bool | time ;

protocol    = identifier ;          (* 来自 tshark -G protocols *)
field       = dotted_name ;         (* 来自 tshark -G fields，允许 _ws.col.Info *)
```

运算符优先级（低 → 高）：

1. `||` / `or`
2. `&&` / `and`
3. `!` / `not`
4. 比较 / `contains` / `matches` / `in`
5. 切片 / 位运算

括号可改变优先级。`and`/`or`/`not` 与 `&&`/`||`/`!` 等价。

### 2.2 示例

```text
ip.addr == 10.0.0.0/8
tcp.port == 443 && tcp.flags.syn == 1
http.request.method == "GET" || http.response.code >= 400
dns.qry.name contains "example" && !(arp || icmp)
ip.src in {10.0.0.1, 10.0.0.2, 192.168.1.0/24}
frame.number >= 100 && frame.number <= 200
tcp.stream eq 12
tcp.flags & 0x02
tcp.payload[0:4] == 47:45:54:20
frame contains 70:61:73:73:77:6f:72:64
tls.handshake.extensions_server_name matches "^api\\."
```

### 2.3 字面量

| 类型 | 示例 | 说明 |
|---|---|---|
| 整数 | `80`, `0x50`, `-1` | 十进制/十六进制/负数 |
| 浮点 | `1.5`, `0.001` | 时间间隔、RTT |
| 字符串 | `"GET"`, `"a\"b"` | 双引号；`\" \\ \n \t \xNN` |
| IPv4 | `10.0.0.1` | 与字段类型匹配时解析 |
| IPv6 | `2001:db8::1` | 支持压缩形式 |
| CIDR | `10.0.0.0/8`, `2001:db8::/32` | 仅 IP 类型字段 |
| MAC | `aa:bb:cc:dd:ee:ff` | 支持 `-` 分隔 |
| 字节 | `47:45:54:20` | 仅 bytes 字段 / 切片比较 |
| 布尔 | `true`, `false` | 也接受 `1`/`0` |
| 时间 | `"2026-01-01 00:00:00"` | 支持 ISO 8601 / 本地时区 |
| 集合 | `{80, 443, 8080}` | 仅 `in` 右侧 |

> **字节字段的 `contains`**：`frame`、`tcp`、`http` 等协议/字节字段的右侧必须是字节串（如 `47:45:54`），不能写 `"GET"`。Wireshark 4.6 对 `frame contains "GET"` 会报 `not a valid byte string`。SharkQL 的过滤栏提供「文本 → 字节」辅助按钮，但 canonical 语法仍按 Wireshark。

### 2.4 词法

- 字段名：`[A-Za-z_][A-Za-z0-9_.-]*`；允许 `_ws.col.Info`。
- 协议名：同字段名，但必须以 `-G protocols` 中的协议存在。
- 注释：MVP 不支持；M2 可支持 `#` 行注释（不与 Wireshark 冲突）。
- 空白：空格/Tab/换行忽略。
- 大小写：字段名、协议名、关键字大小写敏感（与 Wireshark 一致）；字符串值大小写敏感。

---

## 3. 字段模型

### 3.1 字段来源

`Fields` 服务解析 `tshark -G fields`：

```rust
pub struct FieldSpec {
    pub name: String,          // "ip.src"
    pub label: String,         // "Source Address"
    pub kind: FieldKind,       // UInt, Int, Float, Ip, Mac, String, Bytes, Time, Bool, Port, Protocol
    pub parent: String,        // "ip"
    pub base: DisplayBase,     // Dec, Hex, PortTcp, ...
    pub mask: Option<u64>,
    pub ek_key: String,        // "ip_ip_src"
    pub multi_value: bool,
    pub generated: bool,       // 生成字段（ip.addr 等）
}
```

`ek_key` 由规则生成：`parent + "_" + name.replace('.', "_")`。实际以字段目录缓存为准；个别字段特殊处理。

### 3.2 核心列 vs JSON

| 类别 | 存储 | 过滤方式 |
|---|---|---|
| 高频字段 | 强类型列 | 直接 SQL 比较，走索引/zone map |
| 生成别名 | 多列展开 | 编译为 OR / 位运算 |
| 其他字段 | `frames.layers` JSON | `json_extract*` + 类型转换 |
| 不存在于当前 tshark | 无 | 报错 `FieldUnavailable`，不静默 |

核心列清单见 [DESIGN.md](DESIGN.md) 第 5 章与 [schema.sql](schema.sql)。

### 3.3 生成字段与别名

| 显示字段 | 展开 |
|---|---|
| `ip.addr` | `ip.src` OR `ip.dst` |
| `ip.host` | 同 `ip.addr`（名称解析语义单独处理） |
| `tcp.port` | `tcp.srcport` OR `tcp.dstport`，且 `ip.proto == 6` |
| `udp.port` | `udp.srcport` OR `udp.dstport`，且 `ip.proto == 17` |
| `eth.addr` | `eth.src` OR `eth.dst` |
| `tcp` / `udp` / `http` / `dns` / `tls` / `arp` | `list_contains(protocols, '<proto>')` |
| `frame` | 恒真？不——Wireshark 中 `frame` 是协议存在，恒真；保留兼容 |

### 3.4 多值语义

Wireshark 字段可以出现多次（如 `ip.addr` 同时有源/目的，HTTP 多个 header）。规则：

- `field == v`：任意一个 occurrence 等于 v → true。
- `field != v`：字段存在，且**没有任何** occurrence 等于 v → true；字段不存在 → false。
- `field contains v`：任意 occurrence 包含 v。
- `field in {..}`：任意 occurrence 属于集合。
- `field`（裸字段）：字段至少出现一次。
- `field > v`：任意 occurrence 大于 v（Wireshark 语义；不是“所有”）。

对拍确认（Wireshark 4.6.6）：

```text
# 8 个包：1-7 为 TCP:49152→80，8 为 DNS
tcp.port != 80        => []          # 所有 TCP 包都含 80；DNS 无 tcp.port 不匹配
tcp.port != 9999      => [1..7]      # 字段存在且不等于
tcp.flags.syn != 1    => [3..7]      # 非 SYN 的 TCP 包；DNS 无字段不匹配
ip.addr != 10.0.0.1   => []          # 每个包都有 10.0.0.1
```

SQL 模板：

```sql
-- field != v  (单值列)
field IS NOT NULL AND NOT (field = ?)

-- field != v  (多值/生成别名)
(field_a IS NOT NULL OR field_b IS NOT NULL)
AND NOT (field_a = ? OR field_b = ?)
```

---

## 4. 类型系统

### 4.1 类型

| Kind | 值 | SQL 表示 |
|---|---|---|
| `UInt` / `Int` | 整数 | BIGINT / UTINYINT / ... |
| `Float` | 浮点 | DOUBLE |
| `Ip` | IPv4/IPv6/CIDR | UHUGEINT 范围 |
| `Mac` | 6 字节 | VARCHAR 规范化小写 |
| `String` | UTF-8 | VARCHAR |
| `Bytes` | 字节串 | BLOB |
| `Time` | 绝对/相对时间 | BIGINT 纳秒 |
| `Bool` | true/false | BOOLEAN / 位掩码 |
| `Port` | 0-65535 或服务名 | USMALLINT |
| `Protocol` | 协议存在 | `protocols` 数组 |

### 4.2 类型检查

- 比较两端类型必须兼容：数值↔数值、IP↔IP/CIDR、MAC↔MAC、String↔String、Bytes↔Bytes、Time↔Time。
- 端口字段接受数字与服务名（`http`→80、`https`→443、`dns`→53、`ssh`→22、`ftp`→21、`smtp`→25、`ntp`→123、`snmp`→161、`syslog`→514）。
- 布尔字段接受 `true/false/1/0`；`tcp.flags.syn == 1` 编译为位掩码。
- `contains` 仅 String/Bytes；`matches` 仅 String；`in` 两端类型一致。
- 不兼容时报 `TypeMismatch`，带字段类型与值类型。

### 4.3 IP / CIDR

- 解析为 `u128`（v4 放入低 32 位，v6 完整）。
- CIDR 转为 `[start, end]` 范围；`ip.addr == 10.0.0.0/8` → 源/目的两个范围 OR。
- IPv4-mapped IPv6（`::ffff:10.0.0.1`）统一规范化；文档注明。
- 非 IP 字段使用 CIDR → 类型错误。

### 4.4 时间

- 绝对值：ISO 8601 / `YYYY-MM-DD HH:MM:SS[.fffffffff]` / 带时区；无时区按设置时区（默认本地）。
- 相对值：`frame.time_relative <= 5`（秒）；`frame.time_delta` 支持。
- 存储 UTC 纳秒；显示本地时区。
- 不支持 Wireshark 的 `frame.time == "Mon ..."` 本地化字符串格式；报错提示使用 ISO。

---

## 5. SQL 编译

### 5.1 输出

```rust
pub struct CompiledFilter {
    pub sql: String,                 // 只含 ? 占位符
    pub params: Vec<SqlValue>,
    pub mode: FilterMode,            // Sql | Compat
    pub used_fields: Vec<String>,
    pub warnings: Vec<FilterWarning>,
    pub fallback_reason: Option<String>,
}
```

- 所有值参数化；字段名只来自 `Fields` 白名单。
- 不拼接用户字符串到 SQL（包括 `LIKE` 模式；用 `contains`/`regexp_matches` 参数）。
- 生成 SQL 供 `EXPLAIN` 与 AI 解释；UI 默认折叠。

### 5.2 映射表

| 表达式 | SQL |
|---|---|
| `field == v`（核心列） | `field = ?` |
| `field == v`（JSON 标量） | `TRY_CAST(json_extract_string(layers, '$."<ek>"') AS <type>) = ?` |
| `field == v`（JSON 数组） | `json_contains(json_extract(layers, '$."<ek>"'), '"<v>"')`（值按 JSON 编码） |
| `field != v` | `field IS NOT NULL AND NOT (field = ?)` / 多值展开 |
| `field > v` | `field > ?` |
| `ip.addr == cidr` | `(ip_src_num BETWEEN ? AND ? OR ip_dst_num BETWEEN ? AND ?)` |
| `ip.src == ip` | `ip_src_num = ?` |
| `tcp.port == p` | `ip_proto = 6 AND (src_port = ? OR dst_port = ?)` |
| `eth.addr == mac` | `(lower(eth_src) = ? OR lower(eth_dst) = ?)` |
| `tcp.flags.syn == 1` | `(tcp_flags & 2) <> 0` |
| `tcp.flags.ack == 0` | `(tcp_flags & 16) = 0`（字段存在时） |
| `tcp.flags == 0x12` | `tcp_flags = 18` |
| `tcp.analysis.retransmission` | `(tcp_analysis_flags & 1) <> 0` |
| `http.request.method == "GET"` | `http_method = 'GET'` |
| `dns.qry.name contains "x"` | `contains(dns_qname, ?)` |
| `tls.handshake.extensions_server_name contains "x"` | `contains(tls_sni, ?)` |
| `frame contains 47:45:54` | `contains(hex(raw), ?)`（raw 来自 `tshark -T ek -x`） |
| `frame.number == n` | `frame_no = ?` |
| `frame.time >= t` | `ts_epoch_ns >= ?` |
| `frame.time_relative <= s` | `ts_rel_ns <= ?` |
| `frame.len > n` | `frame_len > ?` |
| `protocol` | `list_contains(protocols, ?)` |
| `!protocol` | `NOT list_contains(protocols, ?)` |
| `field in {a,b}` | `field IN (?,?)`；CIDR 项展开为 OR 范围 |
| `field contains s`（JSON） | `contains(json_extract_string(layers, '$."<ek>"'), ?)` |
| `field matches re` | `regexp_matches(<expr>, ?)` |

### 5.3 特殊处理

- **`frame`**：Wireshark 中 `frame` 恒真；编译器直接 `TRUE`，但保留字段存在性检查（总是存在）。
- **`ip.addr` / `tcp.port` 等生成字段**：按 3.3 展开；`!=` 使用 NOT(OR) + exists。
- **`tcp.flags.syn` 等位字段**：字段目录的 `mask`（如 `0x02`）→ `(tcp_flags & mask) <> 0`；`== 0` → `(tcp_flags & mask) = 0`（要求 TCP 存在）。
- **JSON 数组**：字段目录 `multi_value=true` 或已知生成字段；用 `json_contains(json_extract(...), <JSON 编码值>)` 判断；数字数组先 `json_extract` 再转换。DuckDB 没有 `json_array_contains`。
- **`contains` on bytes**：`position(raw, ?) > 0`；DuckDB BLOB `contains` 等价。
- **`matches`**：DuckDB 使用 RE2；PCRE2 的 lookaround/backreference 不支持 → 回退 tshark（若开启），否则报错。
- **`in` 大量值**：超过 1000 项转为 `UNNEST(?::BIGINT[])` 或临时表；避免 SQL 过长。
- **`frame contains`**：当前 `raw` BLOB 由 `tshark -T ek -x` 的 `frame_raw` 写入，直接走 `contains(hex(raw), ?)`；不再需要 M0 设计里的 ByteScan 回退。
- **`tcp contains` / `http contains`**：当前实现为原始帧字节命中 + 协议存在性（`contains(protocols, ':tcp:')`），不会精确限定在协议层字节范围；M3 用 PDML/偏移做精确版本。

### 5.4 查询形态

```sql
SELECT <columns>
FROM frames
WHERE <compiled>
ORDER BY frame_no
LIMIT ?;
```

计数：

```sql
SELECT count(*) FROM frames WHERE <compiled>;
```

- 行查询只取视口；`LIMIT` 提前终止。
- 计数与行查询并行；计数结果缓存。
- 排序：默认 `frame_no`；其他列排序时 `ORDER BY <col>, frame_no`，M2 支持。

### 5.5 回退（Compat）

触发条件：

- AST 含无法表达的运算符/函数（如 `tcp.analysis.ack_rtt > 0.1` 的某些派生字段、复杂 PCRE）；
- 字段无对应列/JSON 值（字段目录有但 EK 未输出）；
- `contains` 需要协议字节范围而当前存储不支持；
- 用户显式点击「用 tshark 重试」。

流程：

1. 生成可下推的候选条件（协议/时间/端口/IP/帧号）；
2. 若候选集为空，直接返回空；
3. 从 pcap 偏移索引提取候选帧 → 临时 pcapng；
4. `tshark -Y "<原表达式>" -T fields -e frame.number`；
5. 取交集，查询行/计数；
6. UI 显示 `Compat` 徽标、耗时、原因；结果缓存。

不在 SQL 快路径的表达式不会偷偷按近似语义执行；宁可不支持，也不返回错误结果。

---

## 6. 兼容矩阵

### 6.1 快路径（M1/M2）

- 逻辑：`&&`、`||`、`!`、括号；
- 比较：`== != > < >= <=` 与 `eq ne gt lt ge le`；
- `contains`、`in`、`matches`（RE2 子集）；
- 字段：核心列 + JSON 标量/数组；
- IP/CIDR、端口/服务名、MAC、时间、字节；
- 位运算 `tcp.flags & mask`；
- 协议存在；
- `frame contains`（有 raw / ByteScan）。

### 6.2 回退（M2+）

- PCRE2 特性（lookaround、backreference、命名组）；
- 协议特定派生字段（RTT、吞吐、窗口缩放推导等）；
- 字段切片/复杂字节比较（M2 可进快路径）；
- 多值字段的复杂布尔组合；
- Wireshark 函数（`upper`、`lower`、`len` 等，若后续支持）。

### 6.3 明确不支持

- 修改捕获的过滤器（display filter 只读）；
- 捕获过滤器（BPF）语法混用（实时抓包设置里单独输入）；
- 依赖 Wireshark 本地化字符串的时间格式；
- 未安装/未启用协议字段；
- 宏/变量（Wireshark 新版本的 `${}` 等）。

---

## 7. 错误模型

```rust
pub enum FilterErrorKind {
    UnexpectedToken,
    UnknownField,
    FieldUnavailable,
    TypeMismatch,
    InvalidValue,
    InvalidRegex,
    UnsupportedOperator,
    UnsupportedFallback,
    QueryTimeout,
    QueryTooBroad,
}
```

| 码 | 场景 | 示例消息（zh-CN） |
|---|---|---|
| F001 | 语法错误 | `第 12 列：期望字段或 "("，实际是 ")"` |
| F002 | 未知字段 | `未知字段 "ip.srx"；你是不是想用 "ip.src"？` |
| F003 | 类型不匹配 | `字段 "tcp.port" 是端口类型，不能与字符串 "abc" 比较` |
| F004 | 值非法 | `"999.1.1.1" 不是合法 IPv4 地址` |
| F005 | 不支持运算符 | `字段 "http.host" 不支持 ">"；可用 "=="、"contains"` |
| F006 | 正则非法 | `正则语法错误：unclosed group` |
| F007 | 当前 tshark 无字段 | `当前 tshark 4.2 不包含 "tls.sni" 字段` |
| F008 | 查询过宽/超时 | `查询超过 10 秒；请增加过滤条件或提高超时` |
| F009 | 回退不可用 | `该过滤器需要 tshark 兼容模式；当前已关闭` |

- 每个错误带 `span: Range<usize>`，过滤栏用下划线标出。
- 错误消息本地化；技术细节（字段名、SQL）保留英文。
- AI 工具返回结构化的 `{code, message, span, suggestions}`。

---

## 8. 自动补全

### 8.1 字段

- 数据源：`Fields` 目录（272k 条）；启动先加载 Top 5k 常用字段，后台加载全部。
- 索引：按字段名排序的 `Vec` + 二分前缀；模糊匹配用 `nucleo-matcher` 或简单子序列评分。
- 展示：字段名（mono）、label、类型、父协议；常用字段置顶。
- 输入 `.` 时按父协议过滤；`ip.` → `ip.src`、`ip.dst`、`ip.addr`...
- 生成字段（`ip.addr`）合并展示，标注「生成」。

### 8.2 值

- 布尔：`true/false`；
- 端口：常用服务名 + 最近值；
- 协议：`-G protocols`；
- IP/MAC：最近值 / 当前选中包的值；
- HTTP method：GET/POST/PUT/DELETE/...；
- DNS type：A/AAAA/CNAME/MX/...；
- 枚举：`-G values`（按需）；
- 其他：`SELECT DISTINCT` 采样（200ms 防抖，LIMIT 50），仅核心列。

### 8.3 运算符

按字段类型：

- 数值/端口/时间：`== != > < >= <= in`；
- 字符串：`== != contains matches in`；
- IP/MAC：`== != in`；
- 布尔/位字段：`==`；
- 协议：裸字段、`!`。

### 8.4 语法高亮

Token 类型：字段、协议、关键字、运算符、字符串、数字、IP/MAC、括号、注释。颜色来自主题；错误区间红色波浪线。

---

## 9. 测试与对拍

### 9.1 单元测试

- Lexer：每个 token、转义、边界。
- Parser：优先级、结合性、错误恢复、span。
- 类型检查：每个 Kind 的合法/非法组合。
- SQL 编译：golden SQL（参数化）快照。
- 语义：多值、`!=`、CIDR、位掩码、时间、`contains`。
- 模糊测试：随机 token 序列不 panic、错误可读。

### 9.2 对拍测试

固定 pcap 语料（HTTP/DNS/TLS/TCP 重传/UDP/ARP/ICMP/IPv6），对每个表达式：

1. `tshark -Y "<expr>" -T fields -e frame.number` 得到期望集合；
2. SharkQL 编译 SQL 查询得到实际集合；
3. 断言集合相等；不等时输出 diff（前 20 个帧号）。

覆盖：

- 10 个 benchmark 过滤器；
- 每个运算符 × 每个类型；
- 多值字段；
- `!=` 的存在性语义；
- CIDR v4/v6；
- 时间边界；
- 空结果 / 全匹配。

### 9.3 性能基准

见 [DESIGN.md](DESIGN.md) 12.6。记录：

- 编译时间（µs）；
- SQL 执行时间（p50/p95）；
- 行查询 vs 计数；
- 回退比例；
- 查询计划是否走索引。

---

## 10. 未来扩展

- 过滤器宏/变量（`${my_filter}`）；
- 用户自定义函数（WASM）：`geoip_country(ip.src) == "CN"`；
- 保存过滤器集合 / 共享；
- 过滤器差异对比（A 与 B 的帧集合 diff）；
- 自然语言 → 过滤器（AI），带可编辑预览；
- 过滤器性能提示（“该条件未走索引，预计扫描 1M 行”）。

---

## 11. 参考语义速查

| 表达式 | 含义 |
|---|---|
| `tcp` | 帧中包含 tcp 协议 |
| `!tcp` | 帧中不包含 tcp |
| `tcp.port` | tcp 端口字段存在（源或目的） |
| `tcp.port == 80` | 源或目的端口为 80 |
| `tcp.port != 80` | tcp.port 存在，且源和目的都不是 80 |
| `ip.addr == 10.0.0.0/8` | 源或目的落在 10/8 |
| `ip.src == 10.0.0.1` | 仅源地址 |
| `frame contains 47:45:54` | 原始帧字节包含 `GET`（字节串，大小写敏感） |
| `http.host contains "a"` | Host 字段包含 a |
| `tcp.flags.syn == 1` | SYN 位为 1 |
| `tcp.flags & 0x02` | SYN 位置位（等价） |
| `frame.number in {1,2}` | 帧号 1 或 2 |
| `not (arp || icmp)` | 既不是 ARP 也不是 ICMP |
