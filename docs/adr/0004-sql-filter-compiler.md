# ADR-0004：显示过滤器编译为 SQL，并提供 tshark 回退

- 状态：Accepted
- 日期：2026-12-01

## 背景

Wireshark 显示过滤器是用户最熟悉的查询语言。SharkQL 需要：

- 兼容语法与语义；
- 利用 DuckDB 的列式/索引/聚合获得性能；
- 对无法表达的表达式给出明确行为，而不是错误结果。

候选：

1. 每次过滤调用 `tshark -Y`；
2. 在 Rust 里对 `layers` JSON 逐包求值；
3. 解析为 AST，编译为 DuckDB SQL；
4. 自研查询引擎。

## 决策

**解析 Wireshark display filter 为 AST，类型检查后编译为参数化 DuckDB SQL**。

- 高频字段有强类型列；其余字段走 `layers` JSON。
- 生成字段/别名（`ip.addr`、`tcp.port`、`eth.addr`）显式展开。
- 语义按 Wireshark 对拍：多值、`!=`、CIDR、位掩码、时间。
- 不支持的语法：M1 报错；M2 可选 `tshark -Y` 兼容回退，UI 明确标注。
- SQL 只由编译器生成，值参数化，字段白名单。

## 后果

正面：

- 常见过滤器走列式执行，可利用索引、zone map、向量化。
- 计数、聚合、会话统计可以复用同一套 SQL 能力。
- SQL 可 `EXPLAIN`、可给 AI 解释、可缓存。
- 与 DuckDB 的解耦：未来换存储只改编译器后端。

负面：

- Wireshark 语义细节多（多值、`!=`、位字段、PCRE），需要大量对拍测试。
- 冷门字段走 JSON，性能低于核心列。
- PCRE2 与 DuckDB RE2 有差异，需要回退。
- 编译错误消息需要精心设计，否则用户不如直接用 tshark。

## 备选方案

- **tshark -Y 每次**：语义最准，但大文件重复 dissect 慢，无法利用索引；否决为默认，保留回退。
- **Rust 逐包 JSON 求值**：避免 SQL 语义差异，但百万行慢、无索引、内存高；否决。
- **自研引擎**：重复 DuckDB 能力；否决。

## 验证

- 固定 pcap 上，对支持子集与 `tshark -Y` 的帧集合对拍 ≥ 95%。
- 10 个 benchmark 过滤器达到性能目标。
- 不支持语法在 UI 中有明确错误/回退标识。
