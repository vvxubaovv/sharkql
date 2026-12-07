# 架构决策记录（ADR）

记录 SharkQL 中难以逆转、影响面大的技术决策。格式：背景 → 决策 → 后果 → 备选方案。

| 编号 | 决策 | 状态 |
|---|---|---|
| [0001](0001-tshark-external.md) | 协议解析交给 tshark 外部进程 | Accepted |
| [0002](0002-duckdb-per-capture.md) | 每个捕获一个内嵌 DuckDB 文件 | Accepted |
| [0003](0003-cordis-plugin-kernel.md) | 采用 Cordis 风格插件内核 | Accepted |
| [0004](0004-sql-filter-compiler.md) | 显示过滤器编译为 SQL，并提供 tshark 回退 | Accepted |
| [0005](0005-gpui-kit.md) | UI 使用 gpui-kit 0.11.x | Accepted |
| [0006](0006-mcp-as-capability-surface.md) | MCP 作为统一能力面，AI 是其客户端 | Accepted |
| [0007](0007-pcap-bytes-source.md) | pcap 文件作为字节权威，DB 只存偏移索引 | Accepted |

## 待补充

- 0008：本地化方案（自研 catalog vs Fluent）
- 0009：实时抓包停止/落盘策略
- 0010：Decode As 的帧级覆盖
- 0011：并行导入
- 0012：WASM 插件与权限

新增 ADR 时复制任意一篇的格式，编号递增；被推翻的决策保留原文，状态改为 `Superseded by NNNN`。
