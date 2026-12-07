# ADR-0001：协议解析交给 tshark 外部进程

- 状态：Accepted
- 日期：2026-12-01
- 决策者：SharkQL 设计组

## 背景

SharkQL 需要覆盖数百种协议，并且要与 Wireshark 的字段名、显示过滤器、流索引、Decode As 语义一致。自己实现协议解析器工作量不可控，且会不断落后于 Wireshark。

候选：

1. 链接 `libwireshark`；
2. 调用 `tshark` 可执行文件；
3. 使用 Rust 生态的解析库（pnet、gopacket 等）；
4. 自研解析器。

## 决策

**通过独立进程调用 `tshark`**，使用 `-T ek` 获取逐包结构化字段，使用 `-T pdml` 按需获取精确详情，使用 `-w` 同时落盘 pcapng。

- 不链接 libwireshark。
- 不自行解析任何网络协议；仅解析 pcap/pcapng **容器格式**用于偏移索引。
- 字段目录来自 `tshark -G fields`，不硬编码协议字段。
- 启动时 probe tshark 版本与能力；不满足最低版本时禁用导入并提示。
- 通过 Job Object / 进程组保证应用退出时子进程不残留。

## 后果

正面：

- 协议覆盖与 Wireshark 同步；字段/过滤器语义天然接近。
- GPL 隔离：SharkQL 不因链接而受 GPL 传染；tshark 作为独立程序分发/调用。
- 崩溃隔离：畸形包导致 dissector 崩溃时，UI 与 DuckDB 不受影响。
- 实现聚焦在数据工程、查询、UI、MCP/AI。

负面：

- 进程启动与管道/JSON 解析开销；需要处理背压。
- `tshark` 版本差异（字段名、EK 规则、CLI）需要兼容层与测试。
- 实时抓包依赖 tshark 的 `-w` + `-T ek` 兼容性；不兼容时需回退 dumpcap tee。
- 不捆绑 tshark 时，用户需自行安装 Wireshark。

## 备选方案

- **libwireshark**：协议覆盖最好，但 GPL 链接、ABI 不稳定、崩溃会拖垮进程；否决。
- **Rust 解析库**：覆盖有限，字段命名与 Wireshark 不一致，过滤器语义难对齐；否决。
- **自研**：工作量与维护成本不可接受；否决。

## 验证

- Wireshark 4.6.6 上验证 `-T ek`、`-T pdml`、`-G fields`、`-d`、`-i` + `-w` + `-T ek`。
- 集成测试固定 pcap + `tshark -Y` 对拍。
