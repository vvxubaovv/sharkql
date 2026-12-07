# ADR-0007：pcap 文件作为字节权威，DB 只存偏移索引

- 状态：Accepted
- 日期：2026-12-01

## 背景

字节视图、单帧精确 PDML、导出子 pcap、Decode As 重解析都需要原始帧字节。把原始字节全部塞进 DuckDB 会显著放大存储，并让 `frame contains` 依赖 raw BLOB。

候选：

1. 每帧 `raw` BLOB 入库；
2. 只保留 pcap 文件，DB 存 `(offset, caplen)`；
3. 两者都存（默认 raw）；
4. 每次按需重新跑 tshark 提取。

## 决策

**pcap/pcapng 文件是字节权威；DB 存 `pcap_offset` / `pcap_caplen`**。

- 导入时用轻量容器索引器（pcap/pcapng 解析，不解析网络协议）建立帧偏移。
- 字节视图：`pread` 源文件。
- 单帧 PDML：提取该帧写临时 pcapng → `tshark -T pdml`。
- 导出子 pcap：按偏移写帧，不重新解析。
- Decode As：提取受影响帧 → 重新解析。
- 可选 `storage.inline_raw = true`：额外存 `raw` BLOB，换取 `frame contains` SQL 快路径与文件移动后的字节可用性；默认关闭。
- 无 raw 时 `frame contains` 走字节扫描服务：SQL 先筛候选，再 mmap/memchr 扫描。

## 后果

正面：

- DB 体积小，导入写放大低。
- 字节视图/PDML/导出精确且快，不依赖重新 dissect 全文件。
- 源文件缺失时可提示重新定位。
- raw 仍作为可选模式保留，兼顾便携与 SQL contains。

负面：

- 源文件被移动/删除时字节视图不可用；需要定位流程与文件校验。
- pcapng 多接口/字节序/时间戳分辨率解析增加复杂度。
- 实时捕获需在 tshark 写文件的同时增量索引。
- `frame contains` 无 raw 时不能直接走 SQL，需要 ByteScan 服务。

## 备选方案

- **raw 全部入库**：简单，但存储翻倍、导入变慢；作为可选模式保留，不作默认。
- **每次重跑 tshark 提取**：慢且不可接受；仅作为兜底。
- **只存 raw 不存 pcap**：失去原始文件可移植性，导出/PDML 仍需重建容器；否决。

## 验证

- pcap（LE/BE）与 pcapng（多接口、不同 tsresol）索引正确。
- 字节视图与 `tshark -x` 输出一致。
- 单帧 PDML 与 Wireshark 详情树一致。
- 源文件缺失/移动/修改的检测与提示。
