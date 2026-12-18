# SharkQL

> 用 SQL 重新定义抓包分析。像 Wireshark 一样看包，像数据库一样查包。

![SharkQL icon](assets/icons/sharkql-256.png)

SharkQL 是一个 Rust + GPUI Kit 构建的桌面网络包分析工具。它不自己实现协议解析器：**tshark 负责解析，DuckDB 负责存储，SQL 负责查询与过滤**。应用采用 Cordis 风格的「一切皆插件」架构，内置 MCP Server 与 AI 助手。

SharkQL 是独立程序：不链接、不依赖 xcord 的运行时或 crate；仅借鉴其 Cordis 风格的插件架构思路。MCP 能力与 AI 助手也属于 SharkQL 自身，可与任意兼容客户端配合使用。

> 当前阶段：**M4 完成（垂直切片）**（2026-12-01）。M1 垂直切片已完成；M2 已加入字节视图、Wireshark PDML 精确树与字段字节高亮、`frame/tcp contains`、`frame.time` 过滤、Shark 品牌明暗主题、关闭捕获清理。M3 已落地 TCP/UDP 流追踪与 TCP seq 重组；M4 已落地 loopback MCP Server、stdio bridge 与内置 AI 助手。Decode As、会话统计、MCP SSE/审计仍待补。

## 核心设计

| 层 | 选型 | 职责 |
|---|---|---|
| UI | [gpui-kit](https://gpui-kit.com) 0.11.x | 窗口、Dock、表格、输入、主题、图标 |
| 插件内核 | 自研 `sharkql-kernel`（Cordis 思想） | 服务注入、效果、事件、依赖图、作用域、热重载 |
| 协议解析 | `tshark` 外部进程 | pcap/pcapng 解析、字段树、流索引、Decode As |
| 存储 / 查询 | 内嵌 DuckDB | 列式存储、SQL 过滤、聚合、流重组数据 |
| 能力接口 | MCP（Model Context Protocol） | 同一套工具同时服务外部 AI 客户端与内置助手 |
| AI | OpenAI-compatible API | 流式对话、工具调用、解释包 / 生成过滤器 |

## 当前实现（M1 + M2 切片）

![SharkQL M2](docs/sharkql-m2.png)

![可折叠精确树与层级字节高亮](docs/sharkql-tree.png)

![设置页](docs/sharkql-settings.png)

![追踪 TCP 流](docs/sharkql-follow.png)

![显示过滤器与等价 SQL](docs/sharkql-sql.png)

![AI 助手右侧全高侧边栏与包列表同屏](docs/assistant-dock.png)

![AI 回复 Markdown 渲染](docs/assistant-markdown.png)

> AI 截图使用本地 mock Provider 验证 `tool_calls` 链路；实际使用时在设置页配置 OpenAI-compatible Provider。

```text
tshark -T ek ──► engine: EK → FrameRow ──► DuckDB frames
                                              │
UI: gpui-kit 包列表 / 详情 ◄── SQL: filter 编译 + 查询
```

已落地：

- `sharkql-kernel`：服务注入、依赖唤醒、LIFO effect、类型化事件、失败隔离。
- 插件：`settings`、`dissector`、`store`、`filter`、`capture-manager`、`i18n`、`workbench`。
- 文件导入（`pcap` / `pcapng`），tshark 自动发现；不支持实时抓包（按确认放 M5）。
- 包列表（虚拟列表）、选中包详情（按 EK layers 分组，默认显示）、状态栏；双击帧可显示/关闭包详情。
- 包详情会带同一 TCP/UDP 流的上下文重新解析，适配 tshark 能识别的各类跨段/有状态协议（HTTP、TLS、MySQL、其他数据库协议等）；EK 回退树按实际协议层动态生成，不再限制协议白名单，并支持协议内嵌协议。
- 包列表分页加载：每页 256 帧，按可见区域按需加载并预取前后页，离开可见窗口的页会释放；可无限滚动到最后一帧，不再受 20000 帧限制。
- 过滤器：`ip.addr` / CIDR、`tcp.port` / `udp.port`、`tcp.stream`、`tcp.flags.*` / `tcp.flags.reset`、`tcp.analysis.retransmission` / `fast_retransmission` / `spurious_retransmission` / `out_of_order` / `flags`、`http.request.method`、`dns.qry.name`、`frame contains 47:45:54`、`tcp contains ...`、`frame.time_relative <= 0.1`、`!(arp || icmp)` 等；错误显示在过滤栏。 裸协议名（如 `mysql`、`quic`、`json`）直接查询数据库中的协议列表，不再调用 tshark。
- 显示过滤器应用后展示参数已内联的等价 SQL，并支持一键复制；SQL 查询模式已移除。
- 过滤器输入支持回车直接应用；输入字段前缀时显示语法提示（如 `i` 提示 `ip`，`ip.` 提示 `ip.addr` 等）并可点击补全；最近成功的过滤器自动保存为历史下拉列表，点击历史只填入输入框、不立即应用，支持逐条删除。应用过滤时同一时间只运行一个查询，可查看实时耗时并点击「中断」取消；tshark 后台解析不再设置超时。
- 任意 tshark 显示字段过滤：DuckDB 可直接表达的字段继续走 SQL；其余简单单协议正向过滤器先按协议统计候选帧：不超过 20000 帧时从数据库 raw 生成临时 pcapng，超过 20000 帧或表达式含 OR/NOT/混合协议等复杂条件时直接对原始抓包文件执行 tshark；匹配帧号再回 DuckDB 排序分页。不新增数据库字段、不增大数据库；原始抓包文件缺失时，需要原文件的路径会明确报错。
- tshark 外部过滤的匹配帧号会缓存（只缓存帧号，不缓存帧行），翻页时复用同一匹配集合，避免每页重跑 tshark。
- 字节视图：始终显示完整帧的 Hex + ASCII；选中精确树中的协议/字段后，对应 `pos/size` 字节用橙色高亮。
- Wireshark 精确树：协议行同层显示（Frame、Ethernet、IP、TCP/HTTP），字段缩进一层；默认全部协议折叠，生成精确树期间显示解析状态、不会先展开再收起；展开/折叠只影响该协议的字段，不收起其他协议；点击协议或字段同时选中并按范围高亮字节，15 秒超时保护。
- 追踪 TCP/UDP 流：右键任意 TCP/UDP 包，在包列表右键菜单中追踪该流；流内容在独立窗口打开，同时主窗口自动应用 `tcp.stream == N` / `udp.stream == N` 过滤器。
- 包列表右键菜单（浮层）：显示/关闭包详情；追踪 TCP/UDP 流；作为过滤器应用源/目的 IP+端口、流、协议、仅 IP、仅端口；复制源/目的地址和帧信息；带二级菜单的项在最右侧显示 `>` 图标。
- MCP Server：`127.0.0.1:8787/mcp`，Bearer Token（`%APPDATA%\SharkQL\mcp-token`），工具 `capture_info`、`list_windows`、`switch_window`、`capture_stats`、`conversation_list`、`problem_summary`、`sql_query`、`packet_locate`、`apply_display_filter`、`packet_query`、`packet_get`、`stream_follow`、`filter_check`；全部参数校验、12 秒超时、panic 兜底，输出有上限。
- 多标签页与多窗口：顶部标签栏支持新建、关闭、切换和用鼠标拖动重排标签页；每个标签页拥有独立的捕获会话、过滤器、分页缓存和 AI 对话。把标签拖出窗口即可拉出新窗口，拖到另一个 SharkQL 窗口上即可合并过去；窗口仅剩一个标签页被拖走时会自动关闭。MCP 的 `list_windows` / `switch_window` 可查看并切换当前前台捕获。
- stdio bridge：`sharkql-mcp.exe`，把 MCP stdio 客户端桥接到运行中的应用。
- AI 助手：顶部栏右侧全高侧边栏，不占用包详情位置；聊天时包列表和包详情都保持可见；含复制对话、新对话、捕获上下文栏、多行输入、`Ctrl+Enter` 发送、Markdown 回复渲染；AI 栏宽度与详情/字节分隔线均可拖动；OpenAI-compatible Provider + 工具调用循环；与外部 MCP 客户端共享同一套 `McpTools`。
- 设置页关闭：右上「关闭」、底部「返回」，或点击卡片外空白区域；点卡片内部不会误关闭。
- Shark Dark / Light：品牌背景 `#0F141B`、橙色 `#FFA726` 强调，按钮/选中/列表都使用品牌色。语言/主题只在设置页切换，顶部栏不再放快捷按钮。
- 关闭捕获：关闭 DuckDB 连接、清空列表/详情，回到欢迎页。
- 拖放打开：可以从 Windows 资源管理器把一个抓包文件直接拖入 SharkQL 窗口打开；在设置页拖入同样会打开抓包。
- 设置页：tshark 路径。AI Provider 模板（DeepSeek/OpenAI/Ollama/Custom）。Base URL、模型、API Key（Windows 凭据管理器）。保存 tshark 路径后立即重新探测，不需要重启。
- 捕获缓存：按源文件规范路径 + 大小 + mtime 生成稳定 DuckDB 缓存；同一文件再次打开直接复用，不再重新跑 tshark。
- 包缓存目录可在设置页用系统文件夹选择器修改，默认 `%LOCALAPPDATA%\SharkQL\captures`；修改后新打开的抓包使用新目录。
- 帧时间显示格式可在设置页配置：默认保持 `HH:mm:ss.SSSSSS`，支持 `YYYY/MM/DD HH:mm:SS`、`YYYY-MM-DD HH:mm:ss.SSS` 等格式，设置页附带示例和可用占位符提示；时间列宽度会自动适应格式。
- MCP 监听端口可在设置页配置（默认 8787，仅监听 127.0.0.1）；保存后立即重启 MCP 服务，运行状态和绑定错误显示在设置页。
- 导入管线：tshark 只输出 SharkQL 需要的字段（`-T fields`），Rust 从 pcap/pcapng 文件按顺序直接读取原始帧字节；字段行交给 4 个并行 worker 解析，再按帧序以 4096 帧批次交给独立 DuckDB 写线程异步写入；内存中只保留有界批次队列（默认容量 2 个批次，可用 `SHARKQL_IMPORT_BATCH_QUEUE` 调整），解析与入库重叠且不会随抓包大小无限增长；不支持的抓包格式自动回退到 EK JSON 解析。导入期间 DuckDB 自动 checkpoint 阈值调高到 8GB，只在导入完成时执行一次显式 CHECKPOINT，避免大文件导入中途的秒级停顿。
- 导入体积优化：数据库保留 `raw`（`frame contains` 需要）与过滤/列表元数据，不再保存整棵 EK `layers`、`tcp_payload`/`udp_payload` 和冗余 `cap_len`；Follow 从 `raw` 按 TCP/UDP 头部解析 payload 并继续自研 seq 重组；详情树按需从同一流上下文 pcap 生成。DuckDB 启用 zstd，缓存版本 `v8`。
- 导入进度：状态栏显示已导入帧数、按源文件大小估算的百分比和进度条。
- 包列表：信息列使用弹性宽度，窗口较窄时优先保证 SYN/ACK/FIN 等 TCP 标志可见。
- 包列表列头可点击排序：帧号、时间、源、目的、协议、长度，支持升序/降序，排序在 SQL 层执行并保留过滤器。
- AI 可操控界面：`packet_locate` 支持帧号、ISO 时间或 `HH:MM:SS` 时刻定位并选中帧；`apply_display_filter` 直接把过滤器应用到包列表。
- MCP 健壮性：所有工具参数严格校验并返回可修正的错误提示；每次调用有 12 秒超时、panic 兜底和开始/结束日志，不会卡死 MCP 或 AI 循环。
- `sql_query`：只允许单条只读 SELECT/WITH，拒绝写操作、PRAGMA、外部文件函数和多语句；最多返回 200 行并标记 `truncated`。
- AI 对话支持连续多轮；发给 Provider 的系统提示始终只有一份。
- AI 消息内容支持鼠标拖选、`Ctrl+A`、`Ctrl+C` 复制（Markdown 段落和代码块同样可选择）；发送消息或输入文字后自动滚动到底部，向上滚动暂停跟随、回到底部恢复。
- AI Provider 使用 SSE 流式解析，兼容一次性 JSON；消息按 OpenAI 标准形状发送（不发送空 content、name、reasoning_content 等非标准字段）。AI 工具轮数可在设置页配置，默认 64，范围 1-256；HTTP 180 秒超时。
- 顶栏不再重复放「打开捕获」；从欢迎页打开，关闭当前捕获后可重新打开。
- 命令行直接打开：`sharkql.exe path\to\capture.pcapng`。
- Windows GUI 子系统：不弹出黑色控制台窗口；日志写入 `%APPDATA%\SharkQL\logs\sharkql.log`。

## 运行产物

本机已打包一个可直接运行的 Windows x64 开发构建：

```text
dist\SharkQL-M4-win64.zip        # 28 MB，Release 优化版，解压即用
dist\sharkql-m4-win64\
  sharkql.exe
  sharkql-mcp.exe                # MCP stdio bridge
  duckdb.dll                     # 必须和 sharkql.exe 同目录
  RUN.md
  fixtures\http_dns.pcap
```

运行：

```powershell
cd dist\sharkql-m4-win64
.\sharkql.exe .\fixtures\http_dns.pcap
```

这是 Release 构建，不是安装包；需要本机已安装 Wireshark/tshark。启动时不再调用 `where` / `tshark -v`，改为进程内 PATH 扫描，避免控制台窗口闪烁。

## 启动优化

- 启动路径不再执行 `where tshark` 和 `tshark -v`：改为进程内扫描 `PATH`、`TSHARK_PATH` 和常见安装目录，避免黑窗口闪烁与额外进程启动。
- `duckdb.dll` 使用 Windows delay-load：欢迎窗口启动时不加载 62 MB DLL，打开捕获时才加载。
- 提供 Release 构建；本机同一 fixture 的热启动窗口时间约 **0.5 s**，首次启动可能因系统扫描 DLL 稍慢。
- MCP Server 启动只绑定 loopback；包列表/详情只在打开捕获后初始化。
- 日志写入文件，GUI 子系统无控制台。

## 日志

应用使用 Windows GUI 子系统启动，不显示控制台。`env_logger` 输出和 panic 信息都会追加到：

```text
%APPDATA%\SharkQL\logs\sharkql.log
```

排查启动/GPU/插件问题时先看这个文件。日志目前不自动轮转，需要时可删除后重启。

## 构建与运行

```powershell
# 依赖：Rust 1.92+、Wireshark/tshark 4.2+
cargo build -p sharkql --bin sharkql
cargo build -p sharkql --bin sharkql-mcp   # MCP stdio bridge

# DuckDB 使用预编译动态库（download-lib），构建脚本会把 duckdb.dll
# 复制到 target/debug（或 release）与 deps；若未复制：
#   Copy-Item target\debug\build\libduckdb-sys-*\out\duckdb.dll target\debug\

.\target\debug\sharkql.exe tests\fixtures\http_dns.pcap
```

无 UI 的导入/过滤冒烟测试：

```powershell
cargo run -p sharkql --bin probe -- tests/fixtures/http_dns.pcap
```

期望输出：8 帧；`tcp.port == 80` 7 帧、`ip.addr == 10.0.0.1` 8 帧、`tcp.flags.syn == 1` 2 帧、`tcp.port != 80` 0 帧。

## 等价 SQL 预览

过滤栏执行显示过滤器后，下方会展示参数已内联的等价 SQL，并提供「复制 SQL」按钮，例如 `tcp.port == 80` 显示为：

```sql
SELECT * FROM frames WHERE (ip_proto = 6 AND (src_port = 80 OR dst_port = 80)) LIMIT 1000
```

这只是**预览**：实际执行仍使用参数化 SQL + `LIMIT/OFFSET`。SQL 查询模式已移除，包列表和详情始终使用同一套显示过滤器路径。

## MCP 与 AI

MCP Server 随 GUI 启动，只监听 `127.0.0.1:8787`：

```text
POST http://127.0.0.1:8787/mcp
Authorization: Bearer <token>
```

Token 在 `%APPDATA%\SharkQL\mcp-token`，设置页只显示掩码；可用 `SHARKQL_MCP_PORT` 覆盖端口。

外部 stdio 客户端配置：

```json
{
  "mcpServers": {
    "sharkql": {
      "command": "F:\\path\\to\\sharkql-mcp.exe"
    }
  }
}
```

工具：`capture_info`、`capture_stats`、`packet_query`、`packet_get`、`stream_follow`、`filter_check`。

AI 助手在顶部栏「AI 助手」打开右侧全高侧边栏，包列表和包详情保持可见；Provider/模型/Key 在设置页配置。它和外部 MCP 客户端共用同一套 `McpTools`，通过 OpenAI-compatible `tool_calls` 循环调用。

## 为什么可能比 Wireshark 过滤更快

不是「所有过滤器都更快」，而是在明确定义的场景里更快：

- 解析只做一次，过滤不再重新 dissect；
- 高频字段物化为强类型列，利用 DuckDB 的向量化执行、zone map、压缩和索引；
- 只取可视窗口（keyset pagination），不物化全部结果；
- 会话统计、Top Talkers、协议分布等聚合走 SQL，而不是逐包遍历；
- 超大包（超过内存）可以 out-of-core 查询；
- 不支持的过滤器显式回退到 `tshark -Y`，并在 UI 标注，不伪装成快路径。

基准目标、测试语料和验收门槛见 [DESIGN.md](docs/DESIGN.md) 的性能章节。

## 文档

- [架构设计：一切皆插件](docs/ARCHITECTURE.md) — 插件内核、作用域、服务、事件、效果、线程模型、插件清单
- [M1/M2 实现说明](docs/M1-IMPLEMENTATION.md) — 已实现范围、与设计的差异、已知限制
- [M4 实现说明](docs/M4-IMPLEMENTATION.md) — MCP Server、stdio bridge、AI 助手、安全边界
- [产品与系统设计](docs/DESIGN.md) — 功能、tshark/DuckDB、过滤引擎、UI、本地化、主题、MCP、AI、性能、路线图
- [显示过滤器设计](docs/FILTER.md) — 语法、类型、语义、SQL 编译、兼容性与回退
- [DuckDB Schema](docs/schema.sql) — 捕获库与应用库的建表语句
- [UI 线框图](docs/ui-wireframe.svg) — Shark Dark 主界面布局
- [架构决策记录](docs/adr/) — 关键技术选型的背景与取舍

## 目标平台

- **Windows 10/11 x64**：首发平台（Npcap + Wireshark/tshark）
- macOS / Linux：架构不依赖平台，M2 之后逐步支持

## 依赖

- Rust 1.92+（本机验证 1.96.1）
- Wireshark / tshark 4.2+（本机验证 4.6.6）
- Windows 抓包需要 Npcap（随 Wireshark 安装）

SharkQL 不捆绑 tshark。Wireshark/tshark 以独立进程方式调用，遵循其 GPL-2.0 许可；详见设计文档的打包与许可章节。

## 品牌资源

- 源文件：`assets/icons/sharkql.svg`
- Windows 图标：`assets/icons/sharkql.ico`
- 多尺寸 PNG：`assets/icons/sharkql-{16,32,48,64,128,256,512}.png`
- 设计预览：`assets/icons/sharkql-preview.png`

图形语义：圆角鲨鱼鳍 / 问号形状的 `Q`，橙色查询尾巴，深色底。主色 `#FFA726`，背景 `#0F141B`，前景 `#F2F6FA`。

## License

SharkQL 采用 **MIT OR Apache-2.0** 双许可。你可以任选其一：

- [MIT License](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)

`tshark` / Wireshark 是独立进程，遵循其 GPL-2.0 许可；本项目不链接、不打包它们。
