# M1 / M2 实现说明

> 对应 [DESIGN.md](DESIGN.md) 的 M1（包查看 + 包过滤）与部分 M2。实现日期：2026-12-01。

## 已实现

- **插件内核**（`crates/kernel`）：`Context` 服务注入、`inject` 依赖唤醒、LIFO `effect`、类型化事件、插件失败隔离、诊断。
- **插件**：
  - `settings`：TOML 配置，语言/主题/tshark 路径/AI Provider 模板。
  - `dissector`：自动发现 `tshark.exe`（PATH / Program Files / 设置），执行 `tshark -T ek -x`，把 EK 行转换为 `FrameRow`。
  - `store`：DuckDB 建表、批量 Appender、查询、详情、原始字节、帧计数、关闭连接。
  - `filter`：Wireshark 显示过滤器子集 → 参数化 SQL。
  - `capture-manager`：打开 pcap/pcapng、后台导入、查询/详情 facade、关闭捕获。
  - `i18n`：zh-CN / en-US 运行时切换。
  - `workbench`：gpui-kit 窗口、包列表、过滤栏、详情面板、字节视图、设置页、状态栏。
- **UI**：包列表虚拟滚动、行选中、协议色、详情树、可折叠 Wireshark PDML 精确树、完整帧 Hex/ASCII 字节视图、选中协议/字段高亮、追踪 TCP 流、显示过滤器、设置页语言/主题切换、关闭捕获、AI Provider 设置模板。
- **等价 SQL 预览**：显示过滤器应用后展示参数内联的 SQL，并可一键复制到剪贴板。
- **设置页关闭**：右上「关闭」、底部「返回」、点击卡片外空白区域均可关闭；卡片内部点击不会误关闭。顶部栏不再放语言/主题快捷按钮。
- **过滤器**：`ip.addr`/CIDR、`tcp.port`/`udp.port`、`tcp.stream`、`tcp.flags.*`、`http.request.method`、`dns.qry.name`、`frame contains 47:45:54`、`tcp contains ...`、`frame.time`、`frame.time_relative`、`!(arp || icmp)`。
- **追踪 TCP/UDP 流**：存储 `tcp_payload` / `udp_payload`，按 `tcp.stream` / `udp.stream` 聚合客户端/服务器负载，独立页面显示 ASCII 文本与帧边界；详情栏右上入口，非打印字节显示为 `.`。
- **Shark 主题**：Dark/Light 品牌色（背景 `#0F141B`、橙色 `#FFA726`、列表/按钮/选中统一）。
- **CLI / 日志**：`sharkql.exe <capture>` 直接打开文件；Windows GUI 子系统不弹控制台，日志与 panic 写入 `%APPDATA%\SharkQL\logs\sharkql.log`。
- **验证**：`probe` 对 8 帧 fixture 的导入/过滤/字节/详情全部通过。

## 构建

```powershell
cargo build -p sharkql --bin sharkql
.\target\debug\sharkql.exe tests\fixtures\http_dns.pcap
```

DuckDB 使用 `download-lib` 预编译动态库；`apps/sharkql/build.rs` 会把 `duckdb.dll` 复制到 target 目录。`winresource` 写入 exe 图标与版本信息。

## 与 M0 设计的差异（有意简化）

| 设计 | 当前实现 | 后续 |
|---|---|---|
| 每捕获一个子作用域 | 单 `CaptureManager`，一次一个活动捕获；关闭会释放 DB 连接 | M2.x 引入 `ctx.fork()` 捕获作用域 |
| `layers JSON` | `VARCHAR` 存 EK JSON 文本 | M2.x 切 DuckDB JSON + 任意字段 SQL |
| pcap 偏移索引 | 不存偏移；`tshark -x` 的 `frame_raw` 直接入 BLOB | 后续可按需改回偏移索引以省空间 |
| DuckDB `bundled` C++ | `download-lib` 预编译动态库 | 发布时随包携带 DLL |
| 自定义 Shark 主题 JSON | `Theme::update` 直接注入品牌色 | 后续可导出为 JSON 主题 |
| TOML 插件目录 / 运行时注册 | 编译期插件 + 内置 i18n 字典 | M2.x 外置语言目录 |
| 单帧 PDML / 字段高亮 | 已实现：临时单帧 pcap + `tshark -T pdml`，字段 `pos/size` 高亮字节；PDML 中的帧号/相对时间按单帧生成 | M2.x 字段折叠、PDML 缓存、选区复制 |
| 实时抓包 | 未实现（按确认放 M5） | M5 |
| MCP / AI 对话 | 设置页只保存 Provider 配置 | M4 |

## 已知限制

- 关闭窗口时不会优雅终止正在运行的 tshark；文件导入通常在秒级完成，M2.x 加 Job Object / 进程树清理。
- 过滤错误只在过滤栏显示文本，未做字段自动补全/位置下划线。
- 详情树按 EK layer 平铺，未做 Wireshark 的子分组/字段偏移高亮。
- 字节视图固定 8 字节/行，始终显示完整帧；选中协议/字段按范围高亮，未支持选区复制、另存 bin、字段范围悬停提示。
- 精确树每次选中都启动一次 tshark PDML（约数百毫秒），未缓存；快速连点会产生多个临时进程，后续加请求取消/缓存。
- 精确树的 `frame.time_relative` 等单帧相对字段来自临时 pcap，不是原捕获的相对时间；帧号已回填。
- 追踪 TCP/UDP 流按 `stream` 聚合；TCP 已按 seq 去重/排序/标记缺口；只提供 ASCII/UTF-8 文本（非打印字节为 `.`），暂不支持 Hex/原始切换。
- 文件对话框已手工验证可正常选择 pcap；自动化脚本应使用文件名字段，而不是地址栏（地址栏回车会被系统关联程序接管）。

## 下一步（M2 继续）

1. 捕获子作用域 + Job Object 进程清理（为 M5 实时抓包铺路）。
2. PDML 缓存/请求取消 + Hex 选区复制。
3. 通用字段 JSON 查询 + 过滤对拍 + 自动补全。
4. 保存过滤器/颜色规则/列自定义。
5. 继续 M3：TCP seq 去重/乱序重组、会话统计、Decode As；M4 MCP + AI 对话。
