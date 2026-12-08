# M4 实现说明：MCP + AI 助手

> 对应 [DESIGN.md](DESIGN.md) 第 10/11 章。当前是 M4 垂直切片：本机 MCP Server、stdio bridge、内置 AI 助手和共享工具注册表。

## MCP Server

- 插件：`crates/mcp`，提供 `mcp.runtime` / `mcp.tools` / `mcp.status` 服务。
- 监听：`http://127.0.0.1:8787/mcp`，只绑定 loopback。
- 协议：JSON-RPC 2.0，`initialize` / `ping` / `tools/list` / `tools/call`。
- 鉴权：`Authorization: Bearer <token>`。
- Token：`%APPDATA%\SharkQL\mcp-token`（启动时生成 256-bit hex；设置页只显示掩码，完整值在文件）。
- 响应头：`Mcp-Session-Id: sharkql-local`；未知工具返回 `isError` 的工具结果，未知方法返回 `-32601`。
- 请求体上限 4 MB；工具结果截断后再返回。

### 工具（全部只读）

| 工具 | 参数 | 返回 |
|---|---|---|
| `capture_stats` | — | 帧数、总字节数、协议分布 |
| `capture_info` | — | 当前捕获路径、帧数、是否导入中 |
| `packet_query` | `filter`、`limit`（≤50）、`offset` | 帧号、时间、源/目的、协议、长度、Info、stream |
| `packet_get` | `frame_no` | EK 协议字段树（最多 200 字段/层） |
| `stream_follow` | `protocol`（tcp/udp）、`stream_id` | 重组文本、方向、帧号、缺口 |
| `filter_check` | `filter` | 过滤器是否可执行、匹配数、耗时 |

不提供 shell、文件读写、SQL 写、插件安装、写 UI 工具。

### stdio bridge

独立二进制 `sharkql-mcp.exe`：逐行读 stdin JSON-RPC，转发到 HTTP，写回一行 JSON；Token 自动从 `%APPDATA%\SharkQL\mcp-token` 读取。

```json
{
  "mcpServers": {
    "sharkql": {
      "command": "F:\\path\\to\\sharkql-mcp.exe"
    }
  }
}
```

也支持 `--url` / `--token` / `SHARKQL_MCP_TOKEN`。

## AI 助手

- 入口：顶部栏「AI 助手」打开右侧全高边栏；边栏从顶部栏下方开始，不占用包详情位置，包列表和包详情始终可见。布局参考本地 xcord：标题/模型、复制对话/新对话/设置/关闭、捕获上下文栏、建议问题、多行输入和底部发送。
- 输入框支持 `Ctrl+Enter`/`Cmd+Enter` 发送；普通 Enter 换行。
- 布局可拖动：AI 边栏左边缘左右拖动调整宽度（300–620px）；包详情树与字节视图之间的分隔线上下拖动调整高度（120–520px）。
- AI 回复按 Markdown 渲染（标题、列表、引用、代码块、行内代码/粗体/斜体/链接、分隔线），工具结果仍按等宽纯文本显示。
- Provider：设置页的 OpenAI-compatible Base URL / 模型 / API Key；API Key 保存到 Windows Credential Manager（keyring `windows-native`）。未点保存时发送会用设置页当前值兜底保存；自动去除 `Bearer ` 前缀和首尾空白。
- 请求失败会显示 HTTP 状态和响应体，例如 401 的具体错误，而不是只显示端点 URL。
- 流程：system prompt → 模型（`/chat/completions`）→ 若返回 `tool_calls`，调用同一 `McpTools` → 工具结果作为 `role=tool` 回传 → 最多 5 轮。
- 工具结果截断 20,000 字符后回传；包内容在 system prompt 中明确为不可信数据。
- 非流式；没有取消按钮；上下文暂不裁剪。
- 没有配置 Provider 时仍可打开面板，但请求会显示错误；MCP 外部客户端不受影响。

## 验证

```text
POST /mcp initialize                  -> protocolVersion 2025-06-18
POST /mcp tools/list                  -> capture_info, capture_stats, packet_query, packet_get, stream_follow, filter_check
POST /mcp packet_query tcp.port == 80 -> 7 rows
POST /mcp stream_follow tcp 0          -> client 85 bytes + server 114 bytes
stdio bridge capture_info              -> frames=8
AI mock provider                       -> tool_calls capture_info -> frames=8 -> final answer
```

## 等价 SQL 预览

- 显示过滤器应用后，在输入框下方展示参数已内联的等价 SQL（`SELECT * FROM frames WHERE ... LIMIT 1000`），支持「复制 SQL」。
- 这只是预览；实际执行仍使用参数化 SQL + `LIMIT/OFFSET`。
- SQL 查询模式已移除，包列表与详情只走显示过滤器路径。

## 已知限制

- 只有 `POST /mcp`；未实现 `GET /mcp` SSE 通道、会话过期、审计日志。
- 设置页不提供端口修改（`SHARKQL_MCP_PORT` 可覆盖）；不提供 Token 重置按钮。
- 没有外部写工具，也没有 AI 写 UI 操作；因此还没有确认对话框/ACL 分级。
- AI 非流式、无取消、无上下文裁剪、无对话持久化。
- MCP 工具调用直接跑在 HTTP 线程，DuckDB 查询与 UI 查询共用连接锁。
- Token 文件是普通用户文件，未额外设置 Windows ACL；依赖 `%APPDATA%` 的用户目录权限。
- 工具结果可能包含包内容；AI 侧提示注入防护是 prompt 级，不是强隔离。

## 下一步

1. MCP：SSE GET、会话过期、审计日志、Token 重置、端口设置。
2. AI：流式响应、停止/取消、上下文裁剪、工具调用卡片折叠。
3. 写工具：`ui_apply_filter` / `ui_select_packet`，带确认与 ACL。
4. 继续 M3：Decode As、会话统计、会话级过滤。
