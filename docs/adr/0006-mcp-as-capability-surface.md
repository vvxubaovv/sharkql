# ADR-0006：MCP 作为统一能力面，AI 是其客户端

- 状态：Accepted
- 日期：2026-12-01

## 背景

需求同时包含「MCP 能力」与「AI 助手」。常见做法是给 AI 单独写一套工具，再给 MCP 写一套适配层，导致能力重复、权限不一致、测试翻倍。

候选：

1. AI 直连内部服务；MCP 单独暴露一套；
2. 只做 MCP，不做内置 AI；
3. MCP 工具注册表作为唯一能力面，内置 AI 通过同一注册表调用；
4. 只做内置 AI，不做 MCP。

## 决策

**MCP 工具/资源注册表是唯一能力面**：

- 每个插件注册 `ToolSpec`（name、schema、read_only、destructive、scope、handler）。
- 外部客户端通过 Streamable HTTP（127.0.0.1:8787）调用；`sharkql-mcp` stdio bridge 转发。
- 内置 AI 通过同一个注册表调用，工具执行也在 UI 线程。
- 写工具默认只读；外部客户端默认禁止写；内置助手需用户开关 + 单次确认。
- 鉴权：Bearer Token（本机文件，ACL）；无 CORS；拒绝非空 Origin；限额与审计。
- SQL 工具只读连接 + 语句白名单 + 禁用外部访问。

## 后果

正面：

- 一套能力、两套入口，行为一致。
- 外部客户端与内置助手共享测试、schema、权限。
- 新增插件工具自动对两者可用。
- MCP 可独立于 AI 使用；AI 可替换模型/离线。

负面：

- MCP 规范演进（Streamable HTTP、版本协商）需要跟进。
- 工具在 UI 线程执行，长任务需要异步 + oneshot，避免阻塞。
- 写操作审批/审计增加复杂度。
- 本机 HTTP 端口带来安全面；用 loopback + token + Origin 检查缓解。

## 备选方案

- **AI 直连服务**：实现快，但 MCP 能力重复、权限不一致；否决。
- **只做 MCP**：没有内置助手，用户体验不足；否决。
- **只做内置 AI**：无法接入 Claude/Cursor 等生态；否决。
- **stdio only**：兼容性好但无法同时服务多客户端/远程；用 bridge 兼顾，HTTP 为主。

## 验证

- MCP Inspector / Claude Desktop / Cursor 完成 `initialize`、`tools/list`、`tools/call`、`resources/read`。
- stdio bridge 端到端。
- 未授权请求 401；带 Origin 请求被拒绝；SQL 写语句被拒绝。
- 内置 AI mock SSE 完成一次工具调用闭环。
