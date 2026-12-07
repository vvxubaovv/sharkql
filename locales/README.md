# 本地化目录

SharkQL 默认 `zh-CN`，可切换 `en-US`；目录按「语言 / 域」拆分，运行时注册、即时切换。

## 文件格式

`locales/<locale>/<domain>.toml`，使用带引号的 dotted key，避免 TOML 嵌套表歧义：

```toml
"packets.column.number" = "序号"
"filter.error.unknown_field" = "未知字段：{field}"
"status.packets" = "{shown} / {total} 个包"
```

- `{name}` 是占位符；复数使用 `_one` / `_other` 后缀，并传入 `count`。
- 缺失 key：回退 `en-US`；仍缺失显示 key 本身，并在开发模式记录 warning。
- 插件在 `apply` 中注册自己的域，卸载时自动移除；内置域随插件编译内嵌。

## 内置域

| 域 | 内容 |
|---|---|
| `app` | 应用标题、菜单、通用按钮、状态栏 |
| `packets` | 包列表、详情、字节、流追踪、会话 |
| `filters` | 过滤栏、语法错误、自动补全 |
| `settings` | 设置页、主题、语言、性能 |
| `errors` | 环境/导入/DB/tshark 错误 |
| `mcp` | MCP 设置、工具描述、审计 |
| `ai` | 助手 UI、Provider、审批 |
| `commands` | 命令标题与分类 |
| `themes` | 主题名称与描述 |
| `plugins` | 插件名称、描述、诊断 |

## 约定

- 协议字段名（`ip.src`、`tcp.flags.syn`）**不翻译**；label 可翻译。
- 过滤器关键字（`and`、`or`、`contains`、`eq`）不翻译。
- 错误消息本地化，技术细节（字段名、SQL、路径）保留原文。
- 新增文案必须同时提交 `zh-CN` 与 `en-US`；CI 检查 key 对齐。
- 伪本地化 `en-XA` 用于布局测试（开发构建）。
