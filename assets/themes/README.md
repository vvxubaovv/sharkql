# SharkQL 主题资源

M1 计划提供两套内置主题，均为 gpui-kit 主题 JSON（兼容 `ThemeConfig` / `ThemeSet`）：

- `shark-dark.json` —— 默认，深色底 + 橙色强调；
- `shark-light.json` —— 浅色底 + 深橙强调。

用户主题放在 `%APPDATA%\SharkQL\themes\`，由 `ThemeRegistry::watch_dir` 热加载；损坏的主题回退到 `Shark Dark` 并提示。

## 品牌 Token

| Token | Shark Dark | Shark Light | 用途 |
|---|---|---|---|
| `background` | `#0F141B` | `#F7F9FC` | 应用背景 |
| `surface` | `#151C24` | `#FFFFFF` | 面板/卡片 |
| `surface_alt` | `#1B242E` | `#F2F5F9` | 斑马行/次级面板 |
| `border` | `#263241` | `#DDE3EA` | 分隔线 |
| `foreground` | `#F2F6FA` | `#0F141B` | 主文本 |
| `muted` | `#9EACBA` | `#5B6B7C` | 次要文本 |
| `accent` | `#FFA726` | `#E8890C` | 选中/焦点/品牌 |
| `accent_fg` | `#0F141B` | `#FFFFFF` | 强调前景 |
| `success` | `#3FB950` | `#1A7F37` | 成功 |
| `warning` | `#D29922` | `#9A6700` | 警告 |
| `danger` | `#F85149` | `#CF222E` | 错误 |
| `info` | `#58A6FF` | `#0969DA` | 信息 |
| `selection` | `#FFA72633` | `#FFA72633` | 选区 |
| `focus_ring` | `#FFA726` | `#E8890C` | 焦点环 |

## 映射到 gpui-kit ThemeConfig

- `background` / `foreground` / `border` / `muted.*` / `primary.*` / `secondary.*` / `accent.*` / `selection.background` / `ring` 等直接映射；
- `list.background` / `list.even.background` / `list.hover.background` / `list.active.background` 映射到包列表/Sidebar；
- `scrollbar.*` 使用低对比度，悬停加深；
- `tab.*` / `sidebar.*` / `title_bar.*` / `status_bar.*` 映射到 Workbench；
- 包列表协议色不放进主题 JSON，由 `packets` 插件的 `PacketColors` 按 light/dark 提供，避免主题作者必须理解协议语义。

## 对比度

- 正文/背景 ≥ 4.5:1；
- 选中/焦点/错误 ≥ 3:1；
- 颜色不是唯一信息载体：协议同时显示名称，专家信息同时显示图标/文字。

## 待办（M1）

- [ ] 从 gpui-kit 默认 dark/light 主题派生 `shark-dark.json` / `shark-light.json`
- [ ] 校验 JSON schema / `ThemeConfig` 反序列化
- [ ] 截图测试（列表、详情、设置、AI 面板）
- [ ] 用户主题错误提示与回退
