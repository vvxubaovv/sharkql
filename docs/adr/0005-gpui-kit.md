# ADR-0005：UI 使用 gpui-kit 0.11.x

- 状态：Accepted
- 日期：2026-12-01

## 背景

需要一个 Rust 原生、GPU 加速、跨平台、组件较完整的桌面 UI，支持 Dock、虚拟列表、输入、主题、图标、中文。

候选：

1. gpui-kit（GPUI + 组件层）；
2. 直接用 GPUI；
3. egui；
4. iced；
5. Tauri + Web；
6. Qt。

## 决策

使用 **gpui-kit 0.11.x** 作为 UI 基线，锁定 lockfile；M1 后再评估 0.12。

- 应用入口：`gpui_kit::application().run` + `gpui_kit::init(cx)` + `gpui_kit::open_window`。
- 使用其 Dock、Input、Button、Theme、Icon、Setting 等组件。
- 包列表不直接用通用 Table 的「全量行」模式，而是自定义虚拟列表 + SQL 窗口查询；必要时复用 gpui-kit 的 `virtual_list`/`list` 原语。
- 自定义 `Shark Dark` / `Shark Light` 主题 JSON，走 `ThemeRegistry`。
- 图标使用 `gpui-kit-assets` 的 Lucide 集合 + 自有品牌图标。
- 封装 `sharkql-ui` 适配层，减少 0.x API 变动对业务代码的影响。

## 后果

正面：

- 组件齐全，Dock/主题/图标/输入开箱即用。
- GPU 渲染，60fps 虚拟列表可达。
- Rust 单栈，无 WebView；与内核同线程，服务访问简单。
- 主题/本地化/字体可控。

负面：

- 0.x API 变动；锁定版本 + 升级 PR + 适配层。
- 编译时间长（GPUI + DuckDB）；CI 缓存 target。
- 通用 Table 不适合百万行；需要自定义包列表。
- 生态/文档相对年轻；遇到问题需读源码。

## 备选方案

- **直接 GPUI**：更底层、更自由，但 Dock/组件/主题要自建；否决为 v1。
- **egui**：成熟、快，但视觉/交互偏工具，Dock/表格定制成本高；否决。
- **iced**：Elm 架构，生态与组件不如 gpui-kit；否决。
- **Tauri**：Web 技术栈，包列表性能与内存不占优；否决。
- **Qt**：成熟但 Rust 集成/许可/打包复杂；否决。

## 验证

- 1M 行虚拟列表滚动 60fps。
- 中文/英文切换即时生效，无布局溢出。
- 主题切换无闪烁，Dock 布局可持久化。
- 0.11 → 0.12 升级评估清单。
