# SharkQL 架构设计：一切皆插件

> 状态：M0 设计稿 · 适用版本：0.1 · 最后更新：2026-12-01
>
> 关联文档：[产品与系统设计](DESIGN.md) · [显示过滤器](FILTER.md) · [DuckDB Schema](schema.sql)

本文描述 SharkQL 的插件内核与整体架构。产品功能、tshark/DuckDB 细节、UI、MCP/AI 与性能目标见 [DESIGN.md](DESIGN.md)。

---

## 1. 设计原则

SharkQL 借鉴 [Cordis](https://cordis.js.org/) 的元框架思想：**应用不是一组互相调用的模块，而是一个由依赖关系驱动的插件集合**。插件提供能力（service）、消费能力、监听事件、注册可撤销的效果（effect）。内核只负责服务容器、事件总线、依赖图和生命周期。

### 1.1 Cordis 概念映射

| Cordis / Koishi | SharkQL（Rust） | 说明 |
|---|---|---|
| `ctx.plugin(plugin)` | `ctx.plugin(PluginImpl)` | 注册插件，依赖满足时启动 |
| `ctx.provide(name, value)` | `ctx.provide::<T>(key, value)` | 强类型服务，按稳定字符串键查找 |
| `ctx.get(name)` | `ctx.require::<T>(key)` | 查找服务，沿作用域链向上 |
| `inject: ['database']` | `fn inject(&self) -> &'static [ServiceKey]` | 声明依赖，内核据此调度 |
| `ctx.on('event', cb)` | `ctx.on::<E>(handler)` | 按 Rust 类型订阅，自动注销 |
| `ctx.emit(...)` | `ctx.emit(&event)` | 当前作用域内分发 |
| `ctx.effect(dispose)` | `ctx.effect(label, dispose)` | LIFO 清理，资源不泄漏 |
| fiber 状态 | `PluginState::{Pending, Loading, Active, Failed, Unloading, Disposed}` | 可观测的插件生命周期 |
| 服务变化 → 重连 fiber | wake / cascade unload | 依赖出现则启动，依赖消失则级联卸载 |
| 热重载 | `Kernel::reload(id)` | 先卸载依赖者，再用新实例重建 |
| isolate / fork | `ctx.fork(label)` | 捕获标签页的独立作用域 |

### 1.2 一切皆插件，但内核和宿主不是

- **内核**（`sharkql-kernel`）不是插件：它只实现容器与调度。
- **宿主二进制**（`apps/sharkql`）不是功能插件：它只做 GPUI 启动、加载内核、安装内置插件、打开窗口。
- **其余全部是插件**：设置、本地化、主题、命令、Dock 布局、抓包、tshark 进程、DuckDB、过滤器、包列表、详情、流追踪、Decode As、MCP、AI、设置页、插件管理器。
- **UI 外壳可替换**：`apps/sharkql` 只负责「像素和输入」，业务能力全部在服务契约后面。未来 CLI / Web / 测试宿主可以提供同样的 `UiHost` 与 `PanelRegistry`，复用全部数据插件。

### 1.3 静态插件优先，动态插件后置

Rust 没有安全的进程内动态插件 ABI。v1 的插件在编译期链接，通过 `builtins::install(ctx)` 注册；「一切皆插件」首先是一种**运行时边界和依赖模型**，不是「必须能热插拔 dylib」。

后续可选：

- **WASM 插件**（wasmtime）：非 UI 扩展（导入后处理、MCP 工具、过滤函数、导出格式），有明确权限与沙箱；
- **外部进程插件**：通过 MCP / JSON-RPC 接入，天然隔离；
- **不采用** `abi_stable` / `libloading` 作为默认方案，崩溃和安全风险不可接受。

### 1.4 非目标

- 不实现协议解析器；协议字段全部来自 tshark。
- 不让插件直接拥有窗口；窗口归宿主，布局归 `workbench` 插件。
- 不允许 UI 线程执行阻塞 I/O；数据插件不得依赖 GPUI。
- 不追求「所有过滤器都比 Wireshark 快」；只对可编译为 SQL 的过滤器承诺性能，其余显式回退。

---

## 2. 总览

```mermaid
flowchart TB
    subgraph Host["宿主进程 apps/sharkql"]
        GPUI["GPUI Kit 窗口 / Root"]
        Boot["bootstrap：加载配置、安装内置插件"]
    end

    subgraph Kernel["sharkql-kernel"]
        RootScope["根作用域<br/>服务 / 事件 / 效果 / 依赖图"]
        CaptureScope["捕获作用域 × N<br/>fork 出来的子容器"]
    end

    subgraph AppPlugins["根作用域插件"]
        Runtime["runtime<br/>Tokio + PostOffice"]
        Settings["settings"]
        I18n["i18n"]
        Theme["theme"]
        Commands["commands"]
        Panels["panels"]
        Dissector["dissector<br/>tshark 发现/字段目录"]
        MCP["mcp<br/>工具注册表 + HTTP"]
        AI["ai<br/>助手"]
        Captures["capture-manager"]
        Workbench["workbench<br/>Dock / 标签页 / 状态栏"]
    end

    subgraph CapturePlugins["捕获作用域插件"]
        Store["store<br/>DuckDB"]
        Filter["filter<br/>解析/编译"]
        Query["query<br/>SQL 查询/计数"]
        Importer["importer"]
        Session["capture-session<br/>tshark 进程"]
        Follow["follow"]
        Decode["decode-as"]
        Export["export"]
    end

    subgraph External["进程外"]
        TShark["tshark.exe / Wireshark"]
        DuckDB["嵌入式 DuckDB 文件"]
    end

    Boot --> Kernel
    GPUI --> Workbench
    RootScope --> AppPlugins
    RootScope --> CaptureScope
    CaptureScope --> CapturePlugins
    Session <--> TShark
    Store <--> DuckDB
    Importer --> Store
    Query --> Store
    Filter --> Query
    Captures --> CaptureScope
    MCP --> Captures
    AI --> MCP
    Workbench --> Panels
```

### 2.1 分层

| 层 | 内容 | 是否依赖 GPUI | 线程 |
|---|---|---|---|
| 宿主 | `apps/sharkql`：GPUI 启动、窗口、崩溃处理 | 是 | UI |
| 内核 | `sharkql-kernel`：Scope / Context / 服务 / 事件 / 效果 | 否 | UI |
| 桥接 | `sharkql-runtime`：Tokio、PostOffice、任务取消 | 否 | UI + worker |
| 数据 / 能力 | tshark、DuckDB、filter、query、follow、decode、export、MCP、AI | 否 | 主要 worker，状态回 UI |
| 表现 | `sharkql-ui`：workbench + 面板插件 + 设置页 | 是 | UI |

**硬约束**：`sharkql-kernel`、`sharkql-store`、`sharkql-filter`、`sharkql-tshark`、`sharkql-follow` 不依赖 `gpui-kit`。UI 通过服务契约取数据，不把 widget 类型泄漏到数据层。

---

## 3. 内核

### 3.1 核心数据结构

```rust
pub struct Kernel {
    inner: Rc<KernelInner>,
}

pub struct Context {
    inner: Rc<KernelInner>,
    scope: Rc<Scope>,
    owner: Option<PluginId>,
}

pub(crate) struct Scope {
    id: ScopeId,
    parent: Option<Rc<Scope>>,
    label: String,
    services: RefCell<HashMap<ServiceKey, ServiceSlot>>,
    effects: RefCell<Vec<Effect>>,
    children: RefCell<Vec<Rc<Scope>>>,
    plugins: RefCell<Vec<PluginEntry>>,
    events: EventBus,
    disposed: Cell<bool>,
}

pub struct ServiceSlot {
    value: Rc<dyn Any>,
    owner: Option<PluginId>,
}
```

- `Context` 廉价克隆；克隆共享同一个 `Scope`，效果和监听仍归原插件。
- `ServiceKey` 是 `&'static str` 的新类型；键必须全局稳定，集中定义在 `sharkql-api::services`。
- 服务值以 `Rc<dyn Any>` 存放；查找后 downcast 为具体类型。为避免「无法 downcast 到 trait object」的问题，服务统一使用**具体包装类型**：

```rust
pub struct Query(pub Rc<dyn QueryService>);
pub struct Store(pub Rc<dyn CaptureStore>);
pub struct McpTools(pub Rc<McpToolRegistry>);
```

插件 `provide::<Query>(services::QUERY, Query(impl_))`，消费者 `require::<Query>(services::QUERY)`。

### 3.2 Context API

```rust
impl Context {
    pub fn owner(&self) -> Option<PluginId>;
    pub fn kernel(&self) -> Kernel;

    // 服务
    pub fn provide<T: 'static>(&self, key: ServiceKey, value: T) -> Result<()>;
    pub fn provide_rc<T: 'static>(&self, key: ServiceKey, value: Rc<T>) -> Result<()>;
    pub fn withdraw(&self, key: ServiceKey) -> Result<()>;
    pub fn service<T: 'static>(&self, key: ServiceKey) -> Option<Rc<T>>;
    pub fn require<T: 'static>(&self, key: ServiceKey) -> Result<Rc<T>>;
    pub fn has_service(&self, key: ServiceKey) -> bool;

    // 效果
    pub fn effect(&self, label: impl Into<String>, dispose: impl FnOnce() + 'static);
    pub fn on_cleanup(&self, label: impl Into<String>, dispose: impl FnOnce() + 'static);

    // 事件
    pub fn emit<E: Event>(&self, event: &E);
    pub fn emit_up<E: Event>(&self, event: &E); // 当前作用域 + 祖先
    pub fn on<E: Event>(&self, f: impl Fn(&E, &Context) + 'static) -> Subscription;
    pub fn on_root<E: Event>(&self, f: impl Fn(&E, &Context) + 'static) -> Subscription;

    // 作用域与插件
    pub fn fork(&self, label: impl Into<String>) -> Context;
    pub fn plugin<P: Plugin + Clone + 'static>(&self, plugin: P) -> PluginHandle;
    pub fn plugin_with<P: Plugin + Clone + 'static>(
        &self, plugin: P, config: impl Into<Config>
    ) -> PluginHandle;
    pub fn plugin_factory<P, F>(&self, make: F, config: impl Into<Config>) -> PluginHandle;
    pub fn dispose(self); // 只能由作用域所有者调用
}
```

服务查找规则：

1. 当前作用域有该键 → 返回；
2. 否则沿 `parent` 向上；
3. 都没有 → `Error::MissingService { key, plugin }`。

子作用域可以**遮蔽**父服务（例如捕获作用域提供自己的 `Query`），但不得在同一作用域重复 `provide` 同名键；重复即配置错误。

**必需依赖 vs 可选依赖**：

- `inject()` 只列「没有它插件就无法工作」的服务。依赖缺失时插件保持 `Pending`，不会启动。
- 可选能力用 `ctx.service::<T>(key)` 在 `apply` / 渲染时探测；缺失时降级，而不是让整个插件失败。
- 例：`workbench` 必需 `panels/commands/captures`，但 `mcp.status` 和 `ai` 是可选的；MCP 端口被占用或 AI 未配置时，主界面仍正常。
- 例：`capture-manager` 不硬依赖 `dissector`；tshark 缺失时应用仍启动，只是禁用「打开/抓包」并显示引导页。

### 3.3 Plugin

```rust
pub trait Plugin: 'static {
    fn meta(&self) -> PluginMeta;

    /// 依赖的服务键。全部存在时内核才调用 apply。
    fn inject(&self) -> &'static [ServiceKey] { &[] }

    /// 可选：插件配置的 JSON Schema，用于设置页 / 插件管理器。
    fn config_schema(&self) -> Option<ConfigSchema> { None }

    /// 在 UI 线程启动。长任务交给 Runtime，结果通过 PostOffice 回到 UI。
    fn apply(&self, ctx: Context, config: Config) -> Result<()>;
}

pub struct PluginMeta {
    pub id: &'static str,
    pub name_key: &'static str,        // i18n key
    pub version: &'static str,
    pub description_key: &'static str,
    pub capabilities: &'static [Capability],
    pub scope: ScopeKind,              // Root | Capture
    pub ui: bool,
}
```

内置插件通过 `PluginMeta::new("packet-list", "plugin.packet_list.name")` 声明稳定 ID 与本地化键。插件管理器按 ID 展示，不直接展示英文常量。

`PluginFactory` 每次（重）启动产生**新实例**，避免热重载残留状态：

```rust
pub type PluginFactory = Rc<dyn Fn() -> Box<dyn Plugin>>;
```

### 3.4 生命周期与依赖图

状态机：

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Loading: deps satisfied
    Loading --> Active: apply ok
    Loading --> Failed: apply error / panic
    Active --> Unloading: dep lost / reload / dispose
    Failed --> Unloading: reload / dispose
    Unloading --> Disposed
    Disposed --> [*]
```

调度算法（单线程，无锁）：

1. `register_plugin` 创建 `PluginEntry`，状态 `Pending`，保存 config 与 factory。
2. 每次 `provide` / `withdraw` 后执行一次 **wake pass**：
   - 遍历 `Pending` 插件，若 `inject()` 的每个键在作用域链上存在，则按注册顺序启动；
   - 新 `provide` 可能唤醒更多插件，循环直到稳定；
   - 用一个 `starting` 标记防止重入。
3. `withdraw` 服务前执行 **cascade pass**：
   - 找出所有直接或间接注入该服务的插件（包括子作用域）；
   - 先卸载依赖者，再卸载提供者；
   - 卸载顺序与启动顺序相反。
4. 若一轮 wake 后仍有 `Pending` 插件且依赖成环，记录 `Diagnostic::DependencyCycle`，相关插件保持 `Pending`，不阻塞其他插件。

依赖图是运行时按字符串键构建的；内核维护 `service_owners: HashMap<ServiceKey, PluginId>` 与 `plugin_injects: HashMap<PluginId, Vec<ServiceKey>>`，用于 wake/cascade。

### 3.5 效果（Effects）

效果是插件作用域的「撤销栈」。任何需要清理的东西都必须注册为效果：

```rust
impl Plugin for CaptureSessionPlugin {
    fn apply(&self, ctx: Context, config: Config) -> Result<()> {
        let session = DissectSession::spawn(/* ... */)?;
        let stop = session.stop_handle();

        // 进程、线程、文件、数据库连接、监听器，全部走 effect。
        ctx.effect("stop tshark", move || stop.terminate());

        // ctx.on / ctx.provide 会自动注册对应的清理效果。
        ctx.on::<ImportBatch>(|batch, _| { /* ... */ });
        Ok(())
    }
}
```

规则：

- 效果 LIFO 执行；每个效果用 `catch_unwind` 包裹，单个清理 panic 不阻断其余清理。
- 已 dispose 的作用域再注册效果时，效果**立即执行**（避免资源泄漏）。
- `ctx.on`、`ctx.provide`、`PanelRegistry::register`、`CommandRegistry::register`、`McpTools::register` 都返回句柄，并在内部注册清理效果。
- 禁止依赖 `Drop` 做业务清理；`Drop` 只作为最后兜底。

### 3.6 事件

事件按 Rust 类型索引（`TypeId`），编译期校验 payload：

```rust
#[derive(Clone)]
pub struct ImportProgress {
    pub capture: CaptureId,
    pub frames: u64,
    pub bytes: u64,
    pub rate: f64,
}

ctx.emit(&ImportProgress { /* ... */ });
ctx.on::<ImportProgress>(|event, _ctx| { /* ... */ });
```

- 事件总线在分发前对监听器做快照，处理器内可以安全地订阅/退订。
- 事件默认只在**当前作用域**分发；`emit_up` 向祖先冒泡，`on_root` 只监听根作用域。
- 捕获相关事件（导入进度、过滤完成、选中变化）留在捕获作用域；应用级事件（语言、主题、MCP 状态）在根作用域。
- 事件必须 `Clone + 'static`；禁止把 `Rc<RefCell<...>>` 塞进事件，避免跨插件共享可变状态。

### 3.7 作用域树与捕获作用域

```
Root Scope
├─ runtime / settings / i18n / theme / commands / panels / dissector / mcp / ai
├─ capture-manager
├─ workbench
└─ Capture Scope: capture:01J...
   ├─ store (DuckDB)
   ├─ filter
   ├─ query
   ├─ importer
   ├─ capture-session (tshark)
   ├─ follow
   ├─ decode
   └─ export
```

**为什么需要捕获作用域**：

- 每个捕获有自己的 DuckDB 文件、tshark 进程、过滤器状态、Decode As 规则、流缓存；
- 关闭标签页时，整棵子树一次性卸载：停进程、关连接、取消查询、清理临时文件；
- 多标签页天然隔离，互不污染；
- 根服务（设置、i18n、主题、MCP）通过父链继承，不需要重复提供。

`CaptureManager` 在根作用域创建子作用域：

```rust
let scope = ctx.fork(format!("capture:{}", id));
scope.provide(services::CAPTURE_DESCRIPTOR, descriptor)?;
scope.plugin_with(StorePlugin, store_config);
scope.plugin(FilterPlugin);
scope.plugin(QueryPlugin);
scope.plugin(ImporterPlugin);
scope.plugin(CaptureSessionPlugin);
scope.plugin(FollowPlugin);
scope.plugin(DecodePlugin);
scope.plugin(ExportPlugin);

// 保存 scope 以便关闭时 dispose
captures.insert(id, CaptureEntry { scope, handle });
```

关闭：

```rust
entry.scope.dispose(); // 逆序卸载：session -> importer -> query -> store
captures.remove(&id);
ctx.emit(&CaptureClosed { id });
```

**作用域限制**：

- 子作用域只能 dispose 自己；不能 dispose 父作用域。
- 子作用域不能 withdraw 父服务；只能遮蔽。
- 父作用域 dispose 时，先递归 dispose 所有子作用域，再执行自身效果。
- 捕获作用域不加载 UI 插件；UI 面板在根作用域，通过 `CaptureHandle` 访问捕获服务。

### 3.8 捕获句柄

UI 面板、MCP 工具、AI 工具都不直接持有捕获作用域的 `Context`，而是拿一个 `CaptureHandle`：

```rust
#[derive(Clone)]
pub struct CaptureHandle {
    pub id: CaptureId,
    pub name: String,
    pub mode: CaptureMode,       // File | Live
    pub query: Rc<dyn QueryService>,
    pub filter: Rc<dyn FilterService>,
    pub store: Rc<dyn CaptureStore>,
    pub follow: Rc<dyn FollowService>,
    pub decode: Rc<dyn DecodeService>,
    pub export: Rc<dyn ExportService>,
    pub session: Option<Rc<dyn CaptureSession>>,
}
```

`CaptureManager` 提供：

```rust
pub trait CaptureManagerService {
    fn open_file(&self, path: PathBuf) -> Result<CaptureHandle>;
    fn start_live(&self, interface: InterfaceId, opts: LiveOptions) -> Result<CaptureHandle>;
    fn list(&self) -> Vec<CaptureSummary>;
    fn active(&self) -> Option<CaptureHandle>;
    fn set_active(&self, id: CaptureId);
    fn close(&self, id: CaptureId) -> Result<()>;
    fn handle(&self, id: CaptureId) -> Option<CaptureHandle>;
}
```

面板工厂收到 `CaptureHandle`，不再注入 `Query`/`Store` 等捕获服务。这样面板插件可以常驻根作用域，而捕获数据插件保持可丢弃。

### 3.9 热重载

```rust
kernel.reload(plugin_id)?;
```

流程：

1. 计算该插件的传递依赖闭包；
2. 逆序卸载依赖者与自身（执行效果，关闭其面板）；
3. 用原 factory 创建新实例，保留 config；
4. 依赖满足后按注册顺序重启；
5. 发出 `PluginReloaded`，`workbench` 重建对应 UI。

限制：

- 默认只在 debug / `--dev` 构建开放；release 构建隐藏命令，避免用户误操作。
- 热重载不会重建窗口；面板实体通过 `PanelRegistry` 的 generation 判断是否需要重建。
- 捕获作用域中的插件热重载会中断该捕获的导入/查询；UI 明确提示。
- 静态链接插件不能新增代码；新增插件仍需重新编译。

### 3.10 失败隔离

`apply` 在 `catch_unwind` 中执行：

- 返回 `Err` 或 panic → 状态 `Failed`，记录 `Diagnostic { plugin, message, backtrace }`；
- 立即 dispose 该插件作用域（LIFO），撤回它提供的服务；
- 依赖它的插件因服务消失而级联卸载；
- 内核继续运行，其他插件不受影响；
- 插件管理器 / 状态栏显示失败徽标，支持「查看日志」「重新加载」。

关键插件失败策略：

| 插件 | 失败影响 | 策略 |
|---|---|---|
| `settings` | 无法启动 | 使用内置默认值，提示用户；不阻塞 UI |
| `i18n` | 文案缺失 | 回退到 key / en-US |
| `runtime` | 所有 I/O 不可用 | 致命，显示错误页 |
| `dissector` | 无法导入/抓包 | 禁用捕获功能，保留已打开捕获 |
| `store`（单捕获） | 该捕获不可用 | 关闭该标签页，保留其他捕获 |
| `mcp` | 外部 AI 不可用 | 应用继续运行，AI 面板可独立使用 |
| `ai` | 助手不可用 | MCP 仍可用 |

### 3.11 线程模型

```mermaid
flowchart LR
    subgraph UI["GPUI UI 线程（单线程，!Send）"]
        Kernel["Kernel / Context"]
        Workbench["Workbench / Panels"]
        JobPump["PostOffice pump"]
    end

    subgraph Workers["Tokio worker 线程（Send）"]
        TShark["tshark 读取 / 解析"]
        DB["DuckDB writer / reader"]
        HTTP["MCP HTTP"]
        AI["AI streaming"]
        File["pcap 索引 / 字节读取"]
    end

    TShark -->|Send Job| JobPump
    DB -->|Send Job| JobPump
    HTTP -->|Send Job + oneshot| JobPump
    AI -->|Send Job| JobPump
    File -->|Send Job| JobPump
    JobPump --> Kernel
    Kernel --> Workbench
    Workbench -->|spawn| Workers
```

- 内核、`Context`、所有服务默认 `!Send`，只能在 UI 线程访问。
- `Runtime` 插件持有 Tokio `Runtime`；`spawn` 返回 `TaskHandle`，支持取消。
- `PostOffice` 接受 `Box<dyn FnOnce(&Context) + Send>`；job 在 UI 线程执行，因此可以安全访问 `Rc` 服务。worker 不能捕获 `Rc`。
- 请求/响应使用 `oneshot` + 超时；MCP HTTP 线程等待 UI 线程执行工具，不直接读工作区。
- 数据库连接、tshark 子进程、文件句柄都留在 worker；UI 只持有句柄/快照。
- 禁止在 UI 线程 `block_on`、`recv`、`join`；调试构建可用 `debug_assert_ui_thread()` 捕获违规。

PostOffice 形态：

```rust
pub trait RuntimeService {
    fn spawn(&self, name: &'static str, future: impl Future<Output = ()> + Send + 'static) -> TaskHandle;
    fn post(&self, job: impl FnOnce(&Context) + Send + 'static);
    fn request<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Context, oneshot::Sender<T>) + Send + 'static,
    ) -> impl Future<Output = Result<T>>;
}
```

---

## 4. 插件清单

### 4.1 根作用域

| 插件 ID | 主要职责 | Provides | Injects | UI |
|---|---|---|---|---|
| `runtime` | Tokio、PostOffice、任务取消、定时器 | `Runtime` | — | 否 |
| `settings` | TOML 配置、迁移、原子写、密钥引用 | `Settings` | `runtime` | 否 |
| `i18n` | 语言、域目录、回退、格式化 | `I18n` | `settings` | 否 |
| `theme` | gpui-kit 主题注册、Shark 主题、模式切换 | `ThemeService` | `settings` | 是 |
| `commands` | 命令、快捷键、启用条件、命令面板 | `Commands` | `i18n` | 是 |
| `panels` | 面板注册表、布局持久化 | `Panels` | `i18n`, `theme` | 是 |
| `notifications` | Toast / 状态栏消息 / 错误对话框 | `Notifications` | `i18n` | 是 |
| `dissector` | tshark 发现、版本探测、字段目录、进程工厂、Decode 校验 | `Dissector`, `Fields` | `runtime`, `settings` | 否 |
| `capture-manager` | 捕获生命周期、子作用域、标签页模型、活动捕获 | `Captures` | `runtime`, `settings`；可选 `dissector` | 否 |
| `mcp` | 工具/资源注册表、Streamable HTTP、Token、审计 | `McpTools`, `McpStatus` | `runtime`, `settings`, `commands` | 否 |
| `ai` | Provider 配置、流式对话、工具循环、上下文 | `Ai` | `mcp.tools`, `settings`, `runtime`, `i18n` | 是 |
| `workbench` | Dock 布局、标签页、状态栏、窗口标题、命令面板 | `Workbench` | `panels`, `commands`, `captures`, `i18n`, `theme`；可选 `mcp.status`, `ai` | 是 |
| `welcome` | 欢迎页、最近捕获、接口列表、快速开始 | — | `panels`, `captures`；可选 `dissector` | 是 |
| `packet-list` | 包列表面板、过滤栏、列、选择、颜色、右键菜单 | — | `panels`, `commands`, `captures`, `i18n`, `theme` | 是 |
| `packet-detail` | 协议树、字段应用为过滤器、复制 | — | `panels`, `captures`, `fields`, `i18n` | 是 |
| `bytes` | Hex/ASCII、选区、字节搜索、跳转 | — | `panels`, `captures` | 是 |
| `follow-view` | 流追踪窗口、方向着色、搜索、保存 | — | `panels`, `captures` | 是 |
| `conversations` | 会话统计表、排序、过滤联动 | — | `panels`, `captures` | 是 |
| `decode-as` | Decode As 对话框、规则编辑、重解析进度 | — | `panels`, `captures`, `dissector` | 是 |
| `settings-ui` | 设置页、插件设置、主题/语言选择 | — | `panels`, `settings`, `i18n`, `theme` | 是 |
| `plugin-manager` | 插件列表、依赖图、诊断、重载 | — | `panels`, `kernel` 状态 | 是 |
| `about` | 版本、tshark 版本、许可、日志入口 | — | `panels`, `i18n` | 是 |

### 4.2 捕获作用域

| 插件 ID | 职责 | Provides | Injects |
|---|---|---|---|
| `store` | 打开/迁移 DuckDB、writer、reader pool、pcap 索引、字节读取 | `Store` | —（config 带捕获描述符） |
| `filter` | 字段注册表绑定、解析、类型检查、SQL 编译、缓存 | `Filter` | `store`, `fields` |
| `query` | 窗口查询、计数、排序、取消、查询计划 | `Query` | `store`, `filter` |
| `importer` | EK 行解析、列提取、批量写入、进度、恢复 | `Importer` | `store`, `runtime`, `fields` |
| `capture-session` | tshark 进程、文件/实时抓包、停止、错误、pcap 落盘 | `CaptureSession` | `importer`, `store`, `dissector`, `runtime` |
| `follow` | TCP/UDP 流重组、分块、缺口、导出 | `Follow` | `query`, `store` |
| `decode` | Decode As 规则、影响范围、重解析、缓存失效 | `Decode` | `store`, `dissector`, `importer` |
| `export` | 导出过滤结果、原始包、CSV/JSON/文本 | `Export` | `store`, `query` |

启动顺序由依赖图自动决定：`store` → `filter`/`query` → `importer` → `capture-session`/`follow`/`decode`/`export`。

### 4.3 依赖图

```mermaid
flowchart LR
    runtime --> settings
    settings --> i18n
    i18n --> theme
    i18n --> commands
    theme --> panels
    commands --> panels
    runtime --> dissector
    settings --> dissector
    runtime --> captures
    settings --> captures
    dissector -. optional .-> captures
    runtime --> mcp
    commands --> mcp
    mcp --> ai
    panels --> workbench
    commands --> workbench
    captures --> workbench
    ai -. optional .-> workbench
    mcp -. optional .-> workbench

    subgraph Capture["capture scope"]
        store --> filter
        store --> query
        filter --> query
        store --> importer
        fields --> filter
        dissector --> session
        importer --> session
        query --> follow
        store --> follow
        store --> decode
        dissector --> decode
        importer --> decode
        query --> export
    end
    captures -. fork .-> store
    dissector -. provides Fields .-> filter
```

> 说明：`fields` 是 `dissector` 插件提供的 `Fields` 服务，不属于捕获作用域；图中为可读性单独画出。

---

## 5. 贡献点（Extension Points）

所有注册都返回句柄，并自动注册 `ctx.effect` 清理；插件卸载即撤销贡献。

### 5.1 PanelRegistry

```rust
pub trait PanelRegistry {
    fn register(&self, spec: PanelSpec) -> PanelHandle;
    fn unregister(&self, handle: PanelHandle);
    fn list(&self) -> Vec<PanelSpec>;
}

pub struct PanelSpec {
    pub id: &'static str,
    pub title_key: &'static str,
    pub icon: IconName,
    pub default_area: DockArea,          // Left | Center | Right | Bottom
    pub singleton: bool,
    pub build: Rc<dyn Fn(PanelContext, &mut Window, &mut App) -> AnyView>,
}

pub struct PanelContext {
    pub capture: Option<CaptureHandle>, // None = 应用级面板（欢迎页/设置）
    pub panel_id: PanelId,
}
```

`workbench` 根据 `PanelSpec` 构建 gpui-kit Dock；面板内容由插件自己的 GPUI 实体渲染。数据插件不接触 `PanelRegistry`。

### 5.2 CommandRegistry

```rust
pub struct CommandSpec {
    pub id: &'static str,             // "filter.focus"
    pub title_key: &'static str,      // "command.filter_focus"
    pub category_key: &'static str,
    pub keybinding: Option<KeyBinding>,
    pub enabled: Rc<dyn Fn(&Context) -> bool>,
    pub run: Rc<dyn Fn(&Context)>,
}
```

命令面板、菜单、快捷键都从同一个注册表生成；命令 ID 稳定，标题走 i18n。

### 5.3 SettingsRegistry

```rust
pub struct SettingsSection {
    pub id: &'static str,
    pub title_key: &'static str,
    pub schema: ConfigSchema,               // JSON Schema 子集
    pub build: Option<Rc<dyn Fn(&mut Window, &mut App) -> AnyView>>, // 自定义 UI
}
```

没有自定义 UI 的插件自动获得表单（gpui-kit `setting` 组件）。配置写入 `config.toml` 的 `[plugins.<id>]`，由 `settings` 插件统一原子持久化。

### 5.4 McpToolRegistry

```rust
pub struct ToolSpec {
    pub name: &'static str,             // snake_case，符合 MCP 命名
    pub title_key: &'static str,
    pub description_key: &'static str,
    pub input_schema: serde_json::Value,
    pub read_only: bool,
    pub destructive: bool,
    pub scope: ToolScope,               // App | Capture | Ui
    pub handler: Rc<dyn Fn(&ToolContext, Value) -> Result<Value, ToolError>>,
}
```

- 外部 MCP 客户端与内置 AI 使用**同一个**注册表。
- `ToolContext` 携带 `CaptureHandle`、调用来源（External / Assistant）、是否允许写操作。
- 写工具默认对外部客户端关闭；内置助手需要显式开关 + 单次确认。
- 工具调用记录审计日志（名称、来源、耗时、结果摘要；参数中的敏感字段脱敏）。

### 5.5 Localization

```rust
pub trait LocalizationService {
    fn locale(&self) -> Locale;
    fn set_locale(&self, locale: Locale) -> Result<()>;
    fn t(&self, domain: &str, key: &str, args: &[(&str, String)]) -> String;
    fn register(&self, domain: &'static str, locale: Locale, entries: &[(&str, &str)]) -> LocaleHandle;
}
```

插件在 `apply` 中注册自己的域目录；卸载时自动移除。渲染时通过 key 取文案，切换语言只需 repaint。

### 5.6 Theme

```rust
pub trait ThemeService {
    fn mode(&self) -> ThemeMode;              // Light | Dark | System
    fn set_mode(&self, mode: ThemeMode) -> Result<()>;
    fn theme_name(&self) -> String;           // "Shark Dark"
    fn set_theme(&self, name: &str) -> Result<()>;
    fn list(&self) -> Vec<ThemeInfo>;
}
```

内置 `Shark Dark` / `Shark Light` 主题 JSON 由 `theme` 插件加载；用户主题放在配置目录，`ThemeRegistry::watch_dir` 监听变更。

### 5.7 Capture source（未来）

```rust
pub trait CaptureSourceProvider {
    fn id(&self) -> &'static str;             // "file" | "live" | "remote"
    fn open(&self, spec: SourceSpec, sink: BatchSink) -> Result<SourceSession>;
}
```

v1 只实现 `file` 与 `live`；未来可通过同一接口接入 `sshdump`、远程 pcap 代理、对象存储。解码仍统一交给 `dissector`。

---

## 6. 生命周期

### 6.1 启动

```mermaid
sequenceDiagram
    participant Host as apps/sharkql
    participant Kernel
    participant Runtime
    participant Settings
    participant UI as Workbench
    participant MCP

    Host->>Kernel: Kernel::new()
    Host->>Kernel: register builtins / install(ctx)
    Kernel->>Runtime: apply (依赖满足)
    Runtime-->>Kernel: provide Runtime
    Kernel->>Settings: apply
    Settings-->>Kernel: provide Settings
    Kernel->>MCP: apply
    Kernel->>UI: apply
    UI-->>Host: 打开窗口 / 构建 Dock
    Host->>Kernel: run event loop
```

启动失败处理：

- 配置损坏 → 备份并加载默认值；
- tshark 缺失 → UI 显示引导页，捕获功能禁用，但应用可启动；
- MCP 端口占用 → 换端口或禁用，状态栏提示；
- 主题文件损坏 → 回退 `Shark Dark`。

### 6.2 打开文件捕获

```mermaid
sequenceDiagram
    participant UI as PacketList/Workbench
    participant CM as CaptureManager
    participant Scope as Capture Scope
    participant TShark as tshark
    participant DB as DuckDB

    UI->>CM: open_file(path)
    CM->>CM: 校验文件 / 探测格式 / 分配 CaptureId
    CM->>Scope: fork("capture:id")
    CM->>Scope: load store/filter/query/importer/session
    Scope->>DB: 打开/创建 .duckdb
    Scope->>TShark: spawn -r path -T ek -l
    loop 每个批次
        TShark-->>Scope: EK JSON lines
        Scope->>DB: append frames (transaction)
        Scope-->>UI: ImportProgress
    end
    TShark-->>Scope: EOF
    Scope->>DB: 建索引 / ANALYZE / meta.complete
    Scope-->>UI: ImportFinished
```

### 6.3 实时捕获

```mermaid
sequenceDiagram
    participant UI
    participant Session as capture-session
    participant TShark as tshark
    participant DB as DuckDB

    UI->>Session: start(iface, opts)
    Session->>TShark: spawn -i iface -w cache/id.pcapng -T ek -l
    par 落盘
        TShark->>TShark: 写 pcapng
    and 解析
        TShark-->>Session: EK lines
        Session->>DB: 批量写入
        Session-->>UI: 增量行 / 计数
    end
    UI->>Session: stop()
    Session->>TShark: Ctrl-Break / 优雅终止
    TShark-->>Session: 退出，finalize pcapng
    Session->>DB: flush / checkpoint / 索引
```

### 6.4 关闭与退出

- 关闭标签页：`CaptureManager::close(id)` → 子作用域 dispose → 停 tshark、取消查询、关 DuckDB、删临时文件（可配置保留）。
- 退出应用：`kernel.shutdown()` → 逆序 dispose 根插件 → 先关所有捕获作用域 → 停 MCP → 停 Runtime。
- 实时捕获退出前询问「停止并保存 / 放弃」；数据库未完成导入时标记 `import_complete=false`，下次打开提示恢复。

---

## 7. 数据流与事件

### 7.1 导入

```
tshark stdout (JSONL)
  → DissectReader (worker)
  → EkPacket::from_json
  → FrameRow (typed columns + layers JSON)
  → BatchWriter (2048 rows / 250 ms)
  → DuckDB Appender (single writer)
  → ImportProgress (UI)
```

### 7.2 过滤

```
FilterBar input
  → FilterParser (AST)
  → TypeChecker (Fields service)
  → SqlCompiler (whitelist + params)
  → QueryService (read pool)
  → QueryPage (visible window)
  → PacketList repaint
```

### 7.3 详情 / 字节

```
Selection(frame_no)
  → PacketDetail: frames.layers JSON → field tree（字段目录提供 label/type）
  → Bytes: pcap 偏移索引 → 读取原始字节（按需）
  → 可选：PcapWriter 导出单帧 → tshark -T pdml → 精确树 + 字节高亮
```

### 7.4 流追踪

```
Follow(tcp.stream=N)
  → Query: frames WHERE tcp_stream=N ORDER BY tcp_seq_raw
  → Reassembler: 去重 / 排序 / 缺口 / 方向
  → FollowView: 分块文本 + 搜索 / 保存
```

### 7.5 Decode As

```
DecodeAsDialog
  → DecodeService.validate(selector, protocol)
  → 计算受影响 frame_no 集合
  → PcapWriter 提取子集
  → tshark -d ... -T ek（重新解析）
  → UPDATE frames（事务）
  → 失效 filter/query 缓存
  → DecodeProgress → UI
```

### 7.6 MCP / AI

```
External MCP client
  → POST /mcp (HTTP thread)
  → Job + oneshot
  → McpTools::call (UI thread)
  → CaptureHandle / service
  → result JSON
  → HTTP response

AI Provider (SSE)
  → tool_calls
  → 同一个 McpTools
  → 结果回填 messages
  → 下一轮 / 最终回答
```

### 7.7 事件地图

| 事件 | 作用域 | 生产者 | 消费者 |
|---|---|---|---|
| `LocaleChanged` | Root | i18n | workbench, panels |
| `ThemeChanged` | Root | theme | workbench, panels |
| `SettingsChanged` | Root | settings | 各插件 |
| `CaptureOpened` | Root | capture-manager | workbench, welcome |
| `CaptureClosed` | Root | capture-manager | workbench |
| `CaptureActivated` | Root | capture-manager | workbench, AI, MCP |
| `ImportStarted` | Capture | importer | packet-list, status |
| `ImportProgress` | Capture | importer | packet-list, status |
| `ImportFinished` | Capture | importer | query, packet-list |
| `ImportFailed` | Capture | importer | notifications, packet-list |
| `FilterApplied` | Capture | packet-list | status, AI context |
| `SelectionChanged` | Capture | packet-list | detail, bytes, AI |
| `DecodeRulesChanged` | Capture | decode | query, filter, packet-list |
| `McpStatusChanged` | Root | mcp | status-bar, settings |
| `AiDelta` / `AiFinished` | Root | ai | ai-panel |

---

## 8. 编写一个插件

### 8.1 最小数据插件

```rust
#[derive(Clone)]
struct NotesPlugin;

impl Plugin for NotesPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("notes", "plugin.notes.name")
            .description_key("plugin.notes.description")
            .capabilities(&[Capability::Data])
    }

    fn inject(&self) -> &'static [ServiceKey] {
        &[services::CAPTURES]
    }

    fn apply(&self, ctx: Context, _config: Config) -> Result<()> {
        let captures = ctx.require::<Captures>(services::CAPTURES)?;
        ctx.effect("notes", move || { /* ... */ });
        Ok(())
    }
}
```

注册：

```rust
ctx.plugin(NotesPlugin);
```

### 8.2 最小面板插件

```rust
#[derive(Clone)]
struct NotesPanel;

impl Plugin for NotesPanel {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("notes-panel", "plugin.notes_panel.name")
            .capabilities(&[Capability::Ui])
    }

    fn inject(&self) -> &'static [ServiceKey] {
        &[services::PANELS, services::CAPTURES]
    }

    fn apply(&self, ctx: Context, _config: Config) -> Result<()> {
        let panels = ctx.require::<Panels>(services::PANELS)?;
        let captures = ctx.require::<Captures>(services::CAPTURES)?;

        let handle = panels.register(PanelSpec {
            id: "notes",
            title_key: "panel.notes.title",
            icon: IconName::Notebook,
            default_area: DockArea::Right,
            singleton: true,
            build: Rc::new(move |panel_ctx, window, cx| {
                let capture = panel_ctx.capture.clone();
                cx.new(|cx| NotesView::new(capture, window, cx)).into()
            }),
        });
        ctx.effect("unregister notes panel", move || panels.unregister(handle));
        Ok(())
    }
}
```

### 8.3 最小 MCP 工具

```rust
ctx.require::<McpTools>(services::MCP_TOOLS)?.register(ToolSpec {
    name: "capture_summary",
    title_key: "tool.capture_summary.title",
    description_key: "tool.capture_summary.description",
    input_schema: json!({
        "type": "object",
        "properties": { "capture_id": { "type": "string" } },
        "additionalProperties": false
    }),
    read_only: true,
    destructive: false,
    scope: ToolScope::Capture,
    handler: Rc::new(|ctx, args| {
        let captures = ctx.captures();
        let handle = captures.resolve(args)?;
        Ok(json!({ "packets": handle.store.frame_count()? }))
    }),
});
```

### 8.4 检查清单

- [ ] `meta.id` 稳定、全小写、与 crate 解耦
- [ ] 所有用户可见文案走 i18n key，不硬编码中文/英文
- [ ] 所有资源（进程、线程、文件、连接、监听器）都注册 effect
- [ ] 不阻塞 UI 线程；长任务走 `Runtime`
- [ ] 不把 `Rc` 捕获进 worker 闭包
- [ ] 失败时返回带上下文的错误，不 panic
- [ ] MCP 工具声明 `read_only` / `destructive` / `scope`
- [ ] 有单元测试或契约测试
- [ ] 插件管理器可见、可禁用、可重载

---

## 9. 静态插件与权限

v1 插件清单在 `sharkql-builtins` 中静态注册：

```rust
pub fn install(ctx: &Context) -> Result<()> {
    ctx.plugin(RuntimePlugin);
    ctx.plugin(SettingsPlugin);
    ctx.plugin(I18nPlugin);
    ctx.plugin(ThemePlugin);
    ctx.plugin(CommandsPlugin);
    ctx.plugin(PanelsPlugin);
    ctx.plugin(DissectorPlugin);
    ctx.plugin(CaptureManagerPlugin);
    ctx.plugin(McpPlugin);
    ctx.plugin(AiPlugin);
    ctx.plugin(WorkbenchPlugin);
    ctx.plugin(PacketListPlugin);
    // ...
    Ok(())
}
```

`PluginMeta.capabilities` 用于插件管理器和未来的权限系统：

| Capability | 含义 |
|---|---|
| `Data` | 打开/读取捕获数据 |
| `Ui` | 注册面板/命令 |
| `Process` | 启动外部进程（tshark） |
| `Network` | 监听端口 / 发起网络请求 |
| `Ai` | 调用模型 / 工具 |
| `FsRead` / `FsWrite` | 文件访问 |
| `Dangerous` | 写数据库、删除捕获、修改设置 |

v1 内置插件全部可信；未来 WASM 插件在 manifest 中声明 capability，用户在插件管理器逐项授权。没有授权的插件不能获得对应服务。

---

## 10. 测试策略

- **内核单测**：依赖顺序、循环依赖、wake/cascade、效果 LIFO、panic 隔离、热重载、子作用域遮蔽与继承、dispose 幂等。
- **契约测试**：每个服务 trait 提供 `testkit` mock；插件只依赖 trait，可在无 GPUI、无 tshark、无 DuckDB 的环境中测试。
- **集成测试**：用固定 pcap + 真实 tshark 跑导入 → 过滤 → 详情 → 流追踪；用 `tshark -Y` 对拍过滤结果。
- **MCP 测试**：`initialize` / `tools/list` / `tools/call` / `resources/read` / 鉴权 / 限额 / 错误；stdio bridge 端到端。
- **AI 测试**：本地 mock OpenAI SSE，覆盖纯文本、工具调用、工具失败、取消、上下文截断。
- **UI 测试**：`gpui-kit` test-support 的无头窗口，验证面板注册、快捷键、过滤栏状态。
- **性能测试**：criterion + 自定义基准 harness，纳入 nightly；阈值不达标即视为回归。

---

## 11. 取舍

| 决策 | 收益 | 代价 |
|---|---|---|
| 单线程内核 + Tokio worker | 无锁、服务可安全持有 `Rc`、与 GPUI 一致 | 所有跨线程交互都要 PostOffice；误用会阻塞 UI |
| 子作用域隔离捕获 | 关闭即彻底清理、多捕获隔离 | 服务查找多一层；面板需要 `CaptureHandle` 间接访问 |
| 数据插件不依赖 GPUI | 可测试、可复用于 CLI/Web | UI 需要额外的 view-model / 适配层 |
| 静态插件 | 类型安全、无 ABI 风险、性能好 | 不能运行时安装第三方原生插件；WASM 后置 |
| 面板插件常驻根作用域 | 面板代码只加载一次、切换捕获快 | 面板必须处理「当前无捕获」「捕获已关闭」 |
| 依赖用字符串键 | 解耦、可诊断、Cordis 风格 | 键冲突/拼写错误只能运行时报错；用常量与测试兜底 |
| 热重载仅 debug | 降低生产风险 | 用户不能自行修复插件；需重启 |

---

## 12. 目录结构

```text
sharkql/
├─ Cargo.toml                 # workspace
├─ rust-toolchain.toml
├─ apps/
│  ├─ sharkql/                # GPUI 宿主
│  │  ├─ src/main.rs
│  │  ├─ build.rs             # winresource 图标/版本
│  │  └─ assets/
│  └─ sharkql-mcp/            # stdio ↔ HTTP MCP 桥
├─ crates/
│  ├─ kernel/                 # sharkql-kernel
│  ├─ api/                    # 服务契约、事件、工具类型
│  ├─ runtime/                # Tokio + PostOffice
│  ├─ settings/
│  ├─ i18n/
│  ├─ theme/
│  ├─ tshark/                 # 发现、版本、字段目录、EK、PDML、进程
│  ├─ capture/                # CaptureManager、session、importer、decode、export
│  ├─ store/                  # DuckDB、pcap 索引、writer/reader
│  ├─ filter/                 # 解析器、类型检查、SQL 编译器
│  ├─ follow/                 # 流重组
│  ├─ mcp/                    # 注册表、HTTP、鉴权、审计
│  ├─ ai/                     # provider、工具循环
│  ├─ ui/                     # workbench + 面板插件
│  ├─ builtins/               # install()
│  └─ testkit/                # mock、fixture、断言
├─ assets/
│  ├─ icons/
│  └─ themes/
├─ locales/
│  ├─ zh-CN/
│  └─ en-US/
├─ docs/
└─ tools/
   └─ bench/
```

> 逻辑插件与 crate 不是一一对应：`crates/capture` 可以提供 `capture-session`、`importer`、`decode`、`export` 四个插件；`crates/ui` 可以提供全部 UI 面板插件。插件边界是运行时契约，不是文件边界。
