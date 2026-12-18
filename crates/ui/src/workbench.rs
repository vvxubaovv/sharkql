use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::scroll::{ScrollableElement, Scrollbar, ScrollbarMode};
use gpui_kit::component::{Disableable, Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::StatefulInteractiveElement;
use gpui_kit::*;
use gpui_kit::{ClipboardItem, ExternalPaths};
use serde_json::Value;
use sharkql_api::{
    CaptureHub, ExactDetail, FollowStream, FrameDetail, FrameRow, ImportEvent, PacketSort,
    PacketSortColumn, StreamProtocol,
};
use sharkql_kernel::{Context as KernelContext, Plugin, PluginMeta};
use sharkql_mcp::{ChannelUiController, McpServerController, McpStatus, McpTools, UiCommand};

use crate::assistant::{run_agent, AiMessage, AssistantConfig};
use crate::i18n::{I18n, Language};
use crate::packet_paging::{packet_page_window, PacketPageWindow, PACKET_PAGE_SIZE};
use crate::selectable_text::SelectableText;
use crate::settings::SettingsStore;
use crate::time_format::{format_timestamp, DEFAULT_TIME_FORMAT};

struct PacketPageDecoration {
    view: WeakEntity<WorkbenchView>,
    generation: u64,
}

impl UniformListDecoration for PacketPageDecoration {
    fn compute(
        &self,
        visible_range: std::ops::Range<usize>,
        _bounds: Bounds<Pixels>,
        _scroll_offset: Point<Pixels>,
        _item_height: Pixels,
        _item_count: usize,
        _window: &mut Window,
        cx: &mut App,
    ) -> AnyElement {
        let view = self.view.clone();
        let generation = self.generation;
        let first = visible_range.start;
        let last_exclusive = visible_range.end;
        cx.defer(move |cx| {
            view.update(cx, |this, cx| {
                this.on_packet_rows_visible(generation, first, last_exclusive, cx);
            })
            .ok();
        });
        div().into_any_element()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Main,
    Settings,
    Follow,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ResizeKind {
    Assistant,
    PacketDetail,
    DetailBytes,
}

#[derive(Clone, Copy)]
struct ResizeState {
    kind: ResizeKind,
    start_x: f32,
    start_y: f32,
    start_value: f32,
}

struct ResizeDrag;

struct ResizeDragPreview;

impl Render for ResizeDragPreview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

struct FollowWindowView {
    capture: std::sync::Arc<dyn sharkql_api::CaptureApi>,
    i18n: Rc<I18n>,
    protocol: StreamProtocol,
    stream_id: i64,
    follow: Option<sharkql_api::FollowStream>,
    follow_text: String,
    loading: bool,
    error: Option<String>,
}

impl FollowWindowView {
    fn new(
        capture: std::sync::Arc<dyn sharkql_api::CaptureApi>,
        i18n: Rc<I18n>,
        protocol: StreamProtocol,
        stream_id: i64,
        cx: &mut Context<Self>,
    ) -> Self {
        let view = Self {
            capture,
            i18n,
            protocol,
            stream_id,
            follow: None,
            follow_text: String::new(),
            loading: true,
            error: None,
        };
        let capture = view.capture.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { capture.follow_stream(protocol, stream_id) })
                .await;
            this.update(cx, |this, cx| {
                this.loading = false;
                match result {
                    Ok(stream) => {
                        this.follow_text = follow_text(&this.i18n, &stream);
                        this.follow = Some(stream);
                        this.error = None;
                    }
                    Err(error) => {
                        this.follow = None;
                        this.follow_text.clear();
                        this.error = Some(error.to_string());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        view
    }
}

impl Render for FollowWindowView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx);
        let title = match self.protocol {
            StreamProtocol::Tcp => self.i18n.t("action.follow_tcp"),
            StreamProtocol::Udp => self.i18n.t("action.follow_udp"),
        };
        let body = if self.loading {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("follow.loading"))
                .into_any_element()
        } else if let Some(error) = &self.error {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.danger)
                .child(format!("{}: {error}", self.i18n.t("follow.error")))
                .into_any_element()
        } else if self
            .follow
            .as_ref()
            .map(|follow| follow.chunks.is_empty() && follow.directions.is_empty())
            .unwrap_or(true)
        {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("follow.empty"))
                .into_any_element()
        } else {
            div()
                .flex_1()
                .min_h(px(0.))
                .overflow_y_scrollbar()
                .p_4()
                .font_family(theme.mono_font_family.clone())
                .text_size(px(12.))
                .text_color(theme.colors.foreground)
                .child(self.follow_text.clone())
                .into_any_element()
        };
        let mut header = div()
            .h(px(52.))
            .px_5()
            .flex()
            .items_center()
            .gap_4()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("{title} {}", self.stream_id)),
            );
        if let Some(follow) = &self.follow {
            header = header.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.muted_foreground)
                    .child(format!(
                        "{}: {}    {}: {}",
                        self.i18n.t("follow.client"),
                        follow.client,
                        self.i18n.t("follow.server"),
                        follow.server
                    )),
            );
        }
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.colors.background)
            .text_color(theme.colors.foreground)
            .child(header)
            .child(body)
    }
}

pub struct WorkbenchView {
    settings: std::sync::Arc<SettingsStore>,
    capture: std::sync::Arc<dyn sharkql_api::CaptureApi>,
    hub: Arc<CaptureHub>,
    session_id: u64,
    i18n: Rc<I18n>,
    filter_input: Entity<InputState>,
    filter_history: Vec<String>,
    filter_history_open: bool,
    filter_suggestions_suppressed: bool,
    _filter_subscription: Option<gpui_kit::Subscription>,
    ai_base_input: Entity<InputState>,
    ai_model_input: Entity<InputState>,
    ai_rounds_input: Entity<InputState>,
    ai_key_input: Entity<InputState>,
    tshark_input: Entity<InputState>,
    mcp_port_input: Entity<InputState>,
    frame_time_format_input: Entity<InputState>,
    cache_dir_display: String,
    packet_pages: HashMap<usize, Rc<Vec<FrameRow>>>,
    packet_page_errors: HashMap<usize, String>,
    packet_page_queue: VecDeque<usize>,
    packet_page_loading: Option<usize>,
    packet_page_window: Option<PacketPageWindow>,
    packet_visible_range: Option<(usize, usize)>,
    active_query: String,
    active_sort: Option<PacketSort>,
    total: u64,
    filtered: u64,
    query_ms: u64,
    querying: bool,
    query_generation: u64,
    query_started_at: Option<Instant>,
    query_elapsed_ms: u64,
    query_cancel: Option<Arc<AtomicBool>>,
    query_cancelling: bool,
    sort: Option<PacketSort>,
    pending_filter: Option<String>,
    pending_tshark_path: Option<String>,
    pending_select_frame: Option<i64>,
    sql_preview: Option<String>,
    sql_copied: bool,
    selected: Option<usize>,
    detail: Option<FrameDetail>,
    exact: Option<ExactDetail>,
    exact_loading: bool,
    exact_error: Option<String>,
    collapsed_exact: std::collections::HashSet<usize>,
    selected_exact: Option<usize>,
    follow: Option<FollowStream>,
    follow_text: String,
    follow_protocol: StreamProtocol,
    follow_stream_id: Option<i64>,
    follow_loading: bool,
    follow_error: Option<String>,
    mcp_tools: Option<McpTools>,
    mcp_status: Option<std::sync::Arc<parking_lot::Mutex<McpStatus>>>,
    mcp_controller: Option<Arc<McpServerController>>,
    assistant_open: bool,
    assistant_scroll: ScrollHandle,
    assistant_follow: bool,
    assistant_width: f32,
    detail_width: f32,
    detail_open: bool,
    packet_scroll: UniformListScrollHandle,
    assistant_has_key: bool,
    detail_bytes_height: f32,
    resize: Option<ResizeState>,
    assistant_input: Entity<TextareaState>,
    assistant_messages: Vec<AiMessage>,
    assistant_selection_owner: Rc<std::cell::Cell<Option<usize>>>,
    expanded_tool_results: std::collections::HashSet<usize>,
    assistant_markdown_views: std::cell::RefCell<Vec<crate::markdown::MarkdownView>>,
    assistant_text_views: std::cell::RefCell<Vec<Option<Entity<SelectableText>>>>,
    assistant_loading: bool,
    assistant_error: Option<String>,
    warning: Option<String>,
    error: Option<String>,
    screen: Screen,
    importing: bool,
    import_finalizing: bool,
    import_frames: u64,
    import_bytes: u64,
    import_total_bytes: u64,
    ai_template: String,
    theme_mode: ThemeMode,
    settings_status: Option<String>,
}

impl WorkbenchView {
    pub fn new(ctx: &KernelContext, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let initial_path = std::env::args()
            .nth(1)
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        Self::new_for_tab(ctx, window, cx, initial_path)
    }

    pub fn new_for_tab(
        ctx: &KernelContext,
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_path: Option<PathBuf>,
    ) -> Self {
        let settings = ctx
            .require::<std::sync::Arc<SettingsStore>>("settings.store")
            .expect("settings plugin must be active");
        let settings = (*settings).clone();
        let filter_history = settings.filter_history();
        let hub = (*ctx
            .require::<Arc<CaptureHub>>("capture.hub")
            .expect("capture hub must be active"))
        .clone();
        let (session_id, capture) = hub.create_capture();
        let i18n = ctx
            .require::<I18n>("i18n")
            .expect("i18n plugin must be active");

        let config = settings.config();
        let theme_mode = if config.theme.eq_ignore_ascii_case("light") {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        };
        let filter_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(i18n.t("filter.placeholder")));
        let filter_subscription = cx.subscribe(
            &filter_input,
            |this: &mut WorkbenchView, _input, event: &InputEvent, cx| match event {
                InputEvent::Change => {
                    this.filter_suggestions_suppressed = false;
                    this.filter_history_open = false;
                    cx.notify();
                }
                InputEvent::PressEnter { shift, .. } => {
                    if !shift {
                        this.apply_filter(cx);
                    }
                }
                _ => {}
            },
        );
        let ai_base_input =
            cx.new(|cx| InputState::new(window, cx).default_value(config.ai.base_url.clone()));
        let ai_model_input =
            cx.new(|cx| InputState::new(window, cx).default_value(config.ai.model.clone()));
        let ai_rounds_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(config.ai.max_tool_rounds.to_string())
        });
        let ai_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(i18n.t("settings.api_key_hint"))
        });
        let tshark_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(config.tshark_path.clone().unwrap_or_default())
        });
        let initial_mcp_port = if config.mcp_port == 0 {
            8787
        } else {
            config.mcp_port
        };
        let mcp_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(initial_mcp_port.to_string())
                .placeholder("8787")
        });
        let frame_time_format_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(config.frame_time_format.clone())
                .placeholder(DEFAULT_TIME_FORMAT)
        });
        let cache_dir_display = config
            .cache_dir
            .clone()
            .filter(|path| !path.trim().is_empty())
            .unwrap_or_else(default_cache_dir);
        let assistant_input = cx
            .new(|cx| TextareaState::new(window, cx).placeholder(i18n.t("assistant.placeholder")));
        let mcp_tools = ctx
            .require::<McpTools>("mcp.tools")
            .ok()
            .map(|tools| (*tools).clone());
        let mcp_status = ctx
            .require::<std::sync::Arc<parking_lot::Mutex<McpStatus>>>("mcp.status")
            .ok()
            .map(|status| (*status).clone());
        let mcp_controller = ctx
            .require::<Arc<McpServerController>>("mcp.server")
            .ok()
            .map(|controller| (*controller).clone());

        let (ui_tx, ui_rx) = async_channel::unbounded::<UiCommand>();
        if let Some(tools) = &mcp_tools {
            tools.set_ui_controller(std::sync::Arc::new(ChannelUiController::new(ui_tx)));
        }

        apply_shark_theme(theme_mode, window, cx);
        let assistant_has_key = settings
            .load_api_key(&settings.config().ai.template)
            .is_some_and(|key| !key.trim().is_empty());

        let mut view = Self {
            settings,
            capture,
            hub,
            session_id,
            i18n,
            filter_input,
            filter_history,
            filter_history_open: false,
            filter_suggestions_suppressed: false,
            _filter_subscription: Some(filter_subscription),
            ai_base_input,
            ai_model_input,
            ai_rounds_input,
            ai_key_input,
            tshark_input,
            mcp_port_input,
            frame_time_format_input,
            cache_dir_display,
            packet_pages: HashMap::new(),
            packet_page_errors: HashMap::new(),
            packet_page_queue: VecDeque::new(),
            packet_page_loading: None,
            packet_page_window: None,
            packet_visible_range: None,
            active_query: String::new(),
            active_sort: None,
            total: 0,
            filtered: 0,
            query_ms: 0,
            querying: false,
            query_generation: 0,
            query_started_at: None,
            query_elapsed_ms: 0,
            query_cancel: None,
            query_cancelling: false,
            sort: None,
            pending_filter: None,
            pending_tshark_path: None,
            pending_select_frame: None,
            sql_preview: None,
            sql_copied: false,
            selected: None,
            detail: None,
            exact: None,
            exact_loading: false,
            exact_error: None,
            collapsed_exact: std::collections::HashSet::new(),
            selected_exact: None,
            follow: None,
            follow_text: String::new(),
            follow_protocol: StreamProtocol::Tcp,
            follow_stream_id: None,
            follow_loading: false,
            follow_error: None,
            mcp_tools,
            mcp_status,
            mcp_controller,
            assistant_open: false,
            assistant_scroll: ScrollHandle::new(),
            assistant_follow: true,
            assistant_width: 380.0,
            detail_width: 340.0,
            detail_open: true,
            packet_scroll: UniformListScrollHandle::new(),
            assistant_has_key,
            detail_bytes_height: 220.0,
            resize: None,
            assistant_input,
            assistant_messages: Vec::new(),
            assistant_selection_owner: Rc::new(std::cell::Cell::new(None)),
            expanded_tool_results: std::collections::HashSet::new(),
            assistant_markdown_views: std::cell::RefCell::new(Vec::new()),
            assistant_text_views: std::cell::RefCell::new(Vec::new()),
            assistant_loading: false,
            assistant_error: None,
            warning: None,
            error: None,
            screen: Screen::Main,
            importing: false,
            import_finalizing: false,
            import_frames: 0,
            import_bytes: 0,
            import_total_bytes: 0,
            ai_template: config.ai.template,
            theme_mode,
            settings_status: None,
        };

        cx.spawn(async move |this, cx| {
            while let Ok(command) = ui_rx.recv().await {
                this.update(cx, |this, cx| this.handle_ui_command(command, cx))
                    .ok();
            }
        })
        .detach();

        // `sharkql <capture.pcapng>` opens the file directly. Useful for file
        // association and for headless-ish smoke testing of the UI.
        if let Some(path) = initial_path {
            view.open_path(path, cx);
        }

        view
    }

    fn open_file(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        // Native dialogs run their own modal message loop. Use rfd's
        // background-thread async dialog instead of entering that loop while
        // GPUI owns a mutable App borrow; otherwise closing the dialog can
        // re-enter GPUI and wedge the window.
        cx.spawn(async move |this, cx| {
            if let Some(file) = rfd::AsyncFileDialog::new().pick_file().await {
                let path = file.path().to_path_buf();
                this.update(cx, |this, cx| this.open_path(path, cx)).ok();
            }
        })
        .detach();
    }

    fn open_dropped_paths(&mut self, paths: &ExternalPaths, cx: &mut Context<Self>) {
        let Some(path) = paths.paths().iter().find(|path| path.is_file()).cloned() else {
            self.error = Some(self.i18n.t("error.drop_file").to_string());
            cx.notify();
            return;
        };
        self.open_path(path, cx);
    }

    fn clear_packet_pages(&mut self) {
        self.packet_pages.clear();
        self.packet_page_errors.clear();
        self.packet_page_queue.clear();
        self.packet_page_loading = None;
        self.packet_page_window = None;
        self.packet_visible_range = None;
        self.active_query.clear();
        self.active_sort = None;
    }

    fn displayed_row_count(&self) -> usize {
        usize::try_from(self.filtered).unwrap_or(usize::MAX)
    }

    fn packet_row(&self, index: usize) -> Option<&FrameRow> {
        let page = index / PACKET_PAGE_SIZE;
        let offset = index % PACKET_PAGE_SIZE;
        self.packet_pages
            .get(&page)
            .and_then(|rows| rows.get(offset))
    }

    fn find_loaded_frame(&self, frame_no: i64) -> Option<usize> {
        self.packet_pages.iter().find_map(|(page, rows)| {
            rows.iter()
                .position(|row| row.frame_no == frame_no)
                .map(|index| page * PACKET_PAGE_SIZE + index)
        })
    }

    fn on_packet_rows_visible(
        &mut self,
        generation: u64,
        first: usize,
        last_exclusive: usize,
        cx: &mut Context<Self>,
    ) {
        if generation != self.query_generation || self.querying {
            return;
        }
        let row_count = self.displayed_row_count();
        let Some(window) = packet_page_window(first, last_exclusive, row_count) else {
            return;
        };
        let window_changed = self.packet_page_window != Some(window);
        self.packet_page_window = Some(window);
        self.packet_visible_range = Some((first, last_exclusive));

        let before = self.packet_pages.len();
        self.packet_pages.retain(|page, _| window.contains(*page));
        self.packet_page_errors
            .retain(|page, _| window.contains(*page));
        let evicted = self.packet_pages.len() != before;

        let mut queue = VecDeque::new();
        for page in window.first_page..=window.last_page {
            queue.push_back(page);
        }
        for page in (window.last_page + 1)..=window.keep_end {
            queue.push_back(page);
        }
        for page in (window.keep_start..window.first_page).rev() {
            queue.push_back(page);
        }
        queue.retain(|page| {
            !self.packet_pages.contains_key(page)
                && !self.packet_page_errors.contains_key(page)
                && Some(*page) != self.packet_page_loading
        });
        let queue_changed = queue != self.packet_page_queue;
        self.packet_page_queue = queue;
        self.drive_packet_page_queue(generation, cx);
        if window_changed || evicted || queue_changed {
            cx.notify();
        }
    }

    fn drive_packet_page_queue(&mut self, generation: u64, cx: &mut Context<Self>) {
        if generation != self.query_generation
            || self.querying
            || self.packet_page_loading.is_some()
        {
            return;
        }
        loop {
            let Some(page) = self.packet_page_queue.pop_front() else {
                return;
            };
            if self
                .packet_page_window
                .is_some_and(|window| !window.contains(page))
                || self.packet_pages.contains_key(&page)
                || self.packet_page_errors.contains_key(&page)
            {
                continue;
            }
            let offset = page.saturating_mul(PACKET_PAGE_SIZE);
            let row_count = self.displayed_row_count();
            let Some(limit) = row_count
                .checked_sub(offset)
                .map(|remaining| remaining.min(PACKET_PAGE_SIZE))
                .filter(|limit| *limit > 0)
            else {
                continue;
            };
            self.packet_page_loading = Some(page);
            let capture = self.capture.clone();
            let query = self.active_query.clone();
            let sort = self.active_sort;
            cx.spawn(async move |this, cx| {
                let result = cx
                    .background_spawn(
                        async move { capture.query_sorted(&query, offset, limit, sort) },
                    )
                    .await;
                this.update(cx, |this, cx| {
                    if this.query_generation != generation {
                        return;
                    }
                    this.packet_page_loading = None;
                    let wanted = this
                        .packet_page_window
                        .is_some_and(|window| window.contains(page));
                    if wanted {
                        match result {
                            Ok(result) => {
                                this.packet_pages.insert(page, Rc::new(result.rows));
                                this.packet_page_errors.remove(&page);
                            }
                            Err(error) => {
                                this.packet_page_errors.insert(page, error.to_string());
                            }
                        }
                    }
                    this.drive_packet_page_queue(generation, cx);
                    cx.notify();
                })
                .ok();
            })
            .detach();
            return;
        }
    }

    fn retry_packet_page(&mut self, page: usize, generation: u64, cx: &mut Context<Self>) {
        if generation != self.query_generation || self.querying {
            return;
        }
        self.packet_page_errors.remove(&page);
        if let Some((first, last_exclusive)) = self.packet_visible_range {
            self.on_packet_rows_visible(generation, first, last_exclusive, cx);
        }
        cx.notify();
    }

    fn open_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.query_generation = self.query_generation.saturating_add(1);
        self.stop_active_query();
        self.detail_open = true;
        self.error = None;
        self.warning = None;
        self.screen = Screen::Main;
        self.importing = true;
        self.import_finalizing = false;
        self.import_frames = 0;
        self.import_bytes = 0;
        self.import_total_bytes = 0;
        self.pending_filter = None;
        self.pending_select_frame = None;
        self.clear_packet_pages();
        self.total = 0;
        self.filtered = 0;
        self.query_ms = 0;
        self.detail = None;
        self.exact = None;
        self.exact_loading = false;
        self.exact_error = None;
        self.collapsed_exact.clear();
        self.selected_exact = None;
        self.selected = None;

        let (tx, rx) = async_channel::unbounded();
        if let Err(error) = self.capture.open_file(path, tx) {
            self.importing = false;
            self.error = Some(error.to_string());
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            while let Ok(event) = rx.recv().await {
                let done = matches!(
                    event,
                    ImportEvent::Finished { .. } | ImportEvent::Failed { .. }
                );
                this.update(cx, |this, cx| this.handle_import_event(event, cx))
                    .ok();
                if done {
                    break;
                }
            }
        })
        .detach();

        cx.notify();
    }

    fn handle_import_event(&mut self, event: ImportEvent, cx: &mut Context<Self>) {
        match event {
            ImportEvent::Started { .. } => {
                self.importing = true;
                self.import_finalizing = false;
                self.import_frames = 0;
                self.import_bytes = 0;
                self.import_total_bytes = 0;
            }
            ImportEvent::Progress {
                frames,
                bytes,
                total_bytes,
            } => {
                self.import_frames = frames;
                self.import_bytes = bytes;
                self.import_total_bytes = total_bytes;
            }
            ImportEvent::Finalizing => {
                self.import_finalizing = true;
            }
            ImportEvent::Finished {
                frames, warning, ..
            } => {
                self.importing = false;
                self.import_finalizing = false;
                self.import_frames = frames;
                self.warning = warning;
                self.start_query(cx);
            }
            ImportEvent::Failed { message } => {
                self.importing = false;
                self.import_finalizing = false;
                self.warning = None;
                self.error = Some(message);
            }
        }
        cx.notify();
    }

    fn toggle_sort(&mut self, column: PacketSortColumn, cx: &mut Context<Self>) {
        if self.querying {
            return;
        }
        log::info!("packet sort column={column:?}");
        self.sort = Some(match self.sort {
            Some(current) if current.column == column => PacketSort {
                column,
                descending: !current.descending,
            },
            _ => PacketSort {
                column,
                descending: false,
            },
        });
        self.start_query(cx);
    }

    fn toggle_detail(&mut self, cx: &mut Context<Self>) {
        self.detail_open = !self.detail_open;
        cx.notify();
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        self.filter_history_open = false;
        self.filter_suggestions_suppressed = true;
        self.start_query(cx);
    }

    fn remember_filter_history(&mut self, filter: &str) {
        let trimmed = filter.trim();
        if trimmed.is_empty() {
            return;
        }
        let unchanged = self
            .filter_history
            .first()
            .map(|item| item == trimmed)
            .unwrap_or(false);
        if unchanged {
            return;
        }
        self.filter_history.retain(|item| item != trimmed);
        self.filter_history.insert(0, trimmed.to_string());
        self.filter_history.truncate(12);
        if let Err(error) = self
            .settings
            .set_filter_history(self.filter_history.clone())
        {
            log::warn!("save filter history: {error}");
        }
    }

    fn stop_active_query(&mut self) {
        if let Some(cancel) = self.query_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        self.querying = false;
        self.query_cancelling = false;
        self.query_started_at = None;
        self.query_elapsed_ms = 0;
    }

    fn cancel_query(&mut self, cx: &mut Context<Self>) {
        if !self.querying || self.query_cancelling {
            return;
        }
        if let Some(cancel) = &self.query_cancel {
            cancel.store(true, Ordering::SeqCst);
        }
        self.query_cancelling = true;
        cx.notify();
    }

    fn start_query(&mut self, cx: &mut Context<Self>) {
        if self.querying {
            return;
        }
        if self.importing {
            self.querying = false;
            return;
        }
        if self.capture.current_path().is_none() {
            self.querying = false;
            self.error = Some(self.i18n.t("error.no_capture").to_string());
            cx.notify();
            return;
        }
        let query = self.filter_input.read(cx).value().to_string();
        let query_for_history = query.clone();
        self.query_generation = self.query_generation.saturating_add(1);
        let generation = self.query_generation;
        let cancel = Arc::new(AtomicBool::new(false));
        self.query_cancel = Some(cancel.clone());
        self.query_cancelling = false;
        self.query_started_at = Some(Instant::now());
        self.query_elapsed_ms = 0;
        self.querying = true;
        self.packet_page_loading = None;
        self.packet_page_queue.clear();
        let capture = self.capture.clone();
        let sort = self.sort;
        let preview = self.capture.filter_sql(&query).ok();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    capture.query_sorted_cancellable(
                        &query,
                        0,
                        PACKET_PAGE_SIZE,
                        sort,
                        cancel,
                    )
                })
                .await;
            this.update(cx, |this, cx| {
                if this.query_generation != generation {
                    return;
                }
                let cancelled = this.query_cancelling;
                this.querying = false;
                this.query_cancelling = false;
                this.query_cancel = None;
                this.query_started_at = None;
                this.query_elapsed_ms = 0;
                if cancelled {
                    this.error = None;
                    cx.notify();
                    return;
                }
                match result {
                    Ok(result) => {
                        this.clear_packet_pages();
                        this.active_query = query_for_history.clone();
                        this.active_sort = sort;
                        this.packet_pages.insert(0, Rc::new(result.rows));
                        this.total = result.total;
                        this.filtered = result.filtered;
                        this.query_ms = result.elapsed_ms;
                        this.sql_preview = preview;
                        this.sql_copied = false;
                        this.error = None;
                        this.selected = None;
                        this.detail = None;
                        this.exact = None;
                        this.exact_loading = false;
                        this.exact_error = None;
                        this.collapsed_exact.clear();
                        this.selected_exact = None;
                        this.remember_filter_history(&query_for_history);
                        if let Some(target) = this.pending_select_frame.take() {
                            if let Some(index) = this.find_loaded_frame(target) {
                                this.select(index, cx);
                                this.packet_scroll
                                    .scroll_to_item(index, ScrollStrategy::Center);
                            } else {
                                this.packet_scroll.scroll_to_item(0, ScrollStrategy::Top);
                            }
                        } else {
                            this.packet_scroll.scroll_to_item(0, ScrollStrategy::Top);
                        }
                    }
                    Err(error) => {
                        this.error = Some(format!("{}: {error}", this.i18n.t("error.filter")));
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let running = this
                    .update(cx, |this, cx| {
                        if !this.querying || this.query_generation != generation {
                            return false;
                        }
                        this.query_elapsed_ms = this
                            .query_started_at
                            .map(|started| started.elapsed().as_millis() as u64)
                            .unwrap_or(0);
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !running {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.querying {
            return;
        }
        self.filter_input.update(cx, |state, cx| {
            state.set_value("", window, cx);
        });
        self.filter_history_open = false;
        self.filter_suggestions_suppressed = false;
        self.start_query(cx);
    }

    fn handle_ui_command(&mut self, command: UiCommand, cx: &mut Context<Self>) {
        if self.hub.active_id() != Some(self.session_id) {
            return;
        }
        match command {
            UiCommand::SelectFrame(frame_no) => self.locate_frame(frame_no, cx),
            UiCommand::ApplyFilter(filter) => {
                self.pending_select_frame = None;
                self.pending_filter = Some(filter);
                cx.notify();
            }
        }
    }

    fn locate_frame(&mut self, frame_no: i64, cx: &mut Context<Self>) {
        if let Some(index) = self.find_loaded_frame(frame_no) {
            self.select(index, cx);
            self.packet_scroll
                .scroll_to_item(index, ScrollStrategy::Center);
            return;
        }
        // The frame may be hidden by the current display filter. Ask for a
        // one-frame filter on the next render; the query handler selects it.
        self.pending_select_frame = Some(frame_no);
        self.pending_filter = Some(format!("frame.number == {frame_no}"));
        cx.notify();
    }

    fn select(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(row) = self.packet_row(index).cloned() else {
            return;
        };
        self.selected = Some(index);
        self.exact = None;
        self.exact_loading = true;
        self.exact_error = None;
        self.collapsed_exact.clear();
        self.selected_exact = None;
        match self.capture.detail(row.frame_no) {
            Ok(detail) => {
                self.detail = Some(detail);
                self.error = None;
                let capture = self.capture.clone();
                let frame_no = row.frame_no;
                cx.spawn(async move |this, cx| {
                    let result = cx
                        .background_spawn(async move { capture.exact_detail(frame_no) })
                        .await;
                    this.update(cx, |this, cx| {
                        if this.detail.as_ref().map(|detail| detail.frame_no) != Some(frame_no) {
                            return;
                        }
                        this.exact_loading = false;
                        match result {
                            Ok(exact) => {
                                this.collapsed_exact = default_collapsed_nodes(&exact);
                                this.exact = Some(exact);
                                this.exact_error = None;
                            }
                            Err(error) => {
                                this.exact = None;
                                this.exact_error = Some(error.to_string());
                            }
                        }
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }
            Err(error) => {
                self.detail = None;
                self.exact_loading = false;
                self.error = Some(error.to_string());
            }
        }
        cx.notify();
    }

    fn open_follow_for_stream(
        &mut self,
        protocol: StreamProtocol,
        stream_id: i64,
        cx: &mut Context<Self>,
    ) {
        // Match Wireshark: the main window keeps the capture and immediately
        // narrows it to the followed stream, while the stream itself opens in
        // a separate window.
        self.pending_select_frame = None;
        self.pending_filter = Some(format!(
            "{}stream == {}",
            match protocol {
                StreamProtocol::Tcp => "tcp.",
                StreamProtocol::Udp => "udp.",
            },
            stream_id
        ));
        let capture = self.capture.clone();
        let i18n = self.i18n.clone();
        let title = format!(
            "SharkQL - {} {}",
            match protocol {
                StreamProtocol::Tcp => "TCP",
                StreamProtocol::Udp => "UDP",
            },
            stream_id
        );
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds {
                origin: point(px(260.), px(140.)),
                size: size(px(920.), px(640.)),
            })),
            titlebar: Some(TitlebarOptions {
                title: Some(title.into()),
                ..TitlebarOptions::default()
            }),
            ..WindowOptions::default()
        };
        if let Err(error) = cx.open_window(options, move |_window, cx| {
            cx.new(|cx| FollowWindowView::new(capture, i18n, protocol, stream_id, cx))
        }) {
            self.error = Some(format!("open follow window: {error}"));
        }
        cx.notify();
    }

    fn close_follow(&mut self, cx: &mut Context<Self>) {
        self.screen = Screen::Main;
        cx.notify();
    }

    fn render_resize_handle(&self, kind: ResizeKind, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx);
        let vertical = matches!(kind, ResizeKind::Assistant | ResizeKind::PacketDetail);
        let id = match kind {
            ResizeKind::Assistant => "resize-assistant",
            ResizeKind::PacketDetail => "resize-packet-detail",
            ResizeKind::DetailBytes => "resize-detail-bytes",
        };
        div()
            .id(id)
            .flex_shrink_0()
            .when(vertical, |handle| {
                handle
                    .w(px(8.))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor(CursorStyle::ResizeLeftRight)
                    .child(div().w(px(1.)).h_full().bg(theme.colors.border))
            })
            .when(!vertical, |handle| {
                handle
                    .h(px(8.))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor(CursorStyle::ResizeUpDown)
                    .child(div().w_full().h(px(1.)).bg(theme.colors.border))
            })
            .bg(theme.colors.border.opacity(0.18))
            .hover(|style| style.bg(theme.colors.accent.opacity(0.55)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    let start_value = match kind {
                        ResizeKind::Assistant => this.assistant_width,
                        ResizeKind::PacketDetail => this.detail_width,
                        ResizeKind::DetailBytes => this.detail_bytes_height,
                    };
                    this.resize = Some(ResizeState {
                        kind,
                        start_x: f32::from(event.position.x),
                        start_y: f32::from(event.position.y),
                        start_value,
                    });
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .on_drag(ResizeDrag, |_, _, _, cx| cx.new(|_| ResizeDragPreview))
            .on_drag_move::<ResizeDrag>(cx.listener(
                move |this, event: &DragMoveEvent<ResizeDrag>, _, cx| {
                    let Some(state) = this.resize else {
                        return;
                    };
                    let dx = f32::from(event.event.position.x) - state.start_x;
                    let dy = f32::from(event.event.position.y) - state.start_y;
                    match state.kind {
                        ResizeKind::Assistant => {
                            this.assistant_width = (state.start_value - dx).clamp(300.0, 620.0);
                        }
                        ResizeKind::PacketDetail => {
                            this.detail_width = (state.start_value - dx).clamp(180.0, 720.0);
                        }
                        ResizeKind::DetailBytes => {
                            this.detail_bytes_height = (state.start_value - dy).clamp(120.0, 520.0);
                        }
                    }
                    cx.notify();
                },
            ))
    }

    fn toggle_assistant(&mut self, cx: &mut Context<Self>) {
        self.screen = Screen::Main;
        self.assistant_open = !self.assistant_open;
        self.assistant_error = None;
        if self.assistant_open {
            self.assistant_follow = true;
            self.assistant_scroll.scroll_to_bottom();
        }
        cx.notify();
    }

    fn close_assistant(&mut self, cx: &mut Context<Self>) {
        self.assistant_open = false;
        cx.notify();
    }

    fn copy_assistant_transcript(&self, cx: &mut Context<Self>) {
        let text = self
            .assistant_messages
            .iter()
            .filter(|message| message.role != "system")
            .map(|message| format!("{}:\n{}\n", message.role, message.content))
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    fn new_assistant_chat(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.assistant_messages.clear();
        self.expanded_tool_results.clear();
        self.assistant_error = None;
        self.assistant_loading = false;
        self.assistant_input.update(cx, |state, cx| {
            state.set_value("", window, cx);
            state.focus(window, cx);
        });
        self.assistant_follow = true;
        self.assistant_scroll.scroll_to_bottom();
        cx.notify();
    }

    fn send_assistant_prompt(
        &mut self,
        prompt: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.assistant_input.update(cx, |state, cx| {
            state.set_value(prompt, window, cx);
        });
        self.send_assistant(window, cx);
    }

    fn send_assistant(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.assistant_loading {
            return;
        }
        let text = self.assistant_input.read(cx).value().trim().to_string();
        if text.is_empty() {
            return;
        }
        let message = match self.capture.current_path() {
            Some(path) => format!(
                "当前标签页抓包文件：{}\n{text}",
                path.display()
            ),
            None => text,
        };
        self.assistant_messages.push(AiMessage::user(message));
        self.assistant_input.update(cx, |state, cx| {
            state.set_value("", window, cx);
            state.focus(window, cx);
        });
        self.assistant_follow = true;
        self.assistant_scroll.scroll_to_bottom();
        self.assistant_loading = true;
        self.assistant_error = None;

        let config = self.settings.config();
        let mut api_key = self
            .settings
            .load_api_key(&config.ai.template)
            .map(|key| normalize_api_key(&key))
            .filter(|key| !key.is_empty());
        if api_key.is_none() {
            // The user may have typed a token in Settings but not pressed
            // Save yet. Use that value for this request and persist it.
            let typed = normalize_api_key(&self.ai_key_input.read(cx).value().to_string());
            if !typed.is_empty() {
                if let Err(error) = self.settings.save_api_key(&config.ai.template, &typed) {
                    log::warn!("failed to persist AI API key: {error:#}");
                }
                api_key = Some(typed);
            }
        }
        self.assistant_has_key = api_key.is_some();
        log::info!(
            "AI request template={} model={} key_present={}",
            config.ai.template,
            config.ai.model,
            api_key.is_some()
        );
        let known_hosted = config.ai.base_url.contains("api.deepseek.com")
            || config.ai.base_url.contains("api.openai.com");
        if api_key.is_none() && known_hosted {
            self.assistant_loading = false;
            self.assistant_error = Some(self.i18n.t("assistant.missing_key").to_string());
            cx.notify();
            return;
        }
        let ai = AssistantConfig {
            base_url: config.ai.base_url,
            model: config.ai.model,
            api_key,
            max_tool_rounds: config.ai.max_tool_rounds as usize,
        };
        let tools = self.mcp_tools.clone();
        let history = self.assistant_messages.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_agent(&ai, tools, history)
                    }))
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "AI assistant panicked; conversation recovered"
                        ))
                    })
                })
                .await;
            this.update(cx, |this, cx| {
                this.assistant_loading = false;
                match result {
                    Ok(messages) => {
                        this.assistant_messages = messages;
                        this.assistant_error = None;
                    }
                    Err(error) => {
                        log::error!("AI request failed: {error:#}");
                        this.assistant_error = Some(format!("{error:#}"));
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        // The first scroll flag is applied during layout. Defer one more
        // request so the newly appended user message is laid out before the
        // viewport jumps to the latest message.
        cx.defer_in(window, |this, _window, cx| {
            this.assistant_follow = true;
            this.assistant_scroll.scroll_to_bottom();
            cx.notify();
        });
        cx.notify();
    }

    fn close_capture(&mut self, cx: &mut Context<Self>) {
        self.query_generation = self.query_generation.saturating_add(1);
        self.stop_active_query();
        self.detail_open = false;
        if let Err(error) = self.capture.close() {
            self.error = Some(error.to_string());
        } else {
            self.clear_packet_pages();
            self.total = 0;
            self.filtered = 0;
            self.detail = None;
            self.exact = None;
            self.exact_loading = false;
            self.exact_error = None;
            self.collapsed_exact.clear();
            self.selected_exact = None;
            self.selected = None;
            self.error = None;
            self.warning = None;
        }
        cx.notify();
    }

    fn refresh_placeholders(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let filter = self.i18n.t("filter.placeholder");
        let key = self.i18n.t("settings.api_key_hint");
        let assistant = self.i18n.t("assistant.placeholder");
        self.filter_input.update(cx, |state, cx| {
            state.set_placeholder(filter, window, cx);
        });
        self.ai_key_input.update(cx, |state, cx| {
            state.set_placeholder(key, window, cx);
        });
        self.assistant_input.update(cx, |state, cx| {
            state.set_placeholder(assistant, window, cx);
        });
    }

    fn set_theme(&mut self, theme: ThemeMode, window: &mut Window, cx: &mut Context<Self>) {
        self.theme_mode = theme;
        apply_shark_theme(theme, window, cx);
        let _ = self.settings.set_theme(match theme {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        });
        cx.notify();
    }

    fn choose_template(&mut self, template: &str, window: &mut Window, cx: &mut Context<Self>) {
        let (base, model) = match template {
            "deepseek" => ("https://api.deepseek.com/v1", "deepseek-chat"),
            "openai" => ("https://api.openai.com/v1", "gpt-4o-mini"),
            "ollama" => ("http://127.0.0.1:11434/v1", "qwen2.5:14b"),
            _ => return,
        };
        self.ai_template = template.to_string();
        self.ai_base_input.update(cx, |state, cx| {
            state.set_value(base, window, cx);
        });
        self.ai_model_input.update(cx, |state, cx| {
            state.set_value(model, window, cx);
        });
        cx.notify();
    }

    fn save_settings(&mut self, cx: &mut Context<Self>) {
        let base = self.ai_base_input.read(cx).value().to_string();
        let model = self.ai_model_input.read(cx).value().to_string();
        let max_tool_rounds = self
            .ai_rounds_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .unwrap_or(64)
            .clamp(1, 256);
        let key = self.ai_key_input.read(cx).value().to_string();
        let tshark = self.tshark_input.read(cx).value().to_string();
        let tshark = if tshark.trim().is_empty() {
            None
        } else {
            Some(tshark)
        };
        let mcp_port = self
            .mcp_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0);
        let frame_time_format = self.frame_time_format_input.read(cx).value().to_string();
        let previous_mcp_port = self.settings.config().mcp_port;

        let mut errors = Vec::new();
        if let Err(error) = self
            .settings
            .set_ai(&self.ai_template, &base, &model, max_tool_rounds)
        {
            errors.push(error.to_string());
        }
        if let Err(error) = self.settings.set_tshark_path(tshark.clone()) {
            errors.push(error.to_string());
        }
        if let Err(error) = self.capture.reload_tshark(tshark) {
            errors.push(error.to_string());
        }
        if let Err(error) = self.settings.save_api_key(&self.ai_template, &key) {
            errors.push(error.to_string());
        }
        if let Err(error) = self.settings.set_frame_time_format(&frame_time_format) {
            errors.push(error.to_string());
        }
        match mcp_port {
            Some(port) => {
                if let Err(error) = self.settings.set_mcp_port(port) {
                    errors.push(error.to_string());
                } else {
                    let status = self.mcp_status.as_ref().map(|status| {
                        let status = status.lock();
                        (status.running, status.port)
                    });
                    let needs_restart = previous_mcp_port != port
                        || !matches!(status, Some((true, running_port)) if running_port == port);
                    if needs_restart {
                        if let Some(controller) = &self.mcp_controller {
                            if let Err(error) = controller.reconfigure(port) {
                                errors.push(error.to_string());
                            }
                        }
                    }
                }
            }
            None => errors.push(self.i18n.t("settings.mcp_port_invalid").to_string()),
        }

        self.assistant_has_key = self
            .settings
            .load_api_key(&self.ai_template)
            .is_some_and(|key| !key.trim().is_empty());
        self.settings_status = Some(if errors.is_empty() {
            self.i18n.t("settings.saved").to_string()
        } else {
            errors.join("; ")
        });
        cx.notify();
    }

    fn render_topbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx);
        let subtitle = self
            .capture
            .current_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| self.i18n.t("app.subtitle").to_string());
        div()
            .h(px(52.))
            .flex()
            .items_center()
            .gap_3()
            .px_4()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .size(px(28.))
                    .rounded(px(8.))
                    .bg(rgb(0x0F141B))
                    .text_color(rgb(0xFFA726))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(16.))
                    .font_weight(FontWeight::BOLD)
                    .child("Q"),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w(px(0.))
                    .max_w(px(620.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.i18n.t("app.title")),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme.colors.muted_foreground)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(subtitle),
                    ),
            )
            .child(div().flex_1())
            .when(self.capture.current_path().is_some(), |el| {
                el.child(
                    Button::new("close-capture")
                        .outline()
                        .label(self.i18n.t("action.close_capture"))
                        .on_click(cx.listener(|this, _, _window, cx| this.close_capture(cx))),
                )
            })
            .child({
                let button = if self.assistant_open {
                    Button::new("assistant").primary()
                } else {
                    Button::new("assistant").outline()
                };
                button
                    .label(self.i18n.t("action.assistant"))
                    .on_click(cx.listener(|this, _, _window, cx| this.toggle_assistant(cx)))
            })
            .child(
                Button::new("settings")
                    .outline()
                    .label(self.i18n.t("action.settings"))
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.screen = Screen::Settings;
                        this.settings_status = None;
                        cx.notify();
                    })),
            )
    }

    fn render_filter_history(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx).clone();
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(6.))
            .bg(theme.colors.list)
            .border_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .px_2()
                    .pb_1()
                    .text_size(px(9.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("filter.history")),
            );
        if self.filter_history.is_empty() {
            panel = panel.child(
                div()
                    .px_2()
                    .py_1()
                    .text_size(px(11.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("filter.history_empty")),
            );
        } else {
            for (index, entry) in self.filter_history.iter().enumerate() {
                let apply_text = entry.clone();
                let delete_text = entry.clone();
                panel = panel.child(
                    div()
                        .id(("filter-history-row", index))
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded(px(4.))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.filter_input.update(cx, |state, cx| {
                                state.set_value(apply_text.clone(), window, cx);
                                state.focus(window, cx);
                            });
                            this.filter_suggestions_suppressed = true;
                            this.filter_history_open = false;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme.mono_font_family.clone())
                                .text_size(px(11.))
                                .child(entry.clone()),
                        )
                        .child(
                            Button::new(("filter-history-delete", index))
                                .compact()
                                .outline()
                                .label("×")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.filter_history.retain(|item| item != &delete_text);
                                    if let Err(error) = this
                                        .settings
                                        .set_filter_history(this.filter_history.clone())
                                    {
                                        log::warn!("save filter history: {error}");
                                    }
                                    cx.notify();
                                })),
                        ),
                );
            }
        }
        panel
            .id("filter-history-panel")
            .max_h(px(210.))
            .overflow_y_scroll()
            .into_any_element()
    }

    fn render_filter_suggestions(
        &self,
        input: &str,
        suggestions: &[crate::filter_hints::FilterSuggestion],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = Theme::global(cx).clone();
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(6.))
            .bg(theme.colors.list)
            .border_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .px_2()
                    .pb_1()
                    .text_size(px(9.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("filter.suggestions")),
            );
        for (index, suggestion) in suggestions.iter().enumerate() {
            let insert = suggestion.insert.clone();
            let namespace = suggestion.namespace;
            let current = input.to_string();
            let detail = suggestion.detail.clone();
            panel = panel.child(
                div()
                    .id(("filter-suggestion-row", index))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded(px(4.))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let value =
                            crate::filter_hints::apply_suggestion(&current, &insert, namespace);
                        this.filter_input.update(cx, |state, cx| {
                            state.set_value(value.clone(), window, cx);
                            state.focus(window, cx);
                        });
                        this.filter_history_open = false;
                        this.filter_suggestions_suppressed = !namespace;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .font_family(theme.mono_font_family.clone())
                            .text_size(px(11.))
                            .text_color(theme.colors.accent)
                            .child(suggestion.label.clone()),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_size(px(9.5))
                            .text_color(theme.colors.muted_foreground)
                            .child(detail),
                    ),
            );
        }
        panel.into_any_element()
    }

    fn render_filterbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx).clone();
        let filter_value = self.filter_input.read(cx).value().to_string();
        let suggestions = if !self.filter_suggestions_suppressed && !self.filter_history_open {
            crate::filter_hints::suggestions(&filter_value)
        } else {
            Vec::new()
        };
        let mut bar = div()
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py_3()
            .bg(theme.colors.background)
            .border_b_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .h(px(32.))
                            .child(Input::new(&self.filter_input).w_full()),
                    )
                    .child(
                        Button::new("filter-history")
                            .compact()
                            .outline()
                            .label(format!("{} ▾", self.i18n.t("filter.history")))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.filter_history_open = !this.filter_history_open;
                                this.filter_suggestions_suppressed = true;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("apply")
                            .primary()
                            .disabled(self.querying)
                            .label(self.i18n.t("action.apply"))
                            .on_click(cx.listener(|this, _, _window, cx| this.apply_filter(cx))),
                    )
                    .child(
                        Button::new("clear")
                            .outline()
                            .disabled(self.querying)
                            .label(self.i18n.t("action.clear"))
                            .on_click(
                                cx.listener(|this, _, window, cx| this.clear_filter(window, cx)),
                            ),
                    ),
            );
        if self.filter_history_open {
            bar = bar.child(self.render_filter_history(cx));
        } else if !suggestions.is_empty() {
            bar = bar.child(self.render_filter_suggestions(&filter_value, &suggestions, cx));
        }
        bar.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(11.))
                .child(
                    div()
                        .text_color(theme.colors.muted_foreground)
                        .child(self.i18n.t("filter.hint")),
                )
                .child(div().flex_1())
                .when(self.importing, |el| {
                    el.child(
                        div()
                            .text_color(theme.colors.accent)
                            .child(self.import_label()),
                    )
                })
                .when(self.querying && !self.importing, |el| {
                    let label = if self.query_cancelling {
                        self.i18n.t("status.cancelling")
                    } else {
                        self.i18n.t("status.querying")
                    };
                    el.child(
                        div()
                            .text_color(theme.colors.accent)
                            .child(format!(
                                "{label} {:.1}s",
                                self.query_elapsed_ms as f64 / 1000.0
                            )),
                    )
                    .when(!self.query_cancelling, |el| {
                        el.child(
                            Button::new("interrupt-query")
                                .compact()
                                .outline()
                                .label(self.i18n.t("action.interrupt"))
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.cancel_query(cx)
                                })),
                        )
                    })
                })
                .when(!self.importing && !self.querying && self.total > 0, |el| {
                    el.child(
                        div()
                            .text_color(theme.colors.muted_foreground)
                            .child(format!(
                                "{} {} / {} 路 {} ms",
                                self.i18n.t("status.filtered"),
                                self.filtered,
                                self.total,
                                self.query_ms
                            )),
                    )
                }),
        )
        .when_some(self.error.clone(), |el, error| {
            el.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.danger)
                    .child(error),
            )
        })
        .when_some(self.warning.clone(), |el, warning| {
            el.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.warning)
                    .child(format!("{}: {warning}", self.i18n.t("import.warning"))),
            )
        })
        .when_some(self.sql_preview.clone(), |el, preview| {
            let copy_text = preview.clone();
            let (preview_label, preview_text) =
                if let Some(rest) = preview.strip_prefix("-- tshark external filter: ") {
                    (self.i18n.t("query.external").to_string(), rest.to_string())
                } else {
                    (self.i18n.t("query.preview").to_string(), preview.clone())
                };
            el.child(
                div()
                    .p_2()
                    .rounded(px(4.))
                    .bg(theme.colors.list)
                    .border_1()
                    .border_color(theme.colors.border)
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .font_family(theme.mono_font_family.clone())
                            .text_size(px(10.))
                            .text_color(theme.colors.muted_foreground)
                            .child(format!("{preview_label}: {preview_text}")),
                    )
                    .child(
                        Button::new("copy-sql")
                            .outline()
                            .label(if self.sql_copied {
                                self.i18n.t("action.copied")
                            } else {
                                self.i18n.t("action.copy")
                            })
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copy_text.clone()));
                                this.sql_copied = true;
                                cx.notify();
                            })),
                    ),
            )
        })
    }

    fn render_main(&self, cx: &mut Context<Self>) -> AnyElement {
        let (background, foreground) = {
            let theme = Theme::global(cx);
            (theme.colors.background, theme.colors.foreground)
        };
        let welcome = self.total == 0 && !self.importing && self.capture.current_path().is_none();
        let body = if welcome {
            self.render_welcome(cx)
        } else {
            let mut area = div()
                .flex()
                .flex_1()
                .h_full()
                .min_h(px(0.))
                .child(self.render_packet_list(cx));
            if self.detail_open {
                area = area
                    .child(self.render_resize_handle(ResizeKind::PacketDetail, cx))
                    .child(self.render_detail(cx));
            }
            area.into_any_element()
        };
        let filterbar = self.render_filterbar(cx);

        let root = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(background)
            .text_color(foreground)
            .child(self.render_topbar(cx))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                this.open_dropped_paths(paths, cx);
            }));

        if self.assistant_open {
            let left = div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w(px(0.))
                .min_h(px(0.))
                .child(filterbar)
                .child(body);
            root.child(
                div()
                    .flex()
                    .flex_1()
                    .min_h(px(0.))
                    .child(left)
                    .child(self.render_resize_handle(ResizeKind::Assistant, cx))
                    .child(self.render_assistant(cx)),
            )
            .child(self.render_statusbar(cx))
            .into_any_element()
        } else {
            root.child(filterbar)
                .child(body)
                .child(self.render_statusbar(cx))
                .into_any_element()
        }
    }

    fn render_welcome(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx);
        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(24.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.i18n.t("welcome.title")),
                    )
                    .child(
                        div()
                            .max_w(px(560.))
                            .text_center()
                            .text_size(px(12.))
                            .text_color(theme.colors.muted_foreground)
                            .child(self.i18n.t("welcome.hint")),
                    ),
            )
            .child(
                Button::new("welcome-open")
                    .primary()
                    .label(self.i18n.t("welcome.open"))
                    .on_click(cx.listener(|this, _, window, cx| this.open_file(window, cx))),
            )
            .into_any_element()
    }

    fn sort_header_cell(
        &self,
        label: &'static str,
        width: f32,
        right: bool,
        column: PacketSortColumn,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let indicator = match self.sort {
            Some(sort) if sort.column == column => {
                if sort.descending {
                    " ↓"
                } else {
                    " ↑"
                }
            }
            _ => "",
        };
        let hover_bg = Theme::global(cx).colors.list_hover;
        let mut cell = div()
            .id(("sort-header", column as usize))
            .flex_shrink_0()
            .h_full()
            .flex()
            .items_center()
            .px_1()
            .overflow_hidden()
            .whitespace_nowrap()
            .cursor_pointer()
            .text_size(px(10.))
            .hover(move |style| style.bg(hover_bg))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle_sort(column, cx)))
            .child(format!("{label}{indicator}"));
        if width > 0.0 {
            cell = cell.w(px(width));
        } else {
            cell = cell.flex_1();
        }
        if right {
            cell = cell.justify_end();
        }
        cell.into_any_element()
    }

    fn render_packet_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx).clone();
        let row_count = self.displayed_row_count();
        let pages = self.packet_pages.clone();
        let page_errors = self.packet_page_errors.clone();
        let generation = self.query_generation;
        let view = cx.entity().downgrade();
        let i18n = self.i18n.clone();
        let selected = self.selected;
        let detail_open = self.detail_open;
        let time_format = self.settings.config().frame_time_format;
        let time_width = time_column_width(&time_format);

        div()
            .flex_1()
            .h_full()
            .min_w(px(0.))
            .min_h(px(0.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .h(px(28.))
                    .px_2()
                    .bg(theme.colors.list_head)
                    .border_b_1()
                    .border_color(theme.colors.border)
                    .text_size(px(10.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.colors.muted_foreground)
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.no"),
                        56.,
                        true,
                        PacketSortColumn::Frame,
                        cx,
                    ))
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.time"),
                        time_width,
                        false,
                        PacketSortColumn::Time,
                        cx,
                    ))
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.source"),
                        135.,
                        false,
                        PacketSortColumn::Source,
                        cx,
                    ))
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.destination"),
                        135.,
                        false,
                        PacketSortColumn::Destination,
                        cx,
                    ))
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.protocol"),
                        70.,
                        false,
                        PacketSortColumn::Protocol,
                        cx,
                    ))
                    .child(self.sort_header_cell(
                        self.i18n.t("packets.length"),
                        56.,
                        true,
                        PacketSortColumn::Length,
                        cx,
                    ))
                    .child(header_cell(self.i18n.t("packets.info"), 0., false)),
            )
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .min_h(px(0.))
                    .when(row_count == 0, |el| {
                        el.child(
                            div()
                                .size_full()
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_color(theme.colors.muted_foreground)
                                .text_size(px(12.))
                                .child(if self.filtered == 0 && self.total > 0 {
                                    self.i18n.t("packets.no_match")
                                } else {
                                    self.i18n.t("status.no_capture")
                                }),
                        )
                    })
                    .when(row_count > 0, |el| {
                        el.child(
                            div()
                                .flex_1()
                                .h_full()
                                .min_h(px(0.))
                                .relative()
                                .child(
                                    uniform_list(
                                        "packets",
                                        row_count,
                                        move |range, _window, cx| {
                                            let theme = Theme::global(cx).clone();
                                            let view = view.clone();
                                            let i18n = i18n.clone();
                                            let pages = pages.clone();
                                            let page_errors = page_errors.clone();
                                            let time_format = time_format.clone();
                                            range
                                                .map(|index| {
                                                    let page = index / PACKET_PAGE_SIZE;
                                                    if let Some(row) =
                                                        pages.get(&page).and_then(|rows| {
                                                            rows.get(index % PACKET_PAGE_SIZE)
                                                        })
                                                    {
                                                        render_packet_row(
                                                            row,
                                                            index,
                                                            selected == Some(index),
                                                            detail_open,
                                                            &theme,
                                                            &i18n,
                                                            view.clone(),
                                                            &time_format,
                                                            time_width,
                                                        )
                                                    } else {
                                                        render_packet_placeholder(
                                                            index,
                                                            page,
                                                            page_errors
                                                                .get(&page)
                                                                .map(String::as_str),
                                                            &theme,
                                                            &i18n,
                                                            view.clone(),
                                                            generation,
                                                        )
                                                    }
                                                })
                                                .collect::<Vec<_>>()
                                        },
                                    )
                                    .with_decoration(PacketPageDecoration {
                                        view: cx.entity().downgrade(),
                                        generation,
                                    })
                                    .track_scroll(&self.packet_scroll)
                                    .h_full(),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .top_0()
                                        .right_0()
                                        .bottom_0()
                                        .w(px(8.))
                                        .child(
                                            Scrollbar::vertical(&self.packet_scroll)
                                                .mode(ScrollbarMode::Always)
                                                .styles(|styles| {
                                                    styles.thumb(|thumb| {
                                                        thumb.bg(theme.colors.accent)
                                                    })
                                                }),
                                        ),
                                ),
                        )
                    }),
            )
            .into_any_element()
    }

    fn render_detail(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx);
        let mut panel = div()
            .w(px(self.detail_width))
            .h_full()
            .flex()
            .flex_col()
            .bg(theme.colors.list)
            .border_l_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .h(px(32.))
                    .px_3()
                    .flex()
                    .items_center()
                    .bg(theme.colors.list_head)
                    .border_b_1()
                    .border_color(theme.colors.border)
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(match &self.detail {
                        Some(detail) => {
                            let mode = if self.exact.is_some() {
                                format!(" · {}", self.i18n.t("detail.exact"))
                            } else if self.exact_loading {
                                format!(" · {}", self.i18n.t("detail.exact_loading"))
                            } else {
                                String::new()
                            };
                            format!("{} {}{mode}", self.i18n.t("detail.frame"), detail.frame_no)
                        }
                        None => self.i18n.t("detail.title").to_string(),
                    }),
            );

        let body = if let Some(detail) = &self.detail {
            if let Some(exact) = &self.exact {
                self.render_exact(exact, cx)
            } else if self.exact_loading {
                // Do not flash the expanded EK fallback while PDML loads; the
                // PDML tree arrives collapsed by default.
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .p_4()
                    .text_size(px(12.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("detail.exact_loading"))
                    .into_any_element()
            } else {
                let mut content = div().flex().flex_col().gap_2().p_3().text_size(px(12.));
                for layer in &detail.layers {
                    let mut layer_block = div().flex().flex_col().gap_1().child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.colors.accent)
                            .child(layer.name.to_ascii_uppercase()),
                    );
                    for field in &layer.fields {
                        layer_block = layer_block.child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    div()
                                        .w(px(150.))
                                        .flex_shrink_0()
                                        .text_size(px(11.))
                                        .text_color(theme.colors.muted_foreground)
                                        .overflow_hidden()
                                        .child(field.label.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .font_family(theme.mono_font_family.clone())
                                        .text_size(px(11.))
                                        .overflow_hidden()
                                        .child(field.value.clone()),
                                ),
                        );
                    }
                    content = content.child(layer_block);
                }
                if let Some(error) = &self.exact_error {
                    content = content.child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme.colors.danger)
                            .child(format!("{}: {error}", self.i18n.t("detail.exact_error"))),
                    );
                }
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .child(content)
                    .into_any_element()
            }
        } else {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                .text_size(px(12.))
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("detail.select"))
                .into_any_element()
        };

        panel = panel.child(body);
        if self.detail.is_some() {
            panel = panel.child(self.render_resize_handle(ResizeKind::DetailBytes, cx));
            panel = panel.child(self.render_bytes(cx));
        }
        panel.into_any_element()
    }

    fn render_exact(&self, exact: &ExactDetail, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx);
        let mut content = div().flex().flex_col().p_2().text_size(px(11.));

        for index in exact_visible_indices(exact, &self.collapsed_exact) {
            let item = &exact.items[index];
            let indent = f32::from(item.depth) * 10.0;
            let has_children = exact_has_children(exact, index);
            let collapsed = self.collapsed_exact.contains(&index);
            let selected = self.selected_exact == Some(index);
            let arrow = if !has_children {
                ""
            } else if collapsed {
                "▶"
            } else {
                "▼"
            };

            let arrow: AnyElement = if has_children {
                div()
                    .w(px(14.))
                    .flex_shrink_0()
                    .text_color(theme.colors.muted_foreground)
                    .child(arrow)
                    .into_any_element()
            } else {
                div().w(px(14.)).flex_shrink_0().into_any_element()
            };

            let mut row = div()
                .id(("exact-row", index))
                .pl(px(indent))
                .flex()
                .gap_1()
                .py(px(1.))
                .when(selected, |el| el.bg(theme.colors.list_active))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected_exact = Some(index);
                    if has_children && !this.collapsed_exact.remove(&index) {
                        this.collapsed_exact.insert(index);
                    }
                    cx.notify();
                }))
                .child(arrow);

            if item.is_proto {
                row = row.child(
                    div()
                        .flex_1()
                        .pt(px(3.))
                        .pb(px(1.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.colors.accent)
                        .child(item.label.clone()),
                );
            } else {
                row = row
                    .child(
                        div()
                            .w(px(150.))
                            .flex_shrink_0()
                            .text_color(theme.colors.muted_foreground)
                            .overflow_hidden()
                            .child(item.label.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .font_family(theme.mono_font_family.clone())
                            .overflow_hidden()
                            .child(item.value.clone()),
                    );
            }
            content = content.child(row);
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scrollbar()
            .child(content)
            .into_any_element()
    }

    fn render_bytes(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx);
        let raw = self.detail.as_ref().map(|detail| detail.raw.as_slice());
        let highlight = self.selected_exact.and_then(|index| {
            self.exact
                .as_ref()
                .and_then(|exact| exact_item_range(exact, index))
        });
        let selected_label = self.selected_exact.and_then(|index| {
            self.exact
                .as_ref()
                .and_then(|exact| exact.items.get(index))
                .map(|item| item.label.clone())
        });

        let header = div()
            .h(px(30.))
            .px_3()
            .flex()
            .items_center()
            .justify_between()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .text_size(px(11.))
            .font_weight(FontWeight::MEDIUM)
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .child(match &selected_label {
                        Some(label) => format!(
                            "{} · {} {label}",
                            self.i18n.t("detail.bytes"),
                            self.i18n.t("detail.selected")
                        ),
                        None => self.i18n.t("detail.bytes").to_string(),
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(10.))
                    .text_color(theme.colors.muted_foreground)
                    .child(match raw {
                        Some(bytes) if bytes.len() > 16 * 1024 => {
                            format!("{} bytes · first 16 KB", bytes.len())
                        }
                        Some(bytes) => format!("{} bytes", bytes.len()),
                        None => String::new(),
                    }),
            );

        let body = if let Some(bytes) = raw {
            let visible = &bytes[..bytes.len().min(16 * 1024)];
            let mut lines = div()
                .flex()
                .flex_col()
                .gap(px(1.))
                .p_2()
                .font_family(theme.mono_font_family.clone())
                .text_size(px(9.));
            for (line_index, chunk) in visible.chunks(8).enumerate() {
                let offset = format!("{:08X}", line_index * 8);
                let mut hex_row = div().flex().gap(px(1.));
                let mut ascii_row = div().flex().gap(px(1.));
                for (index, byte) in chunk.iter().enumerate() {
                    let absolute = line_index * 8 + index;
                    let highlighted = highlight
                        .map(|(start, size)| absolute >= start && absolute < start + size)
                        .unwrap_or(false);
                    hex_row = hex_row.child(
                        div()
                            .w(px(18.))
                            .text_center()
                            .when(highlighted, |el| {
                                el.bg(theme.colors.accent)
                                    .text_color(theme.colors.accent_foreground)
                            })
                            .child(format!("{byte:02X}")),
                    );
                    ascii_row = ascii_row.child(
                        div()
                            .w(px(9.))
                            .text_center()
                            .when(highlighted, |el| {
                                el.bg(theme.colors.accent)
                                    .text_color(theme.colors.accent_foreground)
                            })
                            .child(if byte.is_ascii_graphic() {
                                (*byte as char).to_string()
                            } else {
                                ".".to_string()
                            }),
                    );
                }
                lines = lines.child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            div()
                                .w(px(52.))
                                .text_color(theme.colors.muted_foreground)
                                .child(offset),
                        )
                        .child(hex_row)
                        .child(div().w(px(4.)))
                        .child(ascii_row),
                );
            }
            div()
                .flex_1()
                .min_h(px(0.))
                .overflow_y_scrollbar()
                .child(lines)
                .into_any_element()
        } else {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(11.))
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("detail.bytes_hint"))
                .into_any_element()
        };
        let mut panel = div()
            .h(px(self.detail_bytes_height))
            .flex()
            .flex_col()
            .border_t_1()
            .border_color(theme.colors.border)
            .bg(theme.colors.background)
            .child(header);
        panel = panel.child(body);
        panel.into_any_element()
    }

    fn import_percent(&self) -> u64 {
        if self.import_finalizing {
            return 100;
        }
        if self.import_total_bytes == 0 {
            return 0;
        }
        self.import_bytes
            .saturating_mul(100)
            .checked_div(self.import_total_bytes)
            .unwrap_or(0)
            .min(99)
    }

    fn import_label(&self) -> String {
        if self.import_finalizing {
            return self.i18n.t("status.finalizing").to_string();
        }
        if self.import_total_bytes > 0 {
            format!(
                "{} {} {} · {}%",
                self.i18n.t("status.importing"),
                self.import_frames,
                self.i18n.t("status.frames"),
                self.import_percent()
            )
        } else {
            format!(
                "{} {} {}",
                self.i18n.t("status.importing"),
                self.import_frames,
                self.i18n.t("status.frames")
            )
        }
    }

    fn render_statusbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx);
        div()
            .h(px(30.))
            .px_4()
            .flex()
            .items_center()
            .gap_4()
            .bg(theme.colors.list_head)
            .border_t_1()
            .border_color(theme.colors.border)
            .text_size(px(10.))
            .text_color(theme.colors.muted_foreground)
            .child(format!("{} {}", self.total, self.i18n.t("status.frames")))
            .child(format!(
                "{} {}",
                self.i18n.t("status.filtered"),
                self.filtered
            ))
            .child(div().flex_1())
            .when(self.importing, |el| {
                let percent = self.import_percent();
                el.child(
                    div()
                        .w(px(100.))
                        .h(px(4.))
                        .rounded(px(2.))
                        .overflow_hidden()
                        .bg(theme.colors.border)
                        .child(div().w(px(percent as f32)).h_full().bg(theme.colors.accent)),
                )
                .child(
                    div()
                        .text_color(theme.colors.accent)
                        .child(self.import_label()),
                )
            })
            .when(!self.importing, |el| {
                el.child(self.i18n.t("status.ready").to_string())
            })
            .child("DuckDB · tshark")
    }

    fn render_assistant(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx).clone();
        let config = self.settings.config();
        let has_key =
            self.assistant_has_key || !self.ai_key_input.read(cx).value().trim().is_empty();
        let requires_key = config.ai.base_url.contains("api.deepseek.com")
            || config.ai.base_url.contains("api.openai.com");
        let missing_key = requires_key && !has_key;
        let capture_name = self
            .capture
            .current_path()
            .and_then(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| self.i18n.t("assistant.no_capture").to_string());
        let header = div()
            .h(px(52.))
            .px_3()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w(px(0.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::BOLD)
                            .child(self.i18n.t("assistant.title")),
                    )
                    .child(
                        div()
                            .text_size(px(9.5))
                            .text_color(if missing_key {
                                theme.colors.danger
                            } else {
                                theme.colors.muted_foreground
                            })
                            .overflow_hidden()
                            .child(if missing_key {
                                format!("{} · {}", config.ai.model, self.i18n.t("assistant.no_key"))
                            } else {
                                format!("{} · {} · MCP", config.ai.template, config.ai.model)
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(
                        Button::new("copy-chat")
                            .compact()
                            .outline()
                            .label(self.i18n.t("assistant.copy_chat"))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.copy_assistant_transcript(cx)
                            })),
                    )
                    .child(
                        Button::new("new-chat")
                            .compact()
                            .outline()
                            .label(self.i18n.t("assistant.new_chat"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.new_assistant_chat(window, cx)
                            })),
                    )
                    .child(
                        Button::new("close-assistant")
                            .compact()
                            .outline()
                            .label("×")
                            .on_click(cx.listener(|this, _, _window, cx| this.close_assistant(cx))),
                    ),
            );

        let context = div()
            .h(px(34.))
            .px_3()
            .flex()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(theme.colors.border)
            .text_size(px(10.))
            .child(
                div()
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("assistant.context_capture")),
            )
            .child(div().flex_1().overflow_hidden().child(capture_name))
            .child(
                div()
                    .text_size(px(9.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("assistant.read_only")),
            );

        let mut list = div().flex().flex_col().gap_2().p_3();
        let selection_owner = self.assistant_selection_owner.clone();
        let mut markdown_views = self.assistant_markdown_views.borrow_mut();
        let mut text_views = self.assistant_text_views.borrow_mut();
        let message_count = self.assistant_messages.len();
        while markdown_views.len() < message_count {
            let index = markdown_views.len();
            markdown_views.push(crate::markdown::MarkdownView::new(
                400_000 + index * 20_000,
                selection_owner.clone(),
                12.0,
            ));
        }
        while text_views.len() < message_count {
            text_views.push(None);
        }
        if markdown_views.len() > message_count {
            markdown_views.truncate(message_count);
        }
        if text_views.len() > message_count {
            text_views.truncate(message_count);
            self.assistant_selection_owner.set(None);
        }
        for (message_index, message) in self.assistant_messages.iter().enumerate() {
            if message.role == "system" {
                continue;
            }
            let is_tool = message.role == "tool";
            let is_user = message.role == "user";
            let selection_color = theme.colors.accent.opacity(0.28).to_rgb();
            if is_tool || is_user {
                let color = if is_tool {
                    theme.colors.muted_foreground.to_rgb()
                } else {
                    theme.colors.foreground.to_rgb()
                };
                let size = if is_tool { 11.0 } else { 12.0 };
                let mono = is_tool;
                let text = message.content.clone();
                if text_views[message_index].is_none() {
                    let owner = selection_owner.clone();
                    let id = 800_000 + message_index;
                    let entity = cx.new(|cx| {
                        let mut view = SelectableText::new(
                            id,
                            owner,
                            text.clone(),
                            color,
                            size,
                            selection_color,
                            cx,
                        );
                        view.set_monospace(mono, cx);
                        view
                    });
                    text_views[message_index] = Some(entity);
                } else if let Some(entity) = text_views[message_index].clone() {
                    entity.update(cx, |view, cx| {
                        view.set_text(text, cx);
                        view.set_style(color, size, cx);
                        view.set_monospace(mono, cx);
                    });
                }
            } else {
                markdown_views[message_index].set_content(
                    message.content.clone(),
                    &theme,
                    12.0,
                    cx,
                );
            }

            if is_tool {
                let expanded = self.expanded_tool_results.contains(&message_index);
                let mut card = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(6.))
                    .bg(theme.colors.list)
                    .border_1()
                    .border_color(theme.colors.border)
                    .child(
                        div()
                            .id(("tool-result-toggle", message_index))
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .text_size(px(10.))
                            .text_color(theme.colors.muted_foreground)
                            .child(if expanded { "▾" } else { "▸" })
                            .child(format!(
                                "{} · {}",
                                self.i18n.t("assistant.tool"),
                                message.name.as_deref().unwrap_or("tool")
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this.expanded_tool_results.remove(&message_index) {
                                    this.expanded_tool_results.insert(message_index);
                                }
                                cx.notify();
                            })),
                    );
                if expanded {
                    if let Some(entity) = text_views[message_index].clone() {
                        card = card.child(entity);
                    }
                }
                list = list.child(card);
                continue;
            }

            let mut block = div()
                .flex()
                .flex_col()
                .gap_1()
                .when(is_user, |el| el.p_3().rounded(px(6.)).bg(theme.colors.list))
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(if is_user {
                            theme.colors.muted_foreground
                        } else {
                            theme.colors.accent
                        })
                        .child(if is_user {
                            self.i18n.t("assistant.you")
                        } else {
                            self.i18n.t("assistant.assistant")
                        }),
                );
            if !message.content.is_empty() {
                if is_user {
                    if let Some(entity) = text_views[message_index].clone() {
                        block = block.child(entity);
                    }
                } else {
                    block = block.child(markdown_views[message_index].render(&theme));
                }
            }
            if let Some(calls) = &message.tool_calls {
                for call in calls.as_array().into_iter().flatten() {
                    let name = call
                        .get("function")
                        .and_then(|function| function.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("tool");
                    block = block.child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme.colors.muted_foreground)
                            .child(format!("{}: {name}", self.i18n.t("assistant.calling"))),
                    );
                }
            }
            list = list.child(block);
        }
        if self.assistant_loading {
            list = list.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("assistant.thinking")),
            );
        }
        if let Some(error) = &self.assistant_error {
            list = list.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.danger)
                    .child(format!("{}: {error}", self.i18n.t("assistant.error"))),
            );
        }
        if self.assistant_messages.is_empty() {
            list = list
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme.colors.muted_foreground)
                        .child(self.i18n.t("assistant.welcome")),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .pt_2()
                        .child(
                            Button::new("ai-suggest-stream")
                                .compact()
                                .outline()
                                .label(self.i18n.t("assistant.suggest_stream"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.send_assistant_prompt(
                                        this.i18n.t("assistant.suggest_stream").to_string(),
                                        window,
                                        cx,
                                    )
                                })),
                        )
                        .child(
                            Button::new("ai-suggest-filter")
                                .compact()
                                .outline()
                                .label(self.i18n.t("assistant.suggest_filter"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.send_assistant_prompt(
                                        this.i18n.t("assistant.suggest_filter").to_string(),
                                        window,
                                        cx,
                                    )
                                })),
                        )
                        .child(
                            Button::new("ai-suggest-protocols")
                                .compact()
                                .outline()
                                .label(self.i18n.t("assistant.suggest_protocols"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.send_assistant_prompt(
                                        this.i18n.t("assistant.suggest_protocols").to_string(),
                                        window,
                                        cx,
                                    )
                                })),
                        ),
                );
        }

        let body = div()
            .flex_1()
            .min_h(px(0.))
            .relative()
            .child(
                div()
                    .id("assistant-scroll-body")
                    .size_full()
                    .track_scroll(&self.assistant_scroll)
                    .overflow_y_scroll()
                    .on_scroll_wheel(cx.listener(|this, event: &ScrollEvent, _, cx| {
                        let scrolling_up = match event.delta {
                            ScrollDelta::Pixels(point) => point.y.as_f32() > 0.0,
                            ScrollDelta::Lines(point) => point.y > 0.0,
                        };
                        if scrolling_up {
                            this.assistant_follow = false;
                            cx.notify();
                        }
                    }))
                    .on_scroll(cx.listener(|this, _, _, cx| {
                        // Never disable follow from a scroll event: GPUI also
                        // emits these for layout/content changes.
                        if !this.assistant_follow && assistant_at_bottom(&this.assistant_scroll) {
                            this.assistant_follow = true;
                            cx.notify();
                        }
                    }))
                    .child(list),
            )
            .child(
                div()
                    .absolute()
                    .top_0()
                    .right_0()
                    .bottom_0()
                    .w(px(8.))
                    .child(
                        Scrollbar::vertical(&self.assistant_scroll)
                            .mode(ScrollbarMode::Always)
                            .styles(|styles| styles.thumb(|thumb| thumb.bg(theme.colors.accent))),
                    ),
            );
        let input = div()
            .p_2()
            .flex()
            .flex_col()
            .gap_2()
            .bg(theme.colors.background)
            .border_t_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .text_size(px(9.5))
                    .text_color(theme.colors.muted_foreground)
                    .child(self.i18n.t("assistant.packet_context"))
                    .child(self.i18n.t("assistant.read_only"))
                    .child(self.i18n.t("assistant.ctrl_enter"))
                    .child(div().flex_1())
                    .child(
                        div()
                            .max_w(px(130.))
                            .overflow_hidden()
                            .text_color(theme.colors.muted_foreground)
                            .child(config.ai.model.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap_2()
                    .capture_key_down(cx.listener(
                        |this, event: &gpui_kit::KeyDownEvent, window, cx| {
                            let control = event.keystroke.modifiers.control
                                || event.keystroke.modifiers.platform;
                            if control && event.keystroke.key.eq_ignore_ascii_case("enter") {
                                this.send_assistant(window, cx);
                                cx.stop_propagation();
                            } else {
                                this.assistant_follow = true;
                                this.assistant_scroll.scroll_to_bottom();
                            }
                        },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .rounded(px(6.))
                            .border_1()
                            .border_color(theme.colors.border)
                            .bg(theme.colors.list)
                            .child(Textarea::new(&self.assistant_input).h(px(96.)).w_full()),
                    )
                    .child(
                        Button::new("send-assistant")
                            .primary()
                            .flex_shrink_0()
                            .label(self.i18n.t("assistant.send"))
                            .on_click(
                                cx.listener(|this, _, window, cx| this.send_assistant(window, cx)),
                            ),
                    ),
            );

        if self.assistant_follow {
            self.assistant_scroll.scroll_to_bottom();
        }

        div()
            .w(px(self.assistant_width))
            .h_full()
            .flex()
            .flex_col()
            .border_l_1()
            .border_color(theme.colors.border)
            .bg(theme.colors.background)
            .text_color(theme.colors.foreground)
            .child(header)
            .child(context)
            .child(body)
            .child(input)
            .into_any_element()
    }

    fn render_follow(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = Theme::global(cx);
        let stream_id = self.follow_stream_id.unwrap_or_default();
        let title = match self.follow_protocol {
            StreamProtocol::Tcp => self.i18n.t("action.follow_tcp"),
            StreamProtocol::Udp => self.i18n.t("action.follow_udp"),
        };
        let mut header = div()
            .h(px(52.))
            .px_5()
            .flex()
            .items_center()
            .gap_4()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("{title} {stream_id}")),
            );
        if let Some(follow) = &self.follow {
            header = header.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.colors.muted_foreground)
                    .child(format!(
                        "{}: {}    {}: {}",
                        self.i18n.t("follow.client"),
                        follow.client,
                        self.i18n.t("follow.server"),
                        follow.server
                    )),
            );
        }
        header = header.child(div().flex_1()).child(
            Button::new("close-follow")
                .outline()
                .label(self.i18n.t("action.close"))
                .on_click(cx.listener(|this, _, _window, cx| this.close_follow(cx))),
        );

        let body = if self.follow_loading {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("follow.loading"))
                .into_any_element()
        } else if let Some(error) = &self.follow_error {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.danger)
                .child(format!("{}: {error}", self.i18n.t("follow.error")))
                .into_any_element()
        } else if self
            .follow
            .as_ref()
            .map(|follow| follow.chunks.is_empty())
            .unwrap_or(true)
        {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.colors.muted_foreground)
                .child(self.i18n.t("follow.empty"))
                .into_any_element()
        } else {
            div()
                .flex_1()
                .min_h(px(0.))
                .overflow_y_scrollbar()
                .p_4()
                .font_family(theme.mono_font_family.clone())
                .text_size(px(12.))
                .text_color(theme.colors.foreground)
                .child(self.follow_text.clone())
                .into_any_element()
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.colors.background)
            .text_color(theme.colors.foreground)
            .child(header)
            .child(body)
            .into_any_element()
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let colors = Theme::global(cx).colors.clone();
        let row = |label: String, control: AnyElement| {
            div()
                .flex()
                .items_center()
                .gap_3()
                .py_2()
                .child(
                    div()
                        .w(px(150.))
                        .flex_shrink_0()
                        .text_size(px(12.))
                        .text_color(colors.muted_foreground)
                        .child(label),
                )
                .child(div().flex_1().min_w(px(0.)).child(control))
        };

        let mut page = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(colors.background)
            .text_color(colors.foreground)
            .child(self.render_topbar(cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .relative()
                    .flex()
                    .flex_col()
                    .items_center()
                    .p_6()
                    .child(
                        div()
                            .id("settings-backdrop")
                            .absolute()
                            .top_0()
                            .left_0()
                            .size_full()
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.screen = Screen::Main;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .w_full()
                            .max_w(px(760.))
                            .flex()
                            .flex_col()
                            .id("settings-scroll-content")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.screen = Screen::Main;
                                cx.notify();
                            }))
                            .overflow_y_scrollbar()
                            .id("settings-scroll")
                            .child(
                                div()
                                .id("settings-card")
                                .w_full()
                                .flex()
                                .flex_col()
                                .gap_3()
                                .p_6()
                                .rounded(px(12.))
                                .bg(colors.list)
                                .border_1()
                                .border_color(colors.border)
                                .on_click(cx.listener(|_, _, _window, cx| {
                                    cx.stop_propagation();
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(18.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child(self.i18n.t("settings.title")),
                                        )
                                        .child(
                                            Button::new("settings-close")
                                                .outline()
                                                .label(self.i18n.t("action.close"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.screen = Screen::Main;
                                                    cx.notify();
                                                })),
                                        ),
                                )
                                .child(row(
                                    self.i18n.t("settings.language").to_string(),
                                    div()
                                        .flex()
                                        .gap_2()
                                        .child({
                                            let selected =
                                                self.i18n.language() == Language::ZhCn;
                                            let button = if selected {
                                                Button::new("zh").primary()
                                            } else {
                                                Button::new("zh").outline()
                                            };
                                            button
                                                .toggled(selected)
                                                .label("简体中文")
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.i18n.set_language(Language::ZhCn);
                                                    let _ = this.settings.set_language("zh-CN");
                                                    this.refresh_placeholders(w, cx);
                                                    cx.notify();
                                                }))
                                        })
                                        .child({
                                            let selected =
                                                self.i18n.language() == Language::EnUs;
                                            let button = if selected {
                                                Button::new("en").primary()
                                            } else {
                                                Button::new("en").outline()
                                            };
                                            button.toggled(selected).label("English").on_click(
                                                cx.listener(|this, _, w, cx| {
                                                    this.i18n.set_language(Language::EnUs);
                                                    let _ = this.settings.set_language("en-US");
                                                    this.refresh_placeholders(w, cx);
                                                    cx.notify();
                                                }),
                                            )
                                        })
                                        .into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.theme").to_string(),
                                    div()
                                        .flex()
                                        .gap_2()
                                        .child(
                                            {
                                                let selected =
                                                    matches!(self.theme_mode, ThemeMode::Dark);
                                                let button = if selected {
                                                    Button::new("dark").primary()
                                                } else {
                                                    Button::new("dark").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("settings.dark"))
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.set_theme(ThemeMode::Dark, w, cx)
                                                })),
                                        )
                                        .child(
                                            {
                                                let selected =
                                                    matches!(self.theme_mode, ThemeMode::Light);
                                                let button = if selected {
                                                    Button::new("light").primary()
                                                } else {
                                                    Button::new("light").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("settings.light"))
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.set_theme(ThemeMode::Light, w, cx)
                                                })),
                                        )
                                        .into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.frame_time_format").to_string(),
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            Input::new(&self.frame_time_format_input).w_full(),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(colors.muted_foreground)
                                                .child(
                                                    self.i18n
                                                        .t("settings.frame_time_format_hint"),
                                                ),
                                        )
                                        .into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.tshark").to_string(),
                                    div()
                                        .flex()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex_1()
                                                .child(Input::new(&self.tshark_input).w_full()),
                                        )
                                        .child(
                                            Button::new("locate-tshark")
                                                .outline()
                                                .label(self.i18n.t("action.locate"))
                                                .on_click(cx.listener(|_this, _, _window, cx| {
                                                    cx.spawn(async move |this, cx| {
                                                        if let Some(file) = rfd::AsyncFileDialog::new()
                                                            .add_filter("tshark", &["exe"])
                                                            .pick_file()
                                                            .await
                                                        {
                                                            let path = file
                                                                .path()
                                                                .display()
                                                                .to_string();
                                                            this.update(cx, |this, cx| {
                                                                this.pending_tshark_path =
                                                                    Some(path);
                                                                cx.notify();
                                                            })
                                                            .ok();
                                                        }
                                                    })
                                                    .detach();
                                                })),
                                        )
                                        .into_any_element(),
                                ))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(colors.muted_foreground)
                                        .child(self.i18n.t("settings.tshark_hint")),
                                )
                                .child(row(
                                    self.i18n.t("settings.cache_dir").to_string(),
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w(px(0.))
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_size(px(10.))
                                                .child(self.cache_dir_display.clone()),
                                        )
                                        .child(
                                            Button::new("choose-cache-dir")
                                                .outline()
                                                .label(self.i18n.t("action.choose_folder"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    let start_dir = this.cache_dir_display.clone();
                                                    cx.spawn(async move |this, cx| {
                                                        if let Some(folder) = rfd::AsyncFileDialog::new()
                                                            .set_directory(start_dir)
                                                            .pick_folder()
                                                            .await
                                                        {
                                                            let path = folder
                                                                .path()
                                                                .display()
                                                                .to_string();
                                                            this.update(cx, |this, cx| {
                                                                match this.settings.set_cache_dir(Some(path.clone())) {
                                                                    Ok(()) => {
                                                                        this.cache_dir_display = path;
                                                                        this.settings_status = Some(
                                                                            this.i18n
                                                                                .t("settings.cache_dir_saved")
                                                                                .to_string(),
                                                                        );
                                                                    }
                                                                    Err(error) => {
                                                                        this.settings_status =
                                                                            Some(error.to_string());
                                                                    }
                                                                }
                                                                cx.notify();
                                                            })
                                                            .ok();
                                                        }
                                                    })
                                                    .detach();
                                                })),
                                        )
                                        .child(
                                            Button::new("default-cache-dir")
                                                .outline()
                                                .label(self.i18n.t("action.default"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    match this.settings.set_cache_dir(None) {
                                                        Ok(()) => {
                                                            this.cache_dir_display =
                                                                default_cache_dir();
                                                            this.settings_status = Some(
                                                                this.i18n
                                                                    .t("settings.cache_dir_saved")
                                                                    .to_string(),
                                                            );
                                                        }
                                                        Err(error) => {
                                                            this.settings_status =
                                                                Some(error.to_string());
                                                        }
                                                    }
                                                    cx.notify();
                                                })),
                                        )
                                        .into_any_element(),
                                ))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(colors.muted_foreground)
                                        .child(self.i18n.t("settings.cache_dir_hint")),
                                )
                                .child(div().h(px(1.)).bg(colors.border).my_2())
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(self.i18n.t("settings.ai")),
                                )
                                .child(row(
                                    self.i18n.t("settings.provider").to_string(),
                                    div()
                                        .flex()
                                        .gap_2()
                                        .child(
                                            {
                                                let selected = self.ai_template == "deepseek";
                                                let button = if selected {
                                                    Button::new("tpl-deepseek").primary()
                                                } else {
                                                    Button::new("tpl-deepseek").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("ai.deepseek"))
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.choose_template("deepseek", w, cx)
                                                })),
                                        )
                                        .child(
                                            {
                                                let selected = self.ai_template == "openai";
                                                let button = if selected {
                                                    Button::new("tpl-openai").primary()
                                                } else {
                                                    Button::new("tpl-openai").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("ai.openai"))
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.choose_template("openai", w, cx)
                                                })),
                                        )
                                        .child(
                                            {
                                                let selected = self.ai_template == "ollama";
                                                let button = if selected {
                                                    Button::new("tpl-ollama").primary()
                                                } else {
                                                    Button::new("tpl-ollama").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("ai.ollama"))
                                                .on_click(cx.listener(|this, _, w, cx| {
                                                    this.choose_template("ollama", w, cx)
                                                })),
                                        )
                                        .child(
                                            {
                                                let selected = self.ai_template == "custom";
                                                let button = if selected {
                                                    Button::new("tpl-custom").primary()
                                                } else {
                                                    Button::new("tpl-custom").outline()
                                                };
                                                button.toggled(selected)
                                            }
                                                .label(self.i18n.t("ai.custom"))
                                                .on_click(cx.listener(|this, _, _w, cx| {
                                                    this.ai_template = "custom".into();
                                                    cx.notify();
                                                })),
                                        )
                                        .into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.base_url").to_string(),
                                    Input::new(&self.ai_base_input).w_full().into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.model").to_string(),
                                    Input::new(&self.ai_model_input).w_full().into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.max_tool_rounds").to_string(),
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .w(px(100.))
                                                .child(Input::new(&self.ai_rounds_input).w_full()),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(colors.muted_foreground)
                                                .child(self.i18n.t("settings.max_tool_rounds_hint")),
                                        )
                                        .into_any_element(),
                                ))
                                .child(row(
                                    self.i18n.t("settings.api_key").to_string(),
                                    Input::new(&self.ai_key_input).w_full().into_any_element(),
                                ))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(colors.muted_foreground)
                                        .child(self.i18n.t("settings.api_key_hint")),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(colors.muted_foreground)
                                        .child(self.i18n.t("settings.ai_note")),
                                )
                                .child(div().h(px(1.)).bg(colors.border))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(self.i18n.t("settings.mcp")),
                                )
                                .child(row(
                                    self.i18n.t("settings.mcp_port").to_string(),
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .child(
                                            div()
                                                .w(px(100.))
                                                .child(Input::new(&self.mcp_port_input).w_full()),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(colors.muted_foreground)
                                                .child(self.i18n.t("settings.mcp_port_hint")),
                                        )
                                        .into_any_element(),
                                ))
                                .child({
                                    let status = self.mcp_status.as_ref().map(|status| {
                                        let status = status.lock();
                                        (
                                            status.running,
                                            status.port,
                                            status.token.clone(),
                                            status.token_file.display().to_string(),
                                            status.error.clone(),
                                        )
                                    });
                                    match status {
                                        Some((running, port, token, token_file, error)) => div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(if running {
                                                        colors.success
                                                    } else {
                                                        colors.danger
                                                    })
                                                    .child(if running {
                                                        format!(
                                                            "127.0.0.1:{port} · {}",
                                                            self.i18n.t("settings.mcp_running")
                                                        )
                                                    } else {
                                                        format!(
                                                            "{}: {}",
                                                            self.i18n.t("settings.mcp_unavailable"),
                                                            error.unwrap_or_default()
                                                        )
                                                    }),
                                            )
                                            .child({
                                                let masked = if token.len() > 16 {
                                                    format!(
                                                        "{}…{}",
                                                        &token[..8],
                                                        &token[token.len() - 8..]
                                                    )
                                                } else {
                                                    token.clone()
                                                };
                                                div()
                                                    .text_size(px(10.))
                                                    .text_color(colors.muted_foreground)
                                                    .child(format!("Bearer {masked}\n{token_file}"))
                                            })
                                            .child(
                                                div()
                                                    .text_size(px(10.))
                                                    .text_color(colors.muted_foreground)
                                                    .child(self.i18n.t("settings.mcp_hint")),
                                            )
                                            .into_any_element(),
                                        None => div()
                                            .text_size(px(11.))
                                            .text_color(colors.danger)
                                            .child(self.i18n.t("settings.mcp_unavailable"))
                                            .into_any_element(),
                                    }
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_3()
                                        .child(
                                            Button::new("save-settings")
                                                .primary()
                                                .label(self.i18n.t("action.save"))
                                                .on_click(cx.listener(|this, _, _w, cx| {
                                                    this.save_settings(cx)
                                                })),
                                        )
                                        .when_some(self.settings_status.clone(), |el, status| {
                                            el.child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(colors.success)
                                                    .child(status),
                                            )
                                        }),
                                ),
                            ),
                    ),
            )
            .child(
                div()
                    .h(px(44.))
                    .px_6()
                    .flex()
                    .items_center()
                    .border_t_1()
                    .border_color(colors.border)
                    .child(
                        Button::new("back")
                            .outline()
                            .label(self.i18n.t("action.back"))
                            .on_click(cx.listener(|this, _, _w, cx| {
                                this.screen = Screen::Main;
                                cx.notify();
                            })),
                    ),
            );

        page =
            page.child(div())
                .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                    this.open_dropped_paths(paths, cx);
                }));
        page.into_any_element()
    }
}

impl Render for WorkbenchView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(path) = self.pending_tshark_path.take() {
            self.tshark_input
                .update(cx, |state, cx| state.set_value(path, window, cx));
        }
        if !self.querying && !self.importing {
            if let Some(filter) = self.pending_filter.take() {
                self.filter_input
                    .update(cx, |state, cx| state.set_value(filter, window, cx));
                self.start_query(cx);
            }
        }
        match self.screen {
            Screen::Main => self.render_main(cx),
            Screen::Settings => self.render_settings(cx),
            Screen::Follow => self.render_follow(cx),
        }
    }
}

#[derive(Clone)]
struct TabEntry {
    session_id: u64,
    view: Entity<WorkbenchView>,
}

#[derive(Clone)]
struct TabWindowRegistration {
    host_id: u64,
    host: WeakEntity<TabWindowView>,
    bounds: Bounds<Pixels>,
}

#[derive(Clone)]
struct TabDrag {
    source_host_id: u64,
    session_id: u64,
    title: String,
}

struct TabDragPreview {
    title: String,
}

impl Render for TabDragPreview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx);
        div()
            .px(px(10.))
            .py(px(4.))
            .rounded(px(4.))
            .bg(theme.colors.list)
            .border_1()
            .border_color(theme.colors.border)
            .text_size(px(11.))
            .text_color(theme.colors.foreground)
            .child(self.title.clone())
    }
}

thread_local! {
    static TAB_WINDOW_REGISTRY: std::cell::RefCell<Vec<TabWindowRegistration>> =
        std::cell::RefCell::new(Vec::new());
    static NEXT_TAB_WINDOW_ID: std::cell::Cell<u64> = std::cell::Cell::new(1);
    static CURRENT_TAB_DRAG: std::cell::RefCell<Option<TabDrag>> =
        std::cell::RefCell::new(None);
}

fn next_tab_window_id() -> u64 {
    NEXT_TAB_WINDOW_ID.with(|next| {
        let id = next.get();
        next.set(id.saturating_add(1));
        id
    })
}

fn register_tab_window(
    host_id: u64,
    host: WeakEntity<TabWindowView>,
    bounds: Bounds<Pixels>,
) {
    TAB_WINDOW_REGISTRY.with(|registry| {
        let mut registry = registry.borrow_mut();
        registry.retain(|entry| entry.host_id != host_id && entry.host.upgrade().is_some());
        registry.push(TabWindowRegistration {
            host_id,
            host,
            bounds,
        });
    });
}

fn remove_tab_window(host_id: u64) {
    TAB_WINDOW_REGISTRY.with(|registry| {
        registry
            .borrow_mut()
            .retain(|entry| entry.host_id != host_id);
    });
}

fn tab_window_by_id(host_id: u64) -> Option<Entity<TabWindowView>> {
    TAB_WINDOW_REGISTRY.with(|registry| {
        registry
            .borrow()
            .iter()
            .find(|entry| entry.host_id == host_id)
            .and_then(|entry| entry.host.upgrade())
    })
}

fn tab_window_at(point: Point<Pixels>, exclude_host_id: u64) -> Option<Entity<TabWindowView>> {
    TAB_WINDOW_REGISTRY.with(|registry| {
        let mut registry = registry.borrow_mut();
        registry.retain(|entry| entry.host.upgrade().is_some());
        registry
            .iter()
            .find(|entry| entry.host_id != exclude_host_id && entry.bounds.contains(&point))
            .and_then(|entry| entry.host.upgrade())
    })
}

fn initial_tab_window_bounds(cx: &App) -> WindowBounds {
    const WIDTH_RATIO: f32 = 0.75;
    const ASPECT_RATIO: f32 = 1360.0 / 860.0;
    const FALLBACK_WIDTH: f32 = 1360.0;
    const FALLBACK_HEIGHT: f32 = 860.0;

    let (screen_x, screen_y, screen_width, screen_height) = cx
        .primary_display()
        .map(|display| {
            let bounds = display.bounds();
            (
                bounds.origin.x.as_f32(),
                bounds.origin.y.as_f32(),
                bounds.size.width.as_f32(),
                bounds.size.height.as_f32(),
            )
        })
        .filter(|(_, _, width, height)| *width > 0.0 && *height > 0.0)
        .unwrap_or((0.0, 0.0, FALLBACK_WIDTH, FALLBACK_HEIGHT));

    let width = (screen_width * WIDTH_RATIO).max(640.0);
    let height = width / ASPECT_RATIO;
    let origin_x = screen_x + (screen_width - width) / 2.0;
    let origin_y = screen_y + (screen_height - height) / 2.0;

    WindowBounds::Windowed(Bounds {
        origin: point(px(origin_x), px(origin_y)),
        size: size(px(width), px(height)),
    })
}

pub fn open_tab_window(
    ctx: &KernelContext,
    cx: &mut App,
    initial_path: Option<PathBuf>,
) -> anyhow::Result<()> {
    let ctx_for_window = ctx.clone();
    let options = WindowOptions {
        window_bounds: Some(initial_tab_window_bounds(cx)),
        titlebar: Some(TitlebarOptions {
            title: Some("SharkQL".into()),
            ..TitlebarOptions::default()
        }),
        ..WindowOptions::default()
    };
    cx.open_window(options, move |window, cx| {
        cx.new(|cx| TabWindowView::new(&ctx_for_window, window, cx, initial_path))
    })
    .map_err(|error| anyhow::anyhow!("open SharkQL window: {error}"))?;
    Ok(())
}

fn open_tab_window_with_views(
    ctx: &KernelContext,
    views: Vec<Entity<WorkbenchView>>,
    bounds: Option<Bounds<Pixels>>,
    cx: &mut App,
) -> anyhow::Result<()> {
    let ctx_for_window = ctx.clone();
    let window_bounds = match bounds {
        Some(bounds) => WindowBounds::Windowed(Bounds {
            origin: point(bounds.origin.x + px(24.), bounds.origin.y + px(24.)),
            size: bounds.size,
        }),
        None => initial_tab_window_bounds(cx),
    };
    let options = WindowOptions {
        window_bounds: Some(window_bounds),
        titlebar: Some(TitlebarOptions {
            title: Some("SharkQL".into()),
            ..TitlebarOptions::default()
        }),
        ..WindowOptions::default()
    };
    cx.open_window(options, move |window, cx| {
        cx.new(|cx| TabWindowView::new_with_views(&ctx_for_window, window, cx, views))
    })
    .map_err(|error| anyhow::anyhow!("open SharkQL window: {error}"))?;
    Ok(())
}

struct TabWindowView {
    ui_ctx: KernelContext,
    hub: Arc<CaptureHub>,
    i18n: Rc<I18n>,
    tabs: Vec<TabEntry>,
    active: usize,
    host_id: u64,
    window_handle: AnyWindowHandle,
    titles: Vec<String>,
    window_title: String,
}

impl TabWindowView {
    fn new(
        ctx: &KernelContext,
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_path: Option<PathBuf>,
    ) -> Self {
        let view = cx.new(|cx| WorkbenchView::new_for_tab(ctx, window, cx, initial_path));
        Self::new_with_views(ctx, window, cx, vec![view])
    }

    fn new_with_views(
        ctx: &KernelContext,
        window: &mut Window,
        cx: &mut Context<Self>,
        views: Vec<Entity<WorkbenchView>>,
    ) -> Self {
        let hub = (*ctx
            .require::<Arc<CaptureHub>>("capture.hub")
            .expect("capture hub must be active"))
        .clone();
        let i18n = ctx
            .require::<I18n>("i18n")
            .expect("i18n plugin must be active");
        let tabs = views
            .into_iter()
            .map(|view| TabEntry {
                session_id: view.read(cx).session_id,
                view,
            })
            .collect::<Vec<_>>();
        let titles = tabs
            .iter()
            .map(|tab| Self::title_for_view(&tab.view, cx))
            .collect::<Vec<_>>();
        if let Some(tab) = tabs.first() {
            hub.set_active(tab.session_id);
        }
        let this = Self {
            ui_ctx: ctx.clone(),
            hub: hub.clone(),
            i18n,
            tabs,
            active: 0,
            host_id: next_tab_window_id(),
            window_handle: window.window_handle(),
            titles,
            window_title: String::new(),
        };

        let active_rx = hub.subscribe_active();
        cx.spawn(async move |this, cx| {
            while let Ok(id) = active_rx.recv().await {
                log::info!("tab window received active session {id}");
                let alive = this
                    .update_in(cx, |this, window, cx| {
                        if let Some(index) = this.tabs.iter().position(|tab| tab.session_id == id) {
                            if this.active != index {
                                this.active = index;
                                this.sync_active(window, cx);
                                window.activate_window();
                            }
                        }
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();

        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(350))
                .await;
            let alive = this
                .update(cx, |this, cx| {
                    this.refresh_titles(cx);
                    !this.tabs.is_empty()
                })
                .unwrap_or(false);
            if !alive {
                break;
            }
        })
        .detach();

        this
    }

    fn title_for_view(view: &Entity<WorkbenchView>, cx: &App) -> String {
        let view = view.read(cx);
        view.capture
            .current_path()
            .and_then(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| view.i18n.t("tabs.new").to_string())
    }

    fn titles_now(&self, cx: &App) -> Vec<String> {
        self.tabs
            .iter()
            .map(|tab| Self::title_for_view(&tab.view, cx))
            .collect()
    }

    fn refresh_titles(&mut self, cx: &mut Context<Self>) {
        let titles = self.titles_now(cx);
        if titles != self.titles {
            self.titles = titles;
            cx.notify();
        }
    }

    fn sync_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active) else {
            return;
        };
        log::info!("sync active host session={}", tab.session_id);
        self.hub.set_active(tab.session_id);
        let title = format!("{} - SharkQL", self.titles_now(cx).get(self.active).cloned().unwrap_or_default());
        self.window_title = title.clone();
        window.set_window_title(&title);
        cx.notify();
    }

    fn activate(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.tabs.len() || self.active == index {
            return;
        }
        log::info!(
            "activate tab index={index} session={}",
            self.tabs[index].session_id
        );
        self.active = index;
        self.sync_active(window, cx);
    }

    fn new_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctx = self.ui_ctx.clone();
        let view = cx.new(|cx| WorkbenchView::new_for_tab(&ctx, window, cx, None));
        let session_id = view.read(cx).session_id;
        log::info!("new tab session={session_id}");
        self.tabs.push(TabEntry { session_id, view });
        self.active = self.tabs.len() - 1;
        self.refresh_titles(cx);
        self.sync_active(window, cx);
    }

    fn close_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index >= self.tabs.len() {
            return;
        }
        let tab = self.tabs.remove(index);
        log::info!("close tab session={}", tab.session_id);
        self.hub.remove_capture(tab.session_id);
        if self.tabs.is_empty() {
            window.remove_window();
            return;
        }
        if index < self.active {
            self.active -= 1;
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        self.refresh_titles(cx);
        self.sync_active(window, cx);
    }

    fn remove_tab_by_session(&mut self, session_id: u64) -> Option<(TabEntry, bool)> {
        let index = self
            .tabs
            .iter()
            .position(|tab| tab.session_id == session_id)?;
        let tab = self.tabs.remove(index);
        if index < self.active {
            self.active -= 1;
        }
        if self.tabs.is_empty() {
            self.active = 0;
        } else if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        Some((tab, self.tabs.is_empty()))
    }

    fn accept_tab_drop(
        &mut self,
        drag: &TabDrag,
        insert_index: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        log::info!(
            "accept tab drop source_host={} session={} target_host={} insert={insert_index:?}",
            drag.source_host_id,
            drag.session_id,
            self.host_id
        );
        CURRENT_TAB_DRAG.with(|slot| {
            *slot.borrow_mut() = None;
        });
        if drag.source_host_id == self.host_id {
            let Some(source_index) = self
                .tabs
                .iter()
                .position(|tab| tab.session_id == drag.session_id)
            else {
                return;
            };
            let target_before = insert_index.unwrap_or(self.tabs.len()).min(self.tabs.len());
            let tab = self.tabs.remove(source_index);
            let target = if source_index < target_before {
                target_before - 1
            } else {
                target_before
            }
            .min(self.tabs.len());
            self.tabs.insert(target, tab);
            self.active = target;
            self.refresh_titles(cx);
            self.sync_active(window, cx);
            return;
        }

        let Some(source_host) = tab_window_by_id(drag.source_host_id) else {
            return;
        };
        let removed = source_host.update(cx, |source, cx| {
            let removed = source.remove_tab_by_session(drag.session_id);
            if removed.is_some() {
                source.refresh_titles(cx);
                cx.notify();
            }
            removed
        });
        let Some((tab, empty)) = removed else {
            return;
        };
        let target = insert_index.unwrap_or(self.tabs.len()).min(self.tabs.len());
        self.tabs.insert(target, tab);
        self.active = target;
        self.refresh_titles(cx);
        self.sync_active(window, cx);
        if empty {
            let handle = source_host.read(cx).window_handle;
            let _ = cx.update_window(handle, |_, window, _| window.remove_window());
        }
    }

    fn drop_tab_outside(
        &mut self,
        drag: TabDrag,
        cursor: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        CURRENT_TAB_DRAG.with(|slot| {
            *slot.borrow_mut() = None;
        });
        let bounds = window.bounds();
        let screen_position = point(bounds.origin.x + cursor.x, bounds.origin.y + cursor.y);
        log::info!(
            "tab drag left window at cursor=({},{}) screen=({},{}) source={} session={}",
            cursor.x.as_f32(),
            cursor.y.as_f32(),
            screen_position.x.as_f32(),
            screen_position.y.as_f32(),
            drag.source_host_id,
            drag.session_id
        );
        let same_host = drag.source_host_id == self.host_id;
        let (tab, empty, source_handle) = if same_host {
            let Some((tab, empty)) = self.remove_tab_by_session(drag.session_id) else {
                return;
            };
            (tab, empty, self.window_handle)
        } else {
            let Some(source_host) = tab_window_by_id(drag.source_host_id) else {
                return;
            };
            let removed = source_host.update(cx, |source, cx| {
                let removed = source.remove_tab_by_session(drag.session_id);
                if removed.is_some() {
                    source.refresh_titles(cx);
                    cx.notify();
                }
                removed
            });
            let Some((tab, empty)) = removed else {
                return;
            };
            let handle = source_host.read(cx).window_handle;
            (tab, empty, handle)
        };

        if let Some(target) = tab_window_at(screen_position, self.host_id) {
            let target_handle = target.read(cx).window_handle;
            let target_session = tab.session_id;
            let tab_for_target = tab.clone();
            target.update(cx, |target, cx| {
                let index = target.tabs.len();
                target.tabs.push(tab_for_target);
                target.active = index;
                target.refresh_titles(cx);
                target.hub.set_active(target_session);
                cx.notify();
            });
            let _ = cx.update_window(target_handle, |_, window, _| {
                window.activate_window();
            });
            if empty {
                if same_host {
                    window.remove_window();
                } else {
                    let _ =
                        cx.update_window(source_handle, |_, window, _| window.remove_window());
                }
            } else if same_host {
                self.refresh_titles(cx);
                cx.notify();
            }
            return;
        }

        let new_bounds = Bounds {
            origin: point(
                screen_position.x - px(100.),
                screen_position.y - px(14.),
            ),
            size: bounds.size,
        };
        if let Err(error) = open_tab_window_with_views(
            &self.ui_ctx,
            vec![tab.view.clone()],
            Some(new_bounds),
            cx,
        ) {
            log::error!("detach tab: {error}");
            self.restore_moved_tab(&drag, tab, same_host, window, cx);
            return;
        }

        if empty {
            if same_host {
                window.remove_window();
            } else {
                let _ = cx.update_window(source_handle, |_, window, _| window.remove_window());
            }
        } else if same_host {
            self.refresh_titles(cx);
            cx.notify();
        }
    }

    fn restore_moved_tab(
        &mut self,
        drag: &TabDrag,
        tab: TabEntry,
        same_host: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if same_host {
            self.tabs.push(tab);
            self.active = self.tabs.len() - 1;
            self.refresh_titles(cx);
            self.sync_active(window, cx);
        } else if let Some(source_host) = tab_window_by_id(drag.source_host_id) {
            source_host.update(cx, |source, cx| {
                let session_id = tab.session_id;
                source.tabs.push(tab);
                source.active = source.tabs.len() - 1;
                source.hub.set_active(session_id);
                source.refresh_titles(cx);
                cx.notify();
            });
        }
    }
}

impl Drop for TabWindowView {
    fn drop(&mut self) {
        for tab in &self.tabs {
            self.hub.remove_capture(tab.session_id);
        }
        remove_tab_window(self.host_id);
    }
}

impl Render for TabWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        register_tab_window(
            self.host_id,
            cx.entity().downgrade(),
            window.bounds(),
        );
        if self.tabs.is_empty() {
            return div().size_full();
        }
        let theme = Theme::global(cx).clone();
        let titles = self.titles_now(cx);
        if titles != self.titles {
            self.titles = titles;
        }
        let active = self.active.min(self.tabs.len() - 1);
        self.active = active;
        let active_title = self
            .titles
            .get(active)
            .cloned()
            .unwrap_or_else(|| "SharkQL".to_string());
        let window_title = format!("{active_title} - SharkQL");
        if window_title != self.window_title {
            self.window_title = window_title.clone();
            window.set_window_title(&window_title);
        }

        let mut bar = div()
            .flex()
            .items_center()
            .gap_1()
            .h(px(32.))
            .px_2()
            .flex_shrink_0()
            .bg(theme.colors.list_head)
            .border_b_1()
            .border_color(theme.colors.border)
            .text_size(px(11.));
        for index in 0..self.tabs.len() {
            let tab = self.tabs[index].clone();
            let selected = index == active;
            let title = self
                .titles
                .get(index)
                .cloned()
                .unwrap_or_default();
            let close_tooltip = self.i18n.t("tabs.close");
            let drag = TabDrag {
                source_host_id: self.host_id,
                session_id: tab.session_id,
                title: title.clone(),
            };
            let tab_element = div()
                .id(("window-tab", tab.session_id as usize))
                .flex()
                .items_center()
                .gap_1()
                .h(px(26.))
                .px_2()
                .rounded(px(4.))
                .cursor_pointer()
                .bg(if selected {
                    theme.colors.background
                } else {
                    theme.colors.list_head
                })
                .text_color(if selected {
                    theme.colors.foreground
                } else {
                    theme.colors.muted_foreground
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.activate(index, window, cx);
                }))
                .on_drag(drag, |drag, _offset, _window, cx| {
                    log::info!(
                        "tab drag started session={} source_host={}",
                        drag.session_id,
                        drag.source_host_id
                    );
                    CURRENT_TAB_DRAG.with(|slot| {
                        *slot.borrow_mut() = Some(drag.clone());
                    });
                    let title = drag.title.clone();
                    cx.new(|_| TabDragPreview { title })
                })
                .on_drop::<TabDrag>(cx.listener(move |this, drag, window, cx| {
                    this.accept_tab_drop(drag, Some(index), window, cx);
                }))
                .child(
                    div()
                        .max_w(px(180.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(title),
                )
                .child(
                    Button::new(("window-tab-close", tab.session_id as usize))
                        .compact()
                        .outline()
                        .label("×")
                        .tooltip(close_tooltip)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(index, window, cx);
                        })),
                );
            bar = bar.child(tab_element);
        }
        bar = bar
            .child(
                Button::new("new-window-tab")
                    .compact()
                    .outline()
                    .label("+")
                    .tooltip(self.i18n.t("tabs.new_button"))
                    .on_click(cx.listener(|this, _, window, cx| this.new_tab(window, cx))),
            )
            .child(div().flex_1());
        bar = bar.on_drop::<TabDrag>(cx.listener(|this, drag, window, cx| {
            this.accept_tab_drop(drag, None, window, cx);
        }));
        let active_view = self.tabs[active].view.clone();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.colors.background)
            .text_color(theme.colors.foreground)
            .child(bar)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .child(active_view),
            )
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _, _window, _cx| {
                if let Some(tab) = this.tabs.get(this.active) {
                    this.hub.set_active(tab.session_id);
                }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(|_this, _, _window, _cx| {
                CURRENT_TAB_DRAG.with(|slot| {
                    *slot.borrow_mut() = None;
                });
            }))
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, event: &MouseUpEvent, window, cx| {
                    let bounds = window.bounds();
                    let screen_position =
                        point(bounds.origin.x + event.position.x, bounds.origin.y + event.position.y);
                    if bounds.contains(&screen_position) {
                        CURRENT_TAB_DRAG.with(|slot| {
                            *slot.borrow_mut() = None;
                        });
                        return;
                    }
                    let drag = CURRENT_TAB_DRAG.with(|slot| slot.borrow_mut().take());
                    if let Some(drag) = drag {
                        this.drop_tab_outside(drag, event.position, window, cx);
                    }
                }),
            )
    }
}

fn sanitize_stream_bytes(data: &[u8]) -> String {
    let decoded = String::from_utf8_lossy(data)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    decoded
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' {
                character
            } else if character.is_control() {
                '.'
            } else {
                character
            }
        })
        .collect()
}

fn assistant_at_bottom(handle: &ScrollHandle) -> bool {
    let offset = handle.offset().y.as_f32();
    let max = handle.max_offset().y.as_f32();
    max <= 1.0 || (offset + max).abs() <= 2.0
}

fn default_cache_dir() -> String {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SharkQL")
        .join("captures")
        .display()
        .to_string()
}

fn normalize_api_key(key: &str) -> String {
    let key = key.trim().trim_matches('"').trim();
    let key = key
        .strip_prefix("Bearer ")
        .or_else(|| key.strip_prefix("bearer "))
        .unwrap_or(key);
    key.trim().to_string()
}

fn default_collapsed_nodes(exact: &ExactDetail) -> std::collections::HashSet<usize> {
    // Start with every protocol and every nested field group folded. Expanding
    // a protocol reveals only its direct fields; expanding a field group
    // reveals its children. This matches a normal protocol-tree inspector
    // instead of dumping all inner groups open.
    exact
        .items
        .iter()
        .enumerate()
        .filter(|(index, _)| exact_has_children(exact, *index))
        .map(|(index, _)| index)
        .collect()
}

fn exact_has_children(exact: &ExactDetail, index: usize) -> bool {
    let depth = exact.items[index].depth;
    exact
        .items
        .get(index + 1)
        .map(|next| next.depth > depth)
        .unwrap_or(false)
}

fn exact_visible_indices(
    exact: &ExactDetail,
    collapsed: &std::collections::HashSet<usize>,
) -> Vec<usize> {
    let mut visible = Vec::new();
    let mut hidden_below: Option<u16> = None;
    for (index, item) in exact.items.iter().enumerate() {
        if let Some(depth) = hidden_below {
            if item.depth > depth {
                continue;
            }
            hidden_below = None;
        }
        visible.push(index);
        if collapsed.contains(&index) {
            hidden_below = Some(item.depth);
        }
    }
    visible
}

fn exact_item_range(exact: &ExactDetail, index: usize) -> Option<(usize, usize)> {
    let item = exact.items.get(index)?;
    let pos = item.pos as usize;
    let size = item.size as usize;
    if size > 0 {
        return Some((pos, size));
    }
    if !item.is_proto {
        return None;
    }

    let mut start = usize::MAX;
    let mut end = 0;
    for child in exact.items.iter().skip(index + 1) {
        if child.depth <= item.depth {
            break;
        }
        if child.size > 0 {
            let child_pos = child.pos as usize;
            start = start.min(child_pos);
            end = end.max(child_pos + child.size as usize);
        }
    }
    (end > start).then_some((start, end - start))
}

fn follow_text(i18n: &I18n, stream: &FollowStream) -> String {
    if !stream.directions.is_empty() {
        let mut out = String::new();
        for direction in &stream.directions {
            let heading = if direction.from_client {
                i18n.t("follow.to_server")
            } else {
                i18n.t("follow.to_client")
            };
            let frames = direction
                .frames
                .iter()
                .take(12)
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(
                "=== {heading} · {} · {} {} · {} {} · {} {} ===\n",
                i18n.t("follow.reassembled"),
                direction.data.len(),
                i18n.t("follow.bytes"),
                direction.segments,
                i18n.t("follow.segments"),
                i18n.t("follow.frames"),
                frames
            ));
            let mut cursor = 0;
            for &(gap_start, gap_len) in &direction.gaps {
                if gap_start > cursor {
                    out.push_str(&sanitize_stream_bytes(
                        &direction.data[cursor..gap_start.min(direction.data.len())],
                    ));
                }
                out.push_str(&format!(
                    "\n[{} {} {}]\n",
                    i18n.t("follow.gap"),
                    gap_len,
                    i18n.t("follow.bytes")
                ));
                cursor = gap_start.saturating_add(gap_len);
            }
            if cursor < direction.data.len() {
                out.push_str(&sanitize_stream_bytes(&direction.data[cursor..]));
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        return out;
    }

    if stream.chunks.is_empty() {
        return i18n.t("follow.empty").to_string();
    }
    let mut out = String::new();
    for chunk in &stream.chunks {
        let direction = if chunk.from_client {
            i18n.t("follow.to_server")
        } else {
            i18n.t("follow.to_client")
        };
        out.push_str(&format!(
            "=== {direction} · {} {} · {} {} ===\n",
            i18n.t("follow.frame"),
            chunk.frame_no,
            chunk.data.len(),
            i18n.t("follow.bytes")
        ));
        let text = sanitize_stream_bytes(&chunk.data);
        out.push_str(&text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        if out.len() > 2 * 1024 * 1024 {
            out.push_str("... [stream truncated at 2 MB]\n");
            break;
        }
    }
    out
}

fn header_cell(label: &str, width: f32, right: bool) -> AnyElement {
    let mut cell = div()
        .flex_shrink_0()
        .h_full()
        .flex()
        .items_center()
        .px_1()
        .overflow_hidden()
        .whitespace_nowrap()
        .text_size(px(10.))
        .child(label.to_string());
    if width > 0.0 {
        cell = cell.w(px(width));
    } else {
        cell = cell.flex_1();
    }
    if right {
        cell = cell.justify_end();
    }
    cell.into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_packet_placeholder(
    index: usize,
    page: usize,
    error: Option<&str>,
    theme: &Theme,
    i18n: &I18n,
    view: WeakEntity<WorkbenchView>,
    generation: u64,
) -> AnyElement {
    let failed = error.is_some();
    let text = match error {
        Some(error) => format!("{}: {error}", i18n.t("packets.page_failed")),
        None => i18n.t("packets.page_loading").to_string(),
    };
    let mut row = div()
        .id(("packet-placeholder", index))
        .flex()
        .items_center()
        .h(px(24.))
        .w_full()
        .px_2()
        .border_b_1()
        .border_color(theme.colors.border)
        .text_size(px(11.))
        .line_height(px(14.))
        .text_color(theme.colors.muted_foreground)
        .bg(if index % 2 == 0 {
            theme.colors.list
        } else {
            theme.colors.list_even
        });
    if failed {
        row = row.cursor_pointer().on_click(move |_, _window, cx| {
            view.update(cx, |this, cx| {
                this.retry_packet_page(page, generation, cx);
            })
            .ok();
        });
    }
    row.child(
        div()
            .flex_1()
            .min_w(px(0.))
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .child(text),
    )
    .into_any_element()
}

fn render_packet_row(
    row: &FrameRow,
    index: usize,
    selected: bool,
    detail_open: bool,
    theme: &Theme,
    i18n: &I18n,
    view: WeakEntity<WorkbenchView>,
    time_format: &str,
    time_width: f32,
) -> AnyElement {
    let time = format_timestamp(row.ts_epoch_ns, time_format);
    let source = format_endpoint(&row.src, row.src_port);
    let destination = format_endpoint(&row.dst, row.dst_port);
    let protocol = row.top_protocol.to_ascii_uppercase();
    let protocol_color = protocol_color(&row.top_protocol, theme);
    let hover_bg = theme.colors.list_hover;

    let stream = if let Some(stream_id) = row.tcp_stream {
        Some((StreamProtocol::Tcp, stream_id))
    } else {
        row.udp_stream
            .map(|stream_id| (StreamProtocol::Udp, stream_id))
    };
    let transport = match stream {
        Some((StreamProtocol::Tcp, _)) => Some("tcp"),
        Some((StreamProtocol::Udp, _)) => Some("udp"),
        None if row.top_protocol.eq_ignore_ascii_case("tcp") => Some("tcp"),
        None if row.top_protocol.eq_ignore_ascii_case("udp") => Some("udp"),
        None => None,
    };
    let source_ip = (!row.src.is_empty()).then(|| format!("ip.src == {}", row.src));
    let destination_ip = (!row.dst.is_empty()).then(|| format!("ip.dst == {}", row.dst));
    let source_endpoint = source_ip
        .as_ref()
        .and_then(|filter| Some((filter, row.src_port?, transport?)))
        .map(|(filter, port, transport)| format!("{filter} && {transport}.srcport == {port}"));
    let destination_endpoint = destination_ip
        .as_ref()
        .and_then(|filter| Some((filter, row.dst_port?, transport?)))
        .map(|(filter, port, transport)| format!("{filter} && {transport}.dstport == {port}"));
    let source_port = match (row.src_port, transport) {
        (Some(port), Some(transport)) => Some(format!("{transport}.srcport == {port}")),
        _ => None,
    };
    let destination_port = match (row.dst_port, transport) {
        (Some(port), Some(transport)) => Some(format!("{transport}.dstport == {port}")),
        _ => None,
    };
    let stream_filter = stream.map(|(protocol, stream_id)| {
        format!(
            "{}stream == {}",
            match protocol {
                StreamProtocol::Tcp => "tcp.",
                StreamProtocol::Udp => "udp.",
            },
            stream_id
        )
    });
    let protocol_filter =
        (!row.top_protocol.trim().is_empty()).then(|| row.top_protocol.to_ascii_lowercase());
    let copy_source = (!row.src.is_empty() || row.src_port.is_some())
        .then(|| format_endpoint(&row.src, row.src_port));
    let copy_destination = (!row.dst.is_empty() || row.dst_port.is_some())
        .then(|| format_endpoint(&row.dst, row.dst_port));
    let copy_info = (!row.info.is_empty()).then(|| row.info.clone());

    let follow_label = match stream {
        Some((StreamProtocol::Udp, _)) => i18n.t("action.follow_udp"),
        _ => i18n.t("action.follow_tcp"),
    }
    .to_string();
    let source_endpoint_label = i18n.t("context.source_endpoint").to_string();
    let destination_endpoint_label = i18n.t("context.destination_endpoint").to_string();
    let stream_label = i18n.t("context.stream").to_string();
    let protocol_label = i18n.t("context.protocol").to_string();
    let source_ip_label = i18n.t("context.source_ip").to_string();
    let destination_ip_label = i18n.t("context.destination_ip").to_string();
    let source_port_label = i18n.t("context.source_port").to_string();
    let destination_port_label = i18n.t("context.destination_port").to_string();
    let copy_source_label = i18n.t("context.copy_source").to_string();
    let copy_destination_label = i18n.t("context.copy_destination").to_string();
    let copy_info_label = i18n.t("context.copy_info").to_string();
    let apply_filter_label = i18n.t("context.apply_filter").to_string();
    let copy_group_label = i18n.t("context.copy_group").to_string();
    let detail_label = if detail_open {
        i18n.t("action.hide_detail")
    } else {
        i18n.t("action.detail")
    }
    .to_string();

    let view_for_click = view.clone();
    let view_for_right = view.clone();
    let view_for_menu = view;

    let mut element = div()
        .id(("packet", index))
        .flex()
        .items_center()
        .h(px(24.))
        .w_full()
        .px_2()
        .text_size(px(11.))
        .line_height(px(14.))
        .border_b_1()
        .border_color(theme.colors.border)
        .bg(if selected {
            theme.colors.selection
        } else if index % 2 == 0 {
            theme.colors.list
        } else {
            theme.colors.list_even
        })
        .hover(move |style| style.bg(hover_bg))
        .on_click(move |event, _window, cx| {
            let double_click = event.click_count() == 2;
            view_for_click
                .update(cx, |this, cx| {
                    this.select(index, cx);
                    if double_click {
                        this.toggle_detail(cx);
                    }
                })
                .ok();
        })
        .on_mouse_down(MouseButton::Right, move |_, _window, cx| {
            view_for_right
                .update(cx, |this, cx| {
                    if this.selected != Some(index) {
                        this.select(index, cx);
                    }
                })
                .ok();
        });

    element = element
        .child(cell(format!("{}", row.frame_no), 56., true, theme, false))
        .child(cell(time, time_width, false, theme, true))
        .child(cell(source, 135., false, theme, false))
        .child(cell(destination, 135., false, theme, false))
        .child(cell(protocol, 70., false, theme, true).text_color(protocol_color))
        .child(cell(format!("{}", row.frame_len), 56., true, theme, false))
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .overflow_hidden()
                .whitespace_nowrap()
                .line_height(px(14.))
                .text_size(px(11.))
                .child(row.info.clone()),
        );

    let element = element.context_menu(move |menu, window, cx| {
        let detail_view = view_for_menu.clone();
        let mut menu = menu.item(
            PopupMenuItem::new(detail_label.clone()).on_click(move |_, _, cx| {
                detail_view
                    .update(cx, |this, cx| this.toggle_detail(cx))
                    .ok();
            }),
        );
        menu = menu.separator();
        let follow_view = view_for_menu.clone();
        menu = menu.item(
            PopupMenuItem::new(follow_label.clone())
                .disabled(stream.is_none())
                .on_click(move |_, _, cx| {
                    if let Some((protocol, stream_id)) = stream {
                        follow_view
                            .update(cx, |this, cx| {
                                this.open_follow_for_stream(protocol, stream_id, cx);
                            })
                            .ok();
                    }
                }),
        );
        menu = menu.separator();
        let apply_view = view_for_menu.clone();
        let se_label = source_endpoint_label.clone();
        let de_label = destination_endpoint_label.clone();
        let st_label = stream_label.clone();
        let pr_label = protocol_label.clone();
        let si_label = source_ip_label.clone();
        let di_label = destination_ip_label.clone();
        let sp_label = source_port_label.clone();
        let dp_label = destination_port_label.clone();
        let se_filter = source_endpoint.clone();
        let de_filter = destination_endpoint.clone();
        let st_filter = stream_filter.clone();
        let pr_filter = protocol_filter.clone();
        let si_filter = source_ip.clone();
        let di_filter = destination_ip.clone();
        let sp_filter = source_port.clone();
        let dp_filter = destination_port.clone();
        menu = menu.submenu(
            apply_filter_label.clone(),
            window,
            cx,
            move |submenu, _window, _cx| {
                let mut submenu = context_filter_item(
                    submenu,
                    se_label.clone(),
                    se_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    de_label.clone(),
                    de_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    st_label.clone(),
                    st_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    pr_label.clone(),
                    pr_filter.clone(),
                    apply_view.clone(),
                );
                submenu = submenu.separator();
                submenu = context_filter_item(
                    submenu,
                    si_label.clone(),
                    si_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    di_label.clone(),
                    di_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    sp_label.clone(),
                    sp_filter.clone(),
                    apply_view.clone(),
                );
                submenu = context_filter_item(
                    submenu,
                    dp_label.clone(),
                    dp_filter.clone(),
                    apply_view.clone(),
                );
                submenu
            },
        );
        let cs_label = copy_source_label.clone();
        let cd_label = copy_destination_label.clone();
        let ci_label = copy_info_label.clone();
        let cs_text = copy_source.clone();
        let cd_text = copy_destination.clone();
        let ci_text = copy_info.clone();
        let copy_submenu =
            move |submenu: PopupMenu, _window: &mut Window, _cx: &mut Context<PopupMenu>| {
                let submenu = context_copy_item(submenu, cs_label.clone(), cs_text.clone());
                let submenu = context_copy_item(submenu, cd_label.clone(), cd_text.clone());
                context_copy_item(submenu, ci_label.clone(), ci_text.clone())
            };
        menu = menu.submenu(copy_group_label.clone(), window, cx, copy_submenu);
        menu
    });

    element.into_any_element()
}

fn context_filter_item(
    menu: PopupMenu,
    label: String,
    filter: Option<String>,
    view: WeakEntity<WorkbenchView>,
) -> PopupMenu {
    let filter_for_click = filter.clone();
    menu.item(
        PopupMenuItem::new(label)
            .disabled(filter.is_none())
            .on_click(move |_, _, cx| {
                let Some(filter) = filter_for_click.clone() else {
                    return;
                };
                view.update(cx, |this, cx| {
                    this.pending_select_frame = None;
                    this.pending_filter = Some(filter);
                    cx.notify();
                })
                .ok();
            }),
    )
}

fn context_copy_item(menu: PopupMenu, label: String, text: Option<String>) -> PopupMenu {
    let text_for_click = text.clone();
    menu.item(
        PopupMenuItem::new(label)
            .disabled(text.is_none())
            .on_click(move |_, _, cx| {
                if let Some(text) = &text_for_click {
                    cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
                }
            }),
    )
}

fn cell(text: String, width: f32, right: bool, theme: &Theme, mono: bool) -> Div {
    let mut cell = div()
        .w(px(width))
        .flex_shrink_0()
        .px_1()
        .overflow_hidden()
        .whitespace_nowrap()
        .line_height(px(14.))
        .text_size(px(11.))
        .text_color(theme.colors.foreground);
    if mono {
        cell = cell.font_family(theme.mono_font_family.clone());
    }
    if right {
        cell = cell.text_align(TextAlign::Right);
    }
    cell.child(text)
}

fn format_endpoint(host: &str, port: Option<u16>) -> String {
    match port {
        Some(port) if host.contains(':') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn time_column_width(format: &str) -> f32 {
    if format.trim().is_empty() {
        return 120.;
    }
    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let sample = format_timestamp(now, format);
    let width: f32 = sample
        .chars()
        .map(|character| if character.is_ascii() { 7.2 } else { 12.0 })
        .sum::<f32>()
        + 18.;
    width.clamp(120., 420.)
}

fn protocol_color(protocol: &str, _theme: &Theme) -> Rgba {
    match protocol.to_ascii_lowercase().as_str() {
        "tcp" => rgb(0x58A6FF),
        "udp" => rgb(0x3FB950),
        "http" => rgb(0xD29922),
        "dns" => rgb(0xBC8CFF),
        "tls" | "ssl" => rgb(0xF778BA),
        "arp" => rgb(0xFFA657),
        "icmp" | "icmpv6" => rgb(0xA5D6FF),
        _ => rgb(0x9EACBA),
    }
}

fn apply_shark_theme(mode: ThemeMode, window: &mut Window, cx: &mut App) {
    Theme::change(mode, Some(window), cx);
    let dark = matches!(mode, ThemeMode::Dark);
    Theme::update(cx, |theme| {
        if dark {
            theme.colors.background = rgb(0x0F141B).into();
            theme.colors.foreground = rgb(0xF2F6FA).into();
            theme.colors.border = rgb(0x263241).into();
            theme.colors.muted_foreground = rgb(0x9EACBA).into();
            theme.colors.accent = rgb(0xFFA726).into();
            theme.colors.accent_foreground = rgb(0x0F141B).into();
            theme.colors.selection = rgba(0xFFA72633).into();
            theme.colors.list = rgb(0x151C24).into();
            theme.colors.list_even = rgb(0x10171E).into();
            theme.colors.list_head = rgb(0x1B242E).into();
            theme.colors.list_hover = rgb(0x202C38).into();
            theme.colors.list_active = rgb(0x243241).into();
            theme.colors.sidebar = rgb(0x151C24).into();
            theme.colors.primary = rgb(0xFFA726).into();
            theme.colors.primary_foreground = rgb(0x0F141B).into();
            theme.colors.primary_hover = rgb(0xFFB74D).into();
            theme.colors.primary_active = rgb(0xE8890C).into();
            theme.colors.button_primary = rgb(0xFFA726).into();
            theme.colors.button_primary_foreground = rgb(0x0F141B).into();
            theme.colors.button_primary_hover = rgb(0xFFB74D).into();
            theme.colors.button_primary_active = rgb(0xE8890C).into();
        } else {
            theme.colors.background = rgb(0xF7F9FC).into();
            theme.colors.foreground = rgb(0x0F141B).into();
            theme.colors.border = rgb(0xDDE3EA).into();
            theme.colors.muted_foreground = rgb(0x5B6B7C).into();
            theme.colors.accent = rgb(0xE8890C).into();
            theme.colors.accent_foreground = rgb(0xFFFFFF).into();
            theme.colors.selection = rgba(0xFFA72633).into();
            theme.colors.list = rgb(0xFFFFFF).into();
            theme.colors.list_even = rgb(0xF2F5F9).into();
            theme.colors.list_head = rgb(0xE9EEF5).into();
            theme.colors.list_hover = rgb(0xEAF0F7).into();
            theme.colors.list_active = rgb(0xFFF1DC).into();
            theme.colors.sidebar = rgb(0xFFFFFF).into();
            theme.colors.primary = rgb(0xE8890C).into();
            theme.colors.primary_foreground = rgb(0xFFFFFF).into();
            theme.colors.primary_hover = rgb(0xF59A1A).into();
            theme.colors.primary_active = rgb(0xC97600).into();
            theme.colors.button_primary = rgb(0xE8890C).into();
            theme.colors.button_primary_foreground = rgb(0xFFFFFF).into();
            theme.colors.button_primary_hover = rgb(0xF59A1A).into();
            theme.colors.button_primary_active = rgb(0xC97600).into();
        }
        theme.font_size = px(13.);
        theme.mono_font_size = px(12.);
    });
}

pub struct WorkbenchPlugin;

impl Plugin for WorkbenchPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("workbench", "Workbench").description("Main window, packet list, detail")
    }

    fn inject(&self) -> &'static [sharkql_kernel::ServiceKey] {
        &[
            sharkql_api::services::SETTINGS,
            "settings.store",
            "i18n",
            "capture.hub",
            sharkql_api::services::CAPTURES,
        ]
    }

    fn apply(&self, _ctx: KernelContext, _config: serde_json::Value) -> anyhow::Result<()> {
        Ok(())
    }
}
