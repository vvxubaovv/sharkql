#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::Write;
use std::path::PathBuf;

use gpui_kit::*;
use sharkql_engine::{CapturePlugin, DissectorPlugin, FilterPlugin, StorePlugin};
use sharkql_kernel::Kernel;
use sharkql_mcp::McpPlugin;
use sharkql_ui::{I18nPlugin, SettingsPlugin, WorkbenchPlugin, WorkbenchView};

fn main() {
    init_logging();
    install_panic_hook();

    gpui_kit::application().run(|cx| {
        gpui_kit::init(cx);

        let kernel = Kernel::new();
        let ctx = kernel.context();
        ctx.plugin(SettingsPlugin);
        ctx.plugin(I18nPlugin);
        ctx.plugin(DissectorPlugin);
        ctx.plugin(StorePlugin);
        ctx.plugin(FilterPlugin);
        ctx.plugin(CapturePlugin);
        ctx.plugin(McpPlugin);
        ctx.plugin(WorkbenchPlugin);
        if let Err(error) = kernel.start() {
            log::error!("kernel boot failed: {error}");
        }
        for diagnostic in kernel.diagnostics() {
            log::error!("plugin diagnostic: {diagnostic}");
        }

        let ui_ctx = kernel.context();
        let options = WindowOptions {
            window_bounds: Some(initial_window_bounds(cx)),
            titlebar: Some(TitlebarOptions {
                title: Some("SharkQL".into()),
                ..TitlebarOptions::default()
            }),
            ..WindowOptions::default()
        };
        gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| WorkbenchView::new(&ui_ctx, window, cx))
        })
        .expect("failed to open SharkQL window");

        // The UI owns service handles; keep the kernel (and its effect stack)
        // alive for the lifetime of the process.
        std::mem::forget(kernel);
    });
}

/// Use 75% of the primary screen's width, keep the original 1360x860 aspect
/// ratio, and center the window on that screen.
fn initial_window_bounds(cx: &App) -> WindowBounds {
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

fn log_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SharkQL")
        .join("logs")
}

fn log_path() -> PathBuf {
    log_dir().join("sharkql.log")
}

fn init_logging() {
    let path = log_path();
    let file = if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok().and_then(|_| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok()
        })
    } else {
        None
    };

    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if let Some(file) = file {
        builder.target(env_logger::Target::Pipe(Box::new(file)));
    } else {
        // GUI subsystem has no usable console; avoid writing to an invalid stderr.
        builder.target(env_logger::Target::Pipe(Box::new(std::io::sink())));
    }
    builder.init();
    log::info!("SharkQL starting; log file: {}", path.display());
}

fn install_panic_hook() {
    let path = log_path();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(file, "[panic] {info}");
            let _ = file.flush();
        }
    }));
}
