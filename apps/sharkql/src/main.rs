#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::Write;
use std::path::PathBuf;

use sharkql_engine::{CapturePlugin, DissectorPlugin, FilterPlugin, StorePlugin};
use sharkql_kernel::Kernel;
use sharkql_mcp::McpPlugin;
use sharkql_ui::{open_tab_window, I18nPlugin, SettingsPlugin, WorkbenchPlugin};

fn main() {
    init_logging();
    install_panic_hook();

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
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
            let initial_path = std::env::args()
                .nth(1)
                .map(PathBuf::from)
                .filter(|path| path.is_file());
            open_tab_window(&ui_ctx, cx, initial_path).expect("failed to open SharkQL window");

            // The UI owns service handles; keep the kernel (and its effect stack)
            // alive for the lifetime of the process.
            std::mem::forget(kernel);
        });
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
