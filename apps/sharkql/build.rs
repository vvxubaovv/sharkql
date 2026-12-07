use std::path::Path;

fn main() {
    copy_duckdb_runtime();
    windows_icon();
    delay_load_duckdb();
}

fn delay_load_duckdb() {
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            // DuckDB is only needed once a capture is opened. Delay-loading the
            // 62 MB DLL keeps the welcome window's startup path short.
            println!("cargo:rustc-link-arg=/DELAYLOAD:duckdb.dll");
            println!("cargo:rustc-link-arg=delayimp.lib");
        }
    }
}

fn copy_duckdb_runtime() {
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let Some(profile_dir) = Path::new(&out_dir).ancestors().nth(3) else {
        return;
    };
    let build_dir = profile_dir.join("build");
    let Ok(entries) = std::fs::read_dir(&build_dir) else {
        return;
    };

    let mut source = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("libduckdb-sys-") {
            let candidate = entry.path().join("out").join("duckdb.dll");
            if candidate.is_file() {
                source = Some(candidate);
                break;
            }
        }
    }
    let Some(source) = source else {
        println!("cargo:warning=duckdb.dll not found; run a build first or copy it next to the executable");
        return;
    };

    for target in [
        profile_dir.join("duckdb.dll"),
        profile_dir.join("deps").join("duckdb.dll"),
    ] {
        if let Some(parent) = target.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if target.exists() {
            continue;
        }
        if let Err(error) = std::fs::copy(&source, &target) {
            println!(
                "cargo:warning=failed to copy duckdb.dll to {}: {error}",
                target.display()
            );
        }
    }
    println!("cargo:rerun-if-changed={}", source.display());
}

fn windows_icon() {
    #[cfg(windows)]
    {
        let icon = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icons/sharkql.ico");
        if icon.is_file() {
            let mut resource = winresource::WindowsResource::new();
            resource.set_icon(icon.to_string_lossy().as_ref());
            resource.set("ProductName", "SharkQL");
            resource.set("FileDescription", "SharkQL network packet analyzer");
            resource.set("LegalCopyright", "SharkQL contributors");
            if let Err(error) = resource.compile() {
                println!("cargo:warning=winresource failed: {error}");
            }
        }
    }
}
