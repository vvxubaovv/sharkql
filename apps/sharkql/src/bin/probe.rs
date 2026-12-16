//! Headless smoke test for the tshark -> DuckDB -> filter pipeline.
//!
//! Run: cargo run -p sharkql --bin probe -- tests/fixtures/http_dns.pcap

use std::path::PathBuf;
use std::sync::Arc;

use sharkql_api::{CaptureApi, Settings, StreamProtocol};
use sharkql_engine::capture::{CaptureManager, Dissector, FilterService};
use sharkql_engine::filter;
use sharkql_engine::store::Store;
use sharkql_ui::SettingsStore;

fn main() -> anyhow::Result<()> {
    env_logger::init();
    let path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("tests/fixtures/http_dns.pcap"));

    let settings_store = SettingsStore::load();
    let settings = Settings(settings_store);
    let dissector = Arc::new(Dissector::locate(&settings));
    println!("tshark: {:?} {}", dissector.path(), dissector.version());

    let store = Store::new();
    let db = std::env::temp_dir().join("sharkql-probe.duckdb");
    let _ = std::fs::remove_file(&db);
    store.open(&db)?;

    let (tx, _rx) = async_channel::unbounded();
    let batch_store = store.clone();
    let import_started = std::time::Instant::now();
    let outcome =
        dissector.import_file(&path, &tx, move |batch| batch_store.insert_batch(&batch))?;
    store.finish_import(outcome.warning.as_deref())?;
    println!(
        "imported {} frames in {} ms, store count {}{}",
        outcome.frames,
        import_started.elapsed().as_millis(),
        store.frame_count()?,
        outcome
            .warning
            .as_deref()
            .map(|warning| format!("\nwarning: {warning}"))
            .unwrap_or_default()
    );

    for expression in [
        "",
        "tcp.port == 80",
        "ip.addr == 10.0.0.1",
        "ip.addr == 10.0.0.0/8",
        "http.request.method == \"GET\"",
        "dns.qry.name contains \"example\"",
        "tcp.flags.syn == 1",
        "tcp.port != 80",
        "!(arp || icmp)",
        "frame contains 47:45:54",
        "tcp contains 47:45:54",
        "frame.time_relative <= 0.1",
        "frame.time >= \"2023-11-14 22:13:20\"",
    ] {
        let compiled = filter::compile(expression)?;
        let result = store.query(&compiled, 0, 100)?;
        println!(
            "{:<45} -> {:>2} rows / {:>2} filtered / {} ms",
            if expression.is_empty() {
                "<all>"
            } else {
                expression
            },
            result.rows.len(),
            result.filtered,
            result.elapsed_ms
        );
    }

    let detail = store.detail(4)?;
    println!(
        "detail frame 4: {} layers, raw={} bytes, first={:?}",
        detail.layers.len(),
        detail.raw.len(),
        detail.layers.first().map(|layer| layer.name.clone())
    );

    let manager = CaptureManager::new(dissector, store, FilterService::new(), settings);
    let exact = manager.exact_detail(4)?;
    println!(
        "exact frame 4: {} PDML items, raw={} bytes, first={:?}",
        exact.items.len(),
        exact.raw.len(),
        exact.items.first().map(|item| item.label.clone())
    );
    println!(
        "  first field with bytes: {:?}",
        exact
            .items
            .iter()
            .find(|item| !item.is_proto && item.size > 0)
            .map(|item| (item.label.clone(), item.pos, item.size))
    );

    let follow = manager.follow_stream(StreamProtocol::Tcp, 0)?;
    println!(
        "follow tcp 0: client={} server={} chunks={} directions={} bytes={}",
        follow.client,
        follow.server,
        follow.chunks.len(),
        follow.directions.len(),
        follow
            .chunks
            .iter()
            .map(|chunk| chunk.data.len())
            .sum::<usize>()
    );
    for direction in &follow.directions {
        println!(
            "  {} direction: {} bytes, {} segments, frames={:?}, gaps={:?}",
            if direction.from_client {
                "client"
            } else {
                "server"
            },
            direction.data.len(),
            direction.segments,
            direction.frames,
            direction.gaps
        );
    }
    for chunk in &follow.chunks {
        let text = String::from_utf8_lossy(&chunk.data);
        println!(
            "  frame {} {} {} bytes {:?}",
            chunk.frame_no,
            if chunk.from_client { "C->S" } else { "S->C" },
            chunk.data.len(),
            text.lines().next().unwrap_or("")
        );
    }

    let preview = manager.filter_sql("tcp.port == 80")?;
    println!("filter preview: {preview}");

    let follow_udp = manager.follow_stream(StreamProtocol::Udp, 0)?;
    println!(
        "follow udp 0: client={} server={} chunks={} bytes={}",
        follow_udp.client,
        follow_udp.server,
        follow_udp.chunks.len(),
        follow_udp
            .chunks
            .iter()
            .map(|chunk| chunk.data.len())
            .sum::<usize>()
    );
    Ok(())
}
