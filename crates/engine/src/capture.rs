//! tshark discovery, EK import, and the capture facade.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use async_channel::Sender;
use sharkql_api::{
    CaptureFactory, CaptureHub, CaptureStats, Captures, ConversationRow, ExactDetail,
    FollowStream, FrameDetail, FrameRow, ImportEvent, PacketSort, QueryResult, Settings,
    StreamProtocol,
};

use crate::filter::{self, CompiledFilter, FilterError};
use crate::store::Store;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const EXTERNAL_CANDIDATE_LIMIT: u64 = 20_000;
const EXTERNAL_MATCH_CACHE_LIMIT: usize = 1_000_000;
const IMPORT_BATCH_QUEUE_CAPACITY: usize = 2;

fn external_candidate_limit() -> u64 {
    std::env::var("SHARKQL_EXTERNAL_CANDIDATE_LIMIT")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(EXTERNAL_CANDIDATE_LIMIT)
}

fn import_batch_queue_capacity() -> usize {
    std::env::var("SHARKQL_IMPORT_BATCH_QUEUE")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(IMPORT_BATCH_QUEUE_CAPACITY)
        .clamp(1, 16)
}

#[derive(Clone, Debug)]
pub struct ImportOutcome {
    pub frames: u64,
    pub warning: Option<String>,
}

struct ExternalFilterMatches {
    source: PathBuf,
    filter: String,
    frame_nos: Arc<[i64]>,
}

pub struct Dissector {
    path: Option<PathBuf>,
    version: String,
    error: Option<String>,
}

impl Dissector {
    pub fn locate(settings: &Settings) -> Self {
        let explicit = settings
            .tshark_path()
            .filter(|path| !path.trim().is_empty())
            .map(PathBuf::from);
        Self::locate_with(explicit)
    }

    /// Re-run discovery with an optional explicit tshark path. `None` means
    /// auto-detect from PATH / the standard Wireshark install locations.
    pub fn locate_with(explicit: Option<PathBuf>) -> Self {
        let explicit = explicit.filter(|path| path.exists());
        let mut candidates = Vec::new();
        if let Some(path) = explicit {
            candidates.push(path);
        }
        if let Ok(path) = std::env::var("TSHARK_PATH") {
            let path = PathBuf::from(path);
            if path.exists() {
                candidates.push(path);
            }
        }
        // Search PATH in-process. Spawning `where.exe` at startup creates a
        // console window flash and adds a process round-trip on Windows.
        if let Some(path) = find_on_path("tshark.exe").or_else(|| find_on_path("tshark")) {
            candidates.push(path);
        }
        candidates.push(PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe"));
        candidates.push(PathBuf::from(
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ));

        if let Some(path) = candidates.into_iter().find(|path| path.exists()) {
            // Do not run `tshark -v` on the UI startup path; it adds latency
            // (and a process launch) just to display a version nobody needs
            // until diagnostics are opened.
            return Self {
                path: Some(path),
                version: "detected".into(),
                error: None,
            };
        }

        Self {
            path: None,
            version: "not found".into(),
            error: Some(
                "tshark.exe not found. Install Wireshark or set its path in Settings.".into(),
            ),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Run tshark's EK output for a pcap and return the selected frame's
    /// layers tree. The pcap may contain surrounding conversation frames.
    pub fn ek_layers(&self, pcap: &Path, frame_number: Option<usize>) -> Result<serde_json::Value> {
        let tshark = self.path.as_deref().ok_or_else(|| {
            anyhow!(self
                .error
                .clone()
                .unwrap_or_else(|| "tshark missing".into()))
        })?;
        let mut command = Command::new(tshark);
        command
            .arg("-n")
            .arg("-r")
            .arg(pcap);
        if let Some(frame_number) = frame_number {
            command
                .arg("-Y")
                .arg(format!("frame.number == {frame_number}"));
        }
        command
            .arg("-T")
            .arg("ek")
            .arg("-x")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let output = command
            .output()
            .with_context(|| format!("run {} -T ek for detail", tshark.display()))?;
        if !output.status.success() {
            return Err(anyhow!(
                "tshark detail failed: {}",
                String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .last()
                    .unwrap_or("no diagnostics")
            ));
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.contains("\"layers\"") {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
                if let Some(layers) = value.get("layers") {
                    return Ok(layers.clone());
                }
            }
        }
        Err(anyhow!("tshark detail returned no layers"))
    }

    /// Run tshark's PDML output for the selected frame in a context pcap.
    pub fn pdml(&self, pcap: &Path, frame_number: Option<usize>) -> Result<String> {
        let tshark = self.path.as_deref().ok_or_else(|| {
            anyhow!(self
                .error
                .clone()
                .unwrap_or_else(|| "tshark missing".into()))
        })?;
        let mut command = Command::new(tshark);
        command
            .arg("-n")
            .arg("-r")
            .arg(pcap);
        if let Some(frame_number) = frame_number {
            command
                .arg("-Y")
                .arg(format!("frame.number == {frame_number}"));
        }
        command
            .arg("-T")
            .arg("pdml")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let mut child = command
            .spawn()
            .with_context(|| format!("run {} -T pdml", tshark.display()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("tshark PDML stdout unavailable"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("tshark PDML stderr unavailable"))?;
        let stdout_thread = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stdout.read_to_end(&mut buffer);
            buffer
        });
        let stderr_thread = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = stderr.read_to_end(&mut buffer);
            buffer
        });

        let status = child.wait()?;
        let stdout = stdout_thread.join().unwrap_or_default();
        let stderr = stderr_thread.join().unwrap_or_default();
        if !status.success() {
            return Err(anyhow!(
                "tshark PDML failed ({}): {}",
                status.code().unwrap_or(-1),
                String::from_utf8_lossy(&stderr)
                    .lines()
                    .last()
                    .unwrap_or("no diagnostics")
            ));
        }
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }

    /// Evaluate any tshark-supported display filter against a pcapng file and
    /// return the 1-based frame numbers that matched.
    pub fn filter_frame_numbers(
        &self,
        pcap: &Path,
        filter: &str,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<Vec<u64>> {
        let tshark = self
            .path
            .as_deref()
            .ok_or_else(|| anyhow!("tshark is not available"))?;
        let mut command = Command::new(tshark);
        command
            .arg("-n")
            .arg("-r")
            .arg(pcap)
            .arg("-Y")
            .arg(filter)
            .arg("-T")
            .arg("fields")
            .arg("-e")
            .arg("frame.number")
            // Field filters such as mysql.thread_id can depend on TCP
            // reassembly; use the normal dissector defaults for this pass.
            .arg("-o")
            .arg("tcp.desegment_tcp_streams:TRUE")
            .arg("-o")
            .arg("ip.defragment:TRUE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);

        let mut child = command
            .spawn()
            .with_context(|| format!("spawn {} for display filter", tshark.display()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("tshark filter stdout is unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("tshark filter stderr is unavailable"))?;
        let stdout_thread = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let mut stdout = stdout;
            let _ = stdout.read_to_end(&mut buffer);
            buffer
        });
        let stderr_thread = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let mut stderr = stderr;
            let _ = stderr.read_to_end(&mut buffer);
            buffer
        });

        let status = loop {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(anyhow!("query cancelled"));
            }
            match child.try_wait()? {
                Some(status) => break status,
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        };
        let stdout = stdout_thread.join().unwrap_or_default();
        let stderr = stderr_thread.join().unwrap_or_default();
        let mut frames = Vec::new();
        for line in String::from_utf8_lossy(&stdout).lines() {
            for value in line.split(',') {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                if let Ok(frame) = value.parse::<u64>() {
                    frames.push(frame);
                }
            }
        }
        if !status.success() {
            let stderr_text = String::from_utf8_lossy(&stderr);
            let lower = stderr_text.to_ascii_lowercase();
            let invalid_filter = [
                "invalid filter",
                "not a valid",
                "syntax error",
                "was not found",
                "invalid protocol",
            ]
            .iter()
            .any(|needle| lower.contains(needle));
            if invalid_filter {
                return Err(anyhow!(
                    "tshark display filter failed ({}): {}",
                    status.code().unwrap_or(-1),
                    diagnostic_summary(&stderr_text)
                ));
            }
            // A truncated trailing packet makes tshark exit non-zero after
            // processing the readable prefix. Keep those matches.
            if !frames.is_empty() || stderr_looks_damaged(&stderr_text) {
                log::warn!(
                    "tshark display filter exited {} after matching {} frames: {}",
                    status.code().unwrap_or(-1),
                    frames.len(),
                    diagnostic_summary(&stderr_text)
                );
                return Ok(frames);
            }
            return Err(anyhow!(
                "tshark display filter failed ({}): {}",
                status.code().unwrap_or(-1),
                diagnostic_summary(&stderr_text)
            ));
        }
        Ok(frames)
    }

    pub fn import_file(
        &self,
        path: &Path,
        events: &Sender<ImportEvent>,
        on_batch: impl FnMut(Vec<FrameRow>) -> Result<()> + Send + 'static,
    ) -> Result<ImportOutcome> {
        match crate::raw_frames::CaptureFrameReader::open(path) {
            Ok(raw_frames) => self.import_file_fields(path, events, raw_frames, on_batch),
            Err(error) => {
                log::warn!(
                    "fast capture reader unavailable for {}: {error}; falling back to EK import",
                    path.display()
                );
                self.import_file_ek(path, events, on_batch)
            }
        }
    }

    fn import_file_fields(
        &self,
        path: &Path,
        events: &Sender<ImportEvent>,
        mut raw_frames: crate::raw_frames::CaptureFrameReader,
        on_batch: impl FnMut(Vec<FrameRow>) -> Result<()> + Send + 'static,
    ) -> Result<ImportOutcome> {
        let tshark = self.path.as_deref().ok_or_else(|| {
            anyhow!(self
                .error
                .clone()
                .unwrap_or_else(|| "tshark missing".into()))
        })?;

        let total_bytes = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        let _ = events.try_send(ImportEvent::Started {
            path: path.display().to_string(),
        });
        let _ = events.try_send(ImportEvent::Progress {
            frames: 0,
            bytes: 0,
            total_bytes,
        });

        let mut command = Command::new(tshark);
        command
            .arg("-n")
            .arg("-r")
            .arg(path)
            .arg("-T")
            .arg("fields")
            .arg("-E")
            .arg("quote=d")
            .arg("-E")
            .arg("occurrence=f");
        for field in crate::fields::FIELD_NAMES {
            command.arg("-e").arg(field);
        }
        command
            .arg("-o")
            .arg("tcp.desegment_tcp_streams:FALSE")
            .arg("-o")
            .arg("ip.defragment:TRUE")
            .arg("-o")
            .arg("tcp.analyze_sequence_numbers:TRUE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);

        let started = Instant::now();
        let mut child = command
            .spawn()
            .with_context(|| format!("spawn {}", tshark.display()))?;

        let stderr = child.stderr.take();
        let stderr_thread = std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut stderr) = stderr {
                let _ = stderr.read_to_string(&mut text);
            }
            text
        });
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("tshark stdout is unavailable"))?;

        let worker_count = import_worker_count();
        log::info!(
            "importing {} with {worker_count} parser workers (fields)",
            path.display()
        );
        let (work_tx, work_rx) = async_channel::bounded::<(u64, String)>(worker_count * 16);
        let (result_tx, result_rx) =
            async_channel::bounded::<(u64, Option<FrameRow>)>(worker_count * 16);

        let reader_thread = std::thread::spawn(move || -> Result<()> {
            let mut reader = BufReader::new(stdout);
            let mut sequence = 0u64;
            let mut buf = Vec::new();
            loop {
                buf.clear();
                if reader.read_until(b'\n', &mut buf)? == 0 {
                    break;
                }
                if buf.iter().all(|byte| byte.is_ascii_whitespace()) {
                    continue;
                }
                sequence += 1;
                let line = String::from_utf8_lossy(&buf).into_owned();
                if work_tx.send_blocking((sequence, line)).is_err() {
                    return Ok(());
                }
            }
            Ok(())
        });

        let mut worker_threads = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work_rx = work_rx.clone();
            let result_tx = result_tx.clone();
            worker_threads.push(std::thread::spawn(move || {
                while let Ok((sequence, line)) = work_rx.recv_blocking() {
                    let row = crate::fields::parse_fields_line(&line, sequence as i64);
                    if result_tx.send_blocking((sequence, row)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(work_rx);
        drop(result_tx);

        let events_for_collector = events.clone();
        let collector_thread = std::thread::spawn(move || -> Result<u64> {
            let mut pending: BTreeMap<u64, Option<FrameRow>> = BTreeMap::new();
            let mut next_sequence = 1u64;
            let mut total = 0u64;
            let mut processed_bytes = 0u64;
            let mut last_reported = 0u64;
            let mut batch = Vec::with_capacity(4096);
            let mut on_batch = on_batch;

            let mut flush_batch = |batch: &mut Vec<FrameRow>| -> Result<()> {
                if !batch.is_empty() {
                    on_batch(std::mem::take(batch))?;
                }
                Ok(())
            };

            while let Ok((sequence, row)) = result_rx.recv_blocking() {
                pending.insert(sequence, row);
                while let Some(row) = pending.remove(&next_sequence) {
                    let raw = match raw_frames.next_frame()? {
                        Some(raw) => raw,
                        None => {
                            return Err(anyhow!(
                                "raw capture ended before tshark frame {next_sequence}"
                            ))
                        }
                    };
                    next_sequence += 1;
                    if let Some(mut row) = row {
                        // The raw bytes are the source of truth for the byte
                        // view and payload inspection. They should match
                        // frame.cap_len from tshark.
                        if row.cap_len <= 0 || row.cap_len as usize != raw.len() {
                            row.cap_len = raw.len() as i32;
                        }
                        row.raw = raw;
                        total += 1;
                        processed_bytes += row.cap_len.max(0) as u64;
                        batch.push(row);
                        if batch.len() >= 4096 {
                            flush_batch(&mut batch)?;
                        }
                        if total - last_reported >= 256 {
                            last_reported = total;
                            let _ = events_for_collector.try_send(ImportEvent::Progress {
                                frames: total,
                                bytes: processed_bytes.min(total_bytes),
                                total_bytes,
                            });
                        }
                    }
                }
            }

            let mut pending_rows: Vec<Option<FrameRow>> = pending.into_values().collect();
            for row in pending_rows.drain(..) {
                let Some(raw) = raw_frames.next_frame()? else {
                    break;
                };
                if let Some(mut row) = row {
                    row.cap_len = raw.len() as i32;
                    row.raw = raw;
                    total += 1;
                    processed_bytes += row.cap_len.max(0) as u64;
                    batch.push(row);
                }
            }
            flush_batch(&mut batch)?;
            let _ = events_for_collector.try_send(ImportEvent::Progress {
                frames: total,
                bytes: processed_bytes.min(total_bytes),
                total_bytes,
            });
            Ok(total)
        });

        let reader_result = reader_thread
            .join()
            .unwrap_or_else(|_| Err(anyhow!("field reader thread panicked")));
        for worker in worker_threads {
            let _ = worker.join();
        }
        let total = collector_thread
            .join()
            .unwrap_or_else(|_| Err(anyhow!("field collector thread panicked")))?;

        let status = child.wait()?;
        let stderr_text = stderr_thread.join().unwrap_or_default();
        finish_import_outcome(started, path, total, status, stderr_text, reader_result)
    }

    fn import_file_ek(
        &self,
        path: &Path,
        events: &Sender<ImportEvent>,
        on_batch: impl FnMut(Vec<FrameRow>) -> Result<()> + Send + 'static,
    ) -> Result<ImportOutcome> {
        let tshark = self.path.as_deref().ok_or_else(|| {
            anyhow!(self
                .error
                .clone()
                .unwrap_or_else(|| "tshark missing".into()))
        })?;

        let total_bytes = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        let _ = events.try_send(ImportEvent::Started {
            path: path.display().to_string(),
        });
        let _ = events.try_send(ImportEvent::Progress {
            frames: 0,
            bytes: 0,
            total_bytes,
        });

        let mut command = Command::new(tshark);
        command
            .arg("-n")
            .arg("-r")
            .arg(path)
            .arg("-T")
            .arg("ek")
            .arg("-x")
            .arg("-l")
            .arg("-B")
            .arg("64")
            .arg("-o")
            .arg("tcp.desegment_tcp_streams:FALSE")
            .arg("-o")
            .arg("ip.defragment:TRUE")
            .arg("-o")
            .arg("tcp.analyze_sequence_numbers:TRUE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);

        let started = Instant::now();
        let mut child = command
            .spawn()
            .with_context(|| format!("spawn {}", tshark.display()))?;

        let stderr = child.stderr.take();
        let stderr_thread = std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut stderr) = stderr {
                let _ = stderr.read_to_string(&mut text);
            }
            text
        });

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("tshark stdout is unavailable"))?;

        // Keep tshark as the single dissector, but fan out EK JSON parsing to
        // worker threads. The collector puts rows back in capture order before
        // touching DuckDB's single writer connection.
        let worker_count = std::env::var("SHARKQL_IMPORT_WORKERS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|count| count.get().min(4))
                    .unwrap_or(2)
            })
            .clamp(1, 6);
        log::info!(
            "importing {} with {worker_count} parser workers",
            path.display()
        );
        let (work_tx, work_rx) = async_channel::bounded::<(u64, String)>(worker_count * 16);
        let (result_tx, result_rx) =
            async_channel::bounded::<(u64, Option<FrameRow>)>(worker_count * 16);

        let reader_thread = std::thread::spawn(move || -> Result<()> {
            let mut reader = BufReader::new(stdout);
            let mut sequence = 0u64;
            let mut buf = Vec::new();
            loop {
                buf.clear();
                if reader.read_until(b'\n', &mut buf)? == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                let trimmed = line.trim();
                if trimmed.is_empty() || !trimmed.contains("\"layers\"") {
                    continue;
                }
                sequence += 1;
                if work_tx
                    .send_blocking((sequence, trimmed.to_string()))
                    .is_err()
                {
                    return Ok(());
                }
            }
            Ok(())
        });

        let mut worker_threads = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work_rx = work_rx.clone();
            let result_tx = result_tx.clone();
            worker_threads.push(std::thread::spawn(move || {
                while let Ok((sequence, line)) = work_rx.recv_blocking() {
                    let row = serde_json::from_str::<serde_json::Value>(&line)
                        .ok()
                        .and_then(|value| {
                            value
                                .get("layers")
                                .and_then(|layers| {
                                    crate::ek::parse_layers(layers, sequence as i64)
                                })
                        });
                    if result_tx.send_blocking((sequence, row)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(work_rx);
        drop(result_tx);

        let events_for_collector = events.clone();
        let collector_thread = std::thread::spawn(move || -> Result<u64> {
            let mut pending: BTreeMap<u64, Option<FrameRow>> = BTreeMap::new();
            let mut next_sequence = 1u64;
            let mut total = 0u64;
            let mut processed_bytes = 0u64;
            let mut last_reported = 0u64;
            let mut batch = Vec::with_capacity(4096);
            let mut on_batch = on_batch;

            let mut flush_batch = |batch: &mut Vec<FrameRow>| -> Result<()> {
                if !batch.is_empty() {
                    on_batch(std::mem::take(batch))?;
                }
                Ok(())
            };

            while let Ok((sequence, row)) = result_rx.recv_blocking() {
                pending.insert(sequence, row);
                while let Some(row) = pending.remove(&next_sequence) {
                    next_sequence += 1;
                    if let Some(row) = row {
                        total += 1;
                        processed_bytes += row.cap_len.max(0) as u64;
                        batch.push(row);
                        if batch.len() >= 4096 {
                            flush_batch(&mut batch)?;
                        }
                        if total - last_reported >= 256 {
                            last_reported = total;
                            let _ = events_for_collector.try_send(ImportEvent::Progress {
                                frames: total,
                                bytes: processed_bytes.min(total_bytes),
                                total_bytes,
                            });
                        }
                    }
                }
            }

            // Defensive: never silently drop rows if a worker ended early.
            for (_, row) in pending {
                if let Some(row) = row {
                    total += 1;
                    processed_bytes += row.cap_len.max(0) as u64;
                    batch.push(row);
                }
            }
            flush_batch(&mut batch)?;
            let _ = events_for_collector.try_send(ImportEvent::Progress {
                frames: total,
                bytes: processed_bytes.min(total_bytes),
                total_bytes,
            });
            Ok(total)
        });

        let reader_result = reader_thread
            .join()
            .unwrap_or_else(|_| Err(anyhow!("EK reader thread panicked")));
        for worker in worker_threads {
            let _ = worker.join();
        }
        let total = collector_thread
            .join()
            .unwrap_or_else(|_| Err(anyhow!("EK collector thread panicked")))?;

        let status = child.wait()?;
        let stderr_text = stderr_thread.join().unwrap_or_default();
        finish_import_outcome(started, path, total, status, stderr_text, reader_result)
    }
}

fn import_worker_count() -> usize {
    std::env::var("SHARKQL_IMPORT_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get().min(4))
                .unwrap_or(2)
        })
        .clamp(1, 6)
}

fn finish_import_outcome(
    started: Instant,
    path: &Path,
    total: u64,
    status: std::process::ExitStatus,
    stderr_text: String,
    reader_result: Result<()>,
) -> Result<ImportOutcome> {
    let detail = diagnostic_summary(&stderr_text);
    if total == 0 {
        let reader_detail = match &reader_result {
            Ok(()) => String::new(),
            Err(error) => format!("; {error}"),
        };
        return Err(anyhow!(
            "tshark produced no packets ({} ){reader_detail}",
            if detail.is_empty() {
                "no diagnostics"
            } else {
                detail.as_str()
            }
        ));
    }

    let mut warning = None;
    if let Err(error) = &reader_result {
        warning = Some(format!(
            "some packet data could not be read after importing {total} frames: {error}"
        ));
    }
    if !status.success() {
        let exit = status.code().unwrap_or(-1);
        warning = Some(match warning {
            Some(previous) => format!("{previous}; tshark exited with {exit}: {detail}"),
            None => format!(
                "tshark reported damaged or incomplete input after importing {total} readable frames (exit {exit}): {detail}"
            ),
        });
    } else if warning.is_none() && stderr_looks_damaged(&stderr_text) {
        warning = Some(format!(
            "tshark reported damaged input after importing {total} readable frames: {detail}"
        ));
    }

    if let Some(warning) = &warning {
        log::warn!(
            "import warning after {total} frames ({}): {warning}",
            path.display()
        );
    }
    log::info!(
        "dissection finished: {total} frames in {} ms ({}){}",
        started.elapsed().as_millis(),
        path.display(),
        if warning.is_some() { " [partial]" } else { "" }
    );
    Ok(ImportOutcome {
        frames: total,
        warning,
    })
}

fn diagnostic_summary(stderr_text: &str) -> String {
    stderr_text
        .lines()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}

fn stderr_looks_damaged(stderr_text: &str) -> bool {
    let lower = stderr_text.to_ascii_lowercase();
    [
        "cut short",
        "truncated",
        "malformed",
        "corrupt",
        "damaged",
        "invalid packet",
        "appears to have been",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Classify a conservative subset of tshark display filters that can be
/// pre-narrowed by a single protocol. Anything with OR/NOT, grouping, mixed
/// protocol fields, or negative operators goes straight to the source capture.
fn simple_external_protocol(filter: &str) -> Option<String> {
    let chars: Vec<char> = filter.chars().collect();
    let mut index = 0usize;
    let mut prefixes = HashSet::new();
    while index < chars.len() {
        let ch = chars[index];
        if ch == '"' || ch == '\'' {
            let quote = ch;
            index += 1;
            while index < chars.len() {
                if chars[index] == '\\' {
                    index += 2;
                    continue;
                }
                if chars[index] == quote {
                    index += 1;
                    break;
                }
                index += 1;
            }
            continue;
        }
        if ch == '!' || ch == '(' || ch == ')' || ch == '|' {
            return None;
        }
        if ch == '&' {
            if index + 1 < chars.len() && chars[index + 1] == '&' {
                index += 2;
                continue;
            }
            return None;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = index;
            index += 1;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || chars[index] == '.'
                    || chars[index] == '_')
            {
                index += 1;
            }
            let token: String = chars[start..index]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase();
            if matches!(
                token.as_str(),
                "and"
                    | "contains"
                    | "matches"
                    | "in"
                    | "true"
                    | "false"
                    | "eq"
                    | "gt"
                    | "lt"
                    | "ge"
                    | "le"
            ) {
                continue;
            }
            if matches!(token.as_str(), "or" | "not" | "ne" | "xor" | "all" | "any") {
                return None;
            }
            let prefix = token
                .split('.')
                .next()
                .filter(|prefix| !prefix.is_empty())?;
            prefixes.insert(prefix.to_string());
            continue;
        }
        if ch.is_ascii_digit() {
            // Skip numeric/IP/hex literals so its characters are not treated
            // as field names.
            index += 1;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || matches!(chars[index], '.' | ':' | 'x' | 'X'))
            {
                index += 1;
            }
            continue;
        }
        index += 1;
    }
    if prefixes.len() == 1 {
        prefixes.into_iter().next()
    } else {
        None
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
}

pub struct FilterService;

impl FilterService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }

    pub fn compile(&self, input: &str) -> Result<CompiledFilter, FilterError> {
        filter::compile(input)
    }
}

pub struct CaptureManager {
    dissector: Arc<parking_lot::RwLock<Arc<Dissector>>>,
    store: Arc<Store>,
    filter: Arc<FilterService>,
    settings: Settings,
    current: parking_lot::Mutex<Option<PathBuf>>,
    importing: Arc<AtomicBool>,
    external_matches: parking_lot::Mutex<Option<ExternalFilterMatches>>,
}

impl CaptureManager {
    pub fn new(
        dissector: Arc<Dissector>,
        store: Arc<Store>,
        filter: Arc<FilterService>,
        settings: Settings,
    ) -> Arc<Self> {
        Self::with_shared_dissector(
            Arc::new(parking_lot::RwLock::new(dissector)),
            store,
            filter,
            settings,
        )
    }

    pub fn with_shared_dissector(
        dissector: Arc<parking_lot::RwLock<Arc<Dissector>>>,
        store: Arc<Store>,
        filter: Arc<FilterService>,
        settings: Settings,
    ) -> Arc<Self> {
        Arc::new(Self {
            dissector,
            store,
            filter,
            settings,
            current: parking_lot::Mutex::new(None),
            importing: Arc::new(AtomicBool::new(false)),
            external_matches: parking_lot::Mutex::new(None),
        })
    }

    fn detail_context_pcap(
        &self,
        frame_no: i64,
        prefix: &str,
        selected_raw: &[u8],
        selected_ts_epoch_ns: i64,
        selected_encap_type: u16,
    ) -> Result<(tempfile::NamedTempFile, usize)> {
        let mut frames = self.store.detail_context(frame_no).unwrap_or_default();
        let includes_selected = frames.last().is_some_and(|(raw, ts, _)| {
            raw == selected_raw && *ts == selected_ts_epoch_ns
        });
        if !includes_selected {
            frames = vec![(
                selected_raw.to_vec(),
                selected_ts_epoch_ns,
                selected_encap_type,
            )];
        }
        let mut pcap = pcap_header(pcap_linktype(frames[0].2));
        for (raw, ts_epoch_ns, _) in &frames {
            append_pcap_frame(&mut pcap, *ts_epoch_ns, raw);
        }
        let temp = tempfile::Builder::new()
            .prefix(prefix)
            .suffix(".pcap")
            .tempfile()
            .context("create detail context pcap")?;
        std::fs::write(temp.path(), pcap).context("write detail context pcap")?;
        let frame_count = frames.len();
        Ok((temp, frame_count))
    }

    fn query_external(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        let started = Instant::now();
        let dissector = self.dissector.read().clone();
        if dissector.path().is_none() {
            return Err(anyhow!(
                "{}",
                dissector.error().unwrap_or("tshark is not available")
            ));
        }
        if self.importing.load(Ordering::SeqCst) {
            return Err(anyhow!("capture is still importing"));
        }
        let source = self
            .current
            .lock()
            .clone()
            .ok_or_else(|| anyhow!("no capture is open"))?;
        if cancel
            .as_ref()
            .is_some_and(|cancel| cancel.load(Ordering::SeqCst))
        {
            return Err(anyhow!("query cancelled"));
        }
        let cached_frame_nos = self
            .external_matches
            .lock()
            .as_ref()
            .filter(|cached| cached.source == source && cached.filter == filter)
            .map(|cached| cached.frame_nos.clone());
        if let Some(frame_nos) = cached_frame_nos {
            let mut result = self
                .store
                .query_external_with_cancel(
                    &frame_nos,
                    offset,
                    limit,
                    sort,
                    filter,
                    cancel.as_ref(),
                )?;
            result.elapsed_ms = started.elapsed().as_millis() as u64;
            return Ok(result);
        }

        // Simple positive filters on one protocol can first be narrowed in
        // DuckDB. Small candidate sets are exported to a temporary pcapng;
        // large or complex ones are evaluated directly on the source file.
        let mut temp_path: Option<tempfile::TempPath> = None;
        let mut temp_frame_nos: Option<Vec<i64>> = None;
        let candidate_limit = external_candidate_limit();
        if let Some(protocol) = simple_external_protocol(filter) {
            let count = self.store.count_protocol(&protocol)?;
            if count > 0 && count <= candidate_limit {
                match tempfile::Builder::new()
                    .prefix("sharkql-candidates-")
                    .suffix(".pcapng")
                    .tempfile()
                {
                    Ok(file) => {
                        let path = file.into_temp_path();
                        let mut frame_nos = Vec::new();
                        match self.store.write_protocol_pcapng(
                            path.as_ref(),
                            &protocol,
                            &mut frame_nos,
                        ) {
                            Ok(()) => {
                                log::info!(
                                    "external filter uses {} candidate frames for protocol `{protocol}` (limit {candidate_limit})",
                                    frame_nos.len(),
                                );
                                temp_path = Some(path);
                                temp_frame_nos = Some(frame_nos);
                            }
                            Err(error) => {
                                log::warn!(
                                    "build candidate pcapng for `{protocol}` failed: {error}; using source capture"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        log::warn!(
                            "create candidate pcapng for `{protocol}` failed: {error}; using source capture"
                        );
                    }
                }
            }
        }

        if cancel
            .as_ref()
            .is_some_and(|cancel| cancel.load(Ordering::SeqCst))
        {
            return Err(anyhow!("query cancelled"));
        }
        let matches = if let Some(path) = temp_path.as_ref() {
            dissector.filter_frame_numbers(path, filter, cancel.as_ref())?
        } else {
            if !source.is_file() {
                return Err(anyhow!(
                    "original capture file is missing ({}); reopen it to use tshark-only display fields",
                    source.display()
                ));
            }
            // db frame_no is the tshark frame number (falling back to import
            // order only when a source is malformed), so tshark's matched
            // frame numbers can be intersected directly with stored rows.
            dissector.filter_frame_numbers(&source, filter, cancel.as_ref())?
        };
        let mut seen = HashSet::new();
        let mut frame_nos = Vec::new();
        if let Some(mapping) = temp_frame_nos {
            for matched in matches {
                if let Some(frame_no) = mapping.get(matched.saturating_sub(1) as usize) {
                    if seen.insert(*frame_no) {
                        frame_nos.push(*frame_no);
                    }
                }
            }
        } else {
            for matched in matches {
                if let Ok(frame_no) = i64::try_from(matched) {
                    if seen.insert(frame_no) {
                        frame_nos.push(frame_no);
                    }
                }
            }
        }
        let frame_nos: Arc<[i64]> = frame_nos.into();
        if frame_nos.len() <= EXTERNAL_MATCH_CACHE_LIMIT {
            *self.external_matches.lock() = Some(ExternalFilterMatches {
                source,
                filter: filter.to_string(),
                frame_nos: frame_nos.clone(),
            });
        } else {
            *self.external_matches.lock() = None;
        }
        let mut result = self
            .store
            .query_external_with_cancel(
                &frame_nos,
                offset,
                limit,
                sort,
                filter,
                cancel.as_ref(),
            )?;
        result.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }

    fn run_query_sorted(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        match self.filter.compile(filter) {
            Ok(compiled) => self.store.query_sorted_with_cancel(
                &compiled,
                offset,
                limit,
                sort,
                cancel.as_ref(),
            ),
            Err(_) => self.query_external(filter, offset, limit, sort, cancel),
        }
    }

    fn cache_path(&self, source: &Path) -> PathBuf {
        const CACHE_VERSION: &str = "sharkql-cache-v8";
        let root = self
            .settings
            .cache_dir()
            .filter(|path| !path.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir)
                    .join("SharkQL")
                    .join("captures")
            });
        let canonical = source
            .canonicalize()
            .unwrap_or_else(|_| source.to_path_buf());
        let metadata = std::fs::metadata(&canonical).ok();
        let size = metadata.as_ref().map(|meta| meta.len()).unwrap_or(0);
        let modified = metadata
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);

        // Stable FNV-1a key: same path + size + mtime reuses the same DB.
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |bytes: &[u8]| {
            for byte in bytes {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
            }
        };
        mix(CACHE_VERSION.as_bytes());
        mix(canonical.to_string_lossy().as_bytes());
        mix(&size.to_le_bytes());
        mix(&modified.to_le_bytes());

        let stem = source
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("capture")
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch
                } else {
                    '_'
                }
            })
            .collect::<String>();
        root.join(format!("{stem}-{hash:016x}.duckdb"))
    }

    pub fn reload_tshark(&self, path: Option<String>) -> Result<()> {
        if self.importing.load(Ordering::SeqCst) {
            return Err(anyhow!("cannot change tshark while importing"));
        }
        let path = path
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let next = Dissector::locate_with(path);
        if next.path().is_none() {
            return Err(anyhow!(
                "{}",
                next.error().unwrap_or("tshark is not available")
            ));
        }
        *self.dissector.write() = Arc::new(next);
        *self.external_matches.lock() = None;
        Ok(())
    }
}

impl sharkql_api::CaptureApi for CaptureManager {
    fn open_file(&self, path: PathBuf, events: Sender<ImportEvent>) -> Result<()> {
        if self.importing.load(Ordering::SeqCst) {
            return Err(anyhow!("an import is already running"));
        }
        *self.external_matches.lock() = None;
        let dissector = self.dissector.read().clone();
        if dissector.path().is_none() {
            return Err(anyhow!(
                "{}",
                dissector.error().unwrap_or("tshark is not available")
            ));
        }

        let database = self.cache_path(&path);

        // Reuse a completed cache for the same source path/size/mtime.
        if database.is_file() {
            if self.store.open(&database).is_ok()
                && self.store.is_import_complete().unwrap_or(false)
            {
                let frames = self.store.frame_count().unwrap_or(0);
                if frames > 0 {
                    let warning = self.store.import_warning().unwrap_or(None);
                    *self.current.lock() = Some(path.clone());
                    let _ = events.try_send(ImportEvent::Started {
                        path: path.display().to_string(),
                    });
                    let total_bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
                    let _ = events.try_send(ImportEvent::Progress {
                        frames,
                        bytes: total_bytes,
                        total_bytes,
                    });
                    let _ = events.try_send(ImportEvent::Finished {
                        frames,
                        elapsed_ms: 0,
                        warning,
                    });
                    return Ok(());
                }
            }
            // Incomplete/corrupt cache: remove it before starting over.
            self.store.close();
            let _ = std::fs::remove_file(&database);
            let _ = std::fs::remove_file(database.with_extension("wal"));
        }

        self.store.open(&database)?;
        *self.current.lock() = Some(path.clone());
        self.importing.store(true, Ordering::SeqCst);
        let store = self.store.clone();
        let events_for_thread = events.clone();
        let path_for_thread = path.clone();
        let database_for_thread = database.clone();
        let importing = self.importing.clone();

        std::thread::Builder::new()
            .name("sharkql-import".into())
            .spawn(move || {
                let import_started = Instant::now();
                let writer_store = store.clone();
                let (batch_tx, batch_rx) =
                    async_channel::bounded::<Vec<FrameRow>>(import_batch_queue_capacity());
                let writer_thread = match std::thread::Builder::new()
                    .name("sharkql-import-db".into())
                    .spawn(move || -> Result<()> {
                        while let Ok(batch) = batch_rx.recv_blocking() {
                            writer_store.insert_batch(&batch)?;
                        }
                        Ok(())
                    }) {
                    Ok(thread) => thread,
                    Err(error) => {
                        importing.store(false, Ordering::SeqCst);
                        store.close();
                        let _ = std::fs::remove_file(&database_for_thread);
                        let _ = std::fs::remove_file(database_for_thread.with_extension("wal"));
                        let _ = events_for_thread.try_send(ImportEvent::Failed {
                            message: format!("spawn database writer: {error}"),
                        });
                        return;
                    }
                };
                let parse_result =
                    dissector.import_file(&path_for_thread, &events_for_thread, move |batch| {
                        batch_tx
                            .send_blocking(batch)
                            .map_err(|_| anyhow!("database writer stopped"))
                    });
                let writer_result = writer_thread
                    .join()
                    .unwrap_or_else(|_| Err(anyhow!("database writer thread panicked")));
                let result = match (parse_result, writer_result) {
                    (Ok(outcome), Ok(())) => Ok(outcome),
                    (Err(error), Ok(())) => Err(error),
                    (Err(error), Err(writer_error)) => {
                        Err(error.context(format!("database writer failed: {writer_error}")))
                    }
                    (Ok(_), Err(writer_error)) => {
                        Err(anyhow!("database writer failed: {writer_error}"))
                    }
                };
                if result.is_ok() {
                    let _ = events_for_thread.try_send(ImportEvent::Finalizing);
                }
                let finish_error = match &result {
                    Ok(outcome) => store.finish_import(outcome.warning.as_deref()).err(),
                    Err(_) => None,
                };
                let finished = result.is_ok() && finish_error.is_none();
                if !finished {
                    store.close();
                    let _ = std::fs::remove_file(&database_for_thread);
                    let _ = std::fs::remove_file(database_for_thread.with_extension("wal"));
                }
                importing.store(false, Ordering::SeqCst);
                match (&result, &finish_error) {
                    (Err(error), _) => {
                        let _ = events_for_thread.try_send(ImportEvent::Failed {
                            message: error.to_string(),
                        });
                    }
                    (Ok(_), Some(error)) => {
                        let _ = events_for_thread.try_send(ImportEvent::Failed {
                            message: format!("finish import: {error}"),
                        });
                    }
                    (Ok(outcome), None) => {
                        let elapsed_ms = import_started.elapsed().as_millis() as u64;
                        log::info!(
                            "import committed: {} frames in {} ms ({})",
                            outcome.frames,
                            elapsed_ms,
                            path_for_thread.display()
                        );
                        let _ = events_for_thread.try_send(ImportEvent::Finished {
                            frames: outcome.frames,
                            elapsed_ms,
                            warning: outcome.warning.clone(),
                        });
                    }
                }
            })?;

        Ok(())
    }

    fn query(&self, filter: &str, offset: usize, limit: usize) -> Result<QueryResult> {
        self.query_sorted(filter, offset, limit, None)
    }

    fn query_sorted(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
    ) -> Result<QueryResult> {
        self.run_query_sorted(filter, offset, limit, sort, None)
    }

    fn query_sorted_cancellable(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Arc<AtomicBool>,
    ) -> Result<QueryResult> {
        self.run_query_sorted(filter, offset, limit, sort, Some(cancel))
    }

    fn detail(&self, frame_no: i64) -> Result<FrameDetail> {
        let detail = self.store.detail(frame_no)?;
        if !detail.layers.is_empty() {
            return Ok(detail);
        }
        // Layers are no longer stored for every frame. Build a one-frame pcap
        // from the stored raw bytes and ask tshark for the protocol tree.
        let (raw, ts_epoch_ns, encap_type) = self.store.frame_info(frame_no)?;
        if raw.is_empty() {
            return Ok(detail);
        }
        let (temp, context_frames) = self.detail_context_pcap(
            frame_no,
            "sharkql-detail-",
            &raw,
            ts_epoch_ns,
            encap_type,
        )?;
        let dissector = self.dissector.read().clone();
        let layers = dissector.ek_layers(temp.path(), Some(context_frames))?;
        let mut loaded = crate::ek::detail_from_layers(frame_no, &layers);
        loaded.raw = raw;
        Ok(loaded)
    }

    fn stats(&self) -> Result<CaptureStats> {
        self.store.stats()
    }

    fn conversations(
        &self,
        protocol: StreamProtocol,
        limit: usize,
    ) -> Result<Vec<ConversationRow>> {
        self.store.conversations(protocol, limit)
    }

    fn sql_query(&self, sql: &str, limit: usize) -> Result<String> {
        self.store.sql_query(sql, limit)
    }

    fn filter_sql(&self, filter: &str) -> Result<String> {
        match self.filter.compile(filter) {
            Ok(compiled) => Ok(compiled.preview_sql("frames", 1000)),
            Err(_) => Ok(format!("-- tshark external filter: {filter}")),
        }
    }

    fn exact_detail(&self, frame_no: i64) -> Result<ExactDetail> {
        let (raw, ts_epoch_ns, encap_type) = self.store.frame_info(frame_no)?;
        let (temp, context_frames) = self.detail_context_pcap(
            frame_no,
            "sharkql-pdml-",
            &raw,
            ts_epoch_ns,
            encap_type,
        )?;
        let dissector = self.dissector.read().clone();
        let xml = dissector.pdml(temp.path(), Some(context_frames))?;
        crate::pdml::parse(&xml, frame_no, raw)
    }

    fn follow_stream(&self, protocol: StreamProtocol, stream_id: i64) -> Result<FollowStream> {
        self.store.follow_stream(protocol, stream_id)
    }

    fn frame_count(&self) -> Result<u64> {
        self.store.frame_count()
    }

    fn nearest_frame(&self, ts_epoch_ns: i64) -> Result<Option<i64>> {
        self.store.nearest_frame(ts_epoch_ns)
    }

    fn current_path(&self) -> Option<PathBuf> {
        self.current.lock().clone()
    }

    fn is_importing(&self) -> bool {
        self.importing.load(Ordering::SeqCst)
    }

    fn reload_tshark(&self, path: Option<String>) -> Result<()> {
        CaptureManager::reload_tshark(self, path)
    }

    fn close(&self) -> Result<()> {
        if self.importing.load(Ordering::SeqCst) {
            return Err(anyhow!("cannot close a capture while importing"));
        }
        *self.current.lock() = None;
        self.store.close();
        *self.external_matches.lock() = None;
        Ok(())
    }
}

pub(crate) fn pcap_linktype(encap_type: u16) -> u32 {
    match encap_type {
        // WTAP_ENCAP_NULL (loopback) -> LINKTYPE_NULL.
        15 => 0,
        other => u32::from(other),
    }
}

fn pcap_header(linktype: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes()); // little-endian microsecond pcap
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&262_144u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&linktype.to_le_bytes());
    out
}

fn append_pcap_frame(out: &mut Vec<u8>, ts_epoch_ns: i64, raw: &[u8]) {
    let secs = ts_epoch_ns.div_euclid(1_000_000_000);
    let usecs = ts_epoch_ns.rem_euclid(1_000_000_000) / 1_000;
    out.extend_from_slice(&(secs as u32).to_le_bytes());
    out.extend_from_slice(&(usecs as u32).to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(raw);
}

pub struct DissectorPlugin;

impl sharkql_kernel::Plugin for DissectorPlugin {
    fn meta(&self) -> sharkql_kernel::PluginMeta {
        sharkql_kernel::PluginMeta::new("dissector", "tshark dissector")
            .description("Locates tshark and converts EK JSON to capture rows")
    }

    fn inject(&self) -> &'static [sharkql_kernel::ServiceKey] {
        &[sharkql_api::services::SETTINGS]
    }

    fn apply(&self, ctx: sharkql_kernel::Context, _config: serde_json::Value) -> Result<()> {
        let settings = ctx.require::<Settings>(sharkql_api::services::SETTINGS)?;
        let dissector = Arc::new(Dissector::locate(&settings));
        ctx.provide("dissector", dissector)?;
        Ok(())
    }
}

pub struct StorePlugin;

impl sharkql_kernel::Plugin for StorePlugin {
    fn meta(&self) -> sharkql_kernel::PluginMeta {
        sharkql_kernel::PluginMeta::new("store", "DuckDB store")
            .description("Embedded per-capture DuckDB storage")
    }

    fn apply(&self, ctx: sharkql_kernel::Context, _config: serde_json::Value) -> Result<()> {
        ctx.provide("store", Store::new())?;
        Ok(())
    }
}

pub struct FilterPlugin;

impl sharkql_kernel::Plugin for FilterPlugin {
    fn meta(&self) -> sharkql_kernel::PluginMeta {
        sharkql_kernel::PluginMeta::new("filter", "Display filter compiler")
            .description("Wireshark display filter subset -> DuckDB SQL")
    }

    fn apply(&self, ctx: sharkql_kernel::Context, _config: serde_json::Value) -> Result<()> {
        ctx.provide("filter", FilterService::new())?;
        Ok(())
    }
}

pub struct CapturePlugin;

struct EngineCaptureFactory {
    dissector: Arc<parking_lot::RwLock<Arc<Dissector>>>,
    filter: Arc<FilterService>,
    settings: Settings,
}

impl CaptureFactory for EngineCaptureFactory {
    fn create_capture(&self) -> Arc<dyn sharkql_api::CaptureApi> {
        CaptureManager::with_shared_dissector(
            self.dissector.clone(),
            Store::new(),
            self.filter.clone(),
            self.settings.clone(),
        )
    }
}

impl sharkql_kernel::Plugin for CapturePlugin {
    fn meta(&self) -> sharkql_kernel::PluginMeta {
        sharkql_kernel::PluginMeta::new("capture-manager", "Capture manager")
            .description("Opens files, runs imports, and exposes capture queries")
    }

    fn inject(&self) -> &'static [sharkql_kernel::ServiceKey] {
        &[
            sharkql_api::services::SETTINGS,
            "dissector",
            "store",
            "filter",
        ]
    }

    fn apply(&self, ctx: sharkql_kernel::Context, _config: serde_json::Value) -> Result<()> {
        let dissector = (*ctx.require::<Arc<Dissector>>("dissector")?).clone();
        let filter = (*ctx.require::<Arc<FilterService>>("filter")?).clone();
        let settings = (*ctx.require::<Settings>(sharkql_api::services::SETTINGS)?).clone();
        let shared_dissector = Arc::new(parking_lot::RwLock::new(dissector));
        let factory = Arc::new(EngineCaptureFactory {
            dissector: shared_dissector,
            filter,
            settings,
        });
        let hub = CaptureHub::new(factory);
        ctx.provide("capture.hub", hub.clone())?;
        ctx.provide(
            sharkql_api::services::CAPTURES,
            Captures(hub as Arc<dyn sharkql_api::CaptureApi>),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::simple_external_protocol;

    #[test]
    fn simple_mysql_field_filters_use_mysql_candidates() {
        assert_eq!(
            simple_external_protocol("mysql.thread_id == 1"),
            Some("mysql".into())
        );
        assert_eq!(
            simple_external_protocol(
                "mysql.thread_id == 1 && mysql.command == 3 and mysql.server_greeting"
            ),
            Some("mysql".into())
        );
        assert_eq!(simple_external_protocol("mysql"), Some("mysql".into()));
    }

    #[test]
    fn complex_filters_go_to_the_source_capture() {
        assert_eq!(
            simple_external_protocol("mysql.thread_id == 1 || tcp.port == 3306"),
            None
        );
        assert_eq!(simple_external_protocol("!(mysql.thread_id == 1)"), None);
        assert_eq!(simple_external_protocol("mysql.thread_id != 1"), None);
        assert_eq!(
            simple_external_protocol("tcp.port == 3306 && mysql.thread_id == 1"),
            None
        );
        assert_eq!(
            simple_external_protocol("mysql.thread_id == 1 && frame.number > 10"),
            None
        );
    }

    #[test]
    fn quoted_operators_are_ignored() {
        assert_eq!(
            simple_external_protocol("mysql.query contains \"a||b\""),
            Some("mysql".into())
        );
    }
}
