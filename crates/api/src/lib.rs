//! Public service contracts and data types shared by SharkQL plugins.
//!
//! The UI depends on this crate, never on the concrete tshark/DuckDB engine.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use async_channel::Sender;

pub mod services {
    use super::ServiceKey;

    pub const SETTINGS: ServiceKey = "settings";
    pub const CAPTURES: ServiceKey = "captures";
}

pub type ServiceKey = &'static str;

#[derive(Clone, Debug, Default)]
pub struct FrameRow {
    pub frame_no: i64,
    pub ts_epoch_ns: i64,
    pub ts_rel_ns: i64,
    pub frame_len: i32,
    pub cap_len: i32,
    pub encap_type: u16,
    pub protocols: String,
    pub top_protocol: String,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub info: String,

    // Columns used by the SQL filter compiler and the detail pane.
    pub eth_src: String,
    pub eth_dst: String,
    pub ip_src: String,
    pub ip_dst: String,
    pub ip_src_num: Option<u128>,
    pub ip_dst_num: Option<u128>,
    pub ip_proto: Option<u8>,
    pub tcp_stream: Option<i64>,
    pub udp_stream: Option<i64>,
    pub tcp_flags: Option<u8>,
    pub tcp_len: Option<i32>,
    pub tcp_retransmission: bool,
    pub tcp_fast_retransmission: bool,
    pub tcp_spurious_retransmission: bool,
    pub tcp_out_of_order: bool,
    pub tcp_seq: Option<i64>,
    pub tcp_ack: Option<i64>,
    pub tcp_window: Option<i64>,
    pub tcp_payload: Vec<u8>,
    pub udp_payload: Vec<u8>,
    pub http_method: String,
    pub http_host: String,
    pub http_uri: String,
    pub http_status: Option<u16>,
    pub dns_qname: String,
    pub dns_qtype: Option<u16>,
    pub tls_sni: String,
    pub layers: String,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct FrameDetail {
    pub frame_no: i64,
    pub layers: Vec<DetailLayer>,
    pub raw: Vec<u8>,
}

/// A flat row of Wireshark's exact PDML tree. `depth` is the indentation level.
#[derive(Clone, Debug, Default)]
pub struct ExactItem {
    pub depth: u16,
    pub label: String,
    pub value: String,
    pub pos: u32,
    pub size: u32,
    pub is_proto: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ExactDetail {
    pub frame_no: i64,
    pub items: Vec<ExactItem>,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct DetailLayer {
    pub name: String,
    pub fields: Vec<DetailField>,
}

#[derive(Clone, Debug, Default)]
pub struct DetailField {
    pub name: String,
    pub label: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StreamProtocol {
    #[default]
    Tcp,
    Udp,
}

impl StreamProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FollowChunk {
    pub frame_no: i64,
    pub from_client: bool,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct FollowDirection {
    pub from_client: bool,
    /// Filled bytes; gap positions are listed in `gaps`.
    pub data: Vec<u8>,
    /// (offset, length) ranges that had no captured segment.
    pub gaps: Vec<(usize, usize)>,
    pub frames: Vec<i64>,
    pub segments: usize,
}

#[derive(Clone, Debug, Default)]
pub struct FollowStream {
    pub protocol: StreamProtocol,
    pub stream_id: i64,
    pub client: String,
    pub server: String,
    /// UDP (and fallback) datagram chunks.
    pub chunks: Vec<FollowChunk>,
    /// TCP sequence-reassembled directions. Empty for UDP.
    pub directions: Vec<FollowDirection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketSortColumn {
    Frame,
    Time,
    Source,
    Destination,
    Protocol,
    Length,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketSort {
    pub column: PacketSortColumn,
    pub descending: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ConversationRow {
    pub protocol: String,
    pub stream_id: i64,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub packets: u64,
    pub bytes: u64,
    pub start_ts_ns: i64,
    pub end_ts_ns: i64,
    pub retransmissions: u64,
    pub resets: u64,
}

#[derive(Clone, Debug, Default)]
pub struct QueryResult {
    pub rows: Vec<FrameRow>,
    pub total: u64,
    pub filtered: u64,
    pub elapsed_ms: u64,
    pub sql: String,
}

#[derive(Clone, Debug, Default)]
pub struct ProtocolStat {
    pub protocol: String,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct CaptureStats {
    pub frames: u64,
    pub bytes: u64,
    pub protocols: Vec<ProtocolStat>,
}

#[derive(Clone, Debug)]
pub enum ImportEvent {
    Started { path: String },
    Progress {
        frames: u64,
        bytes: u64,
        total_bytes: u64,
    },
    /// All frames and raw bytes have been parsed; the database writer is
    /// consolidating the cache with a final checkpoint.
    Finalizing,
    Finished {
        frames: u64,
        elapsed_ms: u64,
        warning: Option<String>,
    },
    Failed { message: String },
}

/// Settings getters needed by non-UI plugins.
pub trait SettingsService: Send + Sync {
    fn language(&self) -> String;
    fn theme(&self) -> String;
    fn tshark_path(&self) -> Option<String>;
    fn cache_dir(&self) -> Option<String>;
    fn ai_template(&self) -> String;
    fn ai_base_url(&self) -> String;
    fn ai_model(&self) -> String;
    fn mcp_port(&self) -> u16;
}

#[derive(Clone)]
pub struct Settings(pub Arc<dyn SettingsService>);

impl std::ops::Deref for Settings {
    type Target = dyn SettingsService;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

/// The capture facade consumed by the workbench.
pub trait CaptureApi: Send + Sync {
    fn open_file(&self, path: PathBuf, events: Sender<ImportEvent>) -> anyhow::Result<()>;
    fn query(&self, filter: &str, offset: usize, limit: usize) -> anyhow::Result<QueryResult>;
    fn query_sorted(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
    ) -> anyhow::Result<QueryResult>;
    fn query_sorted_cancellable(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<QueryResult>;
    fn list_captures(&self) -> Vec<CaptureWindowInfo> {
        Vec::new()
    }
    fn switch_capture(&self, _id: u64) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("capture switching is not available"))
    }
    fn stats(&self) -> anyhow::Result<CaptureStats>;
    fn conversations(
        &self,
        protocol: StreamProtocol,
        limit: usize,
    ) -> anyhow::Result<Vec<ConversationRow>>;
    /// Run a read-only SQL query over the capture and return JSON text.
    fn sql_query(&self, sql: &str, limit: usize) -> anyhow::Result<String>;
    fn filter_sql(&self, filter: &str) -> anyhow::Result<String>;
    fn detail(&self, frame_no: i64) -> anyhow::Result<FrameDetail>;
    fn exact_detail(&self, frame_no: i64) -> anyhow::Result<ExactDetail>;
    fn follow_stream(
        &self,
        protocol: StreamProtocol,
        stream_id: i64,
    ) -> anyhow::Result<FollowStream>;
    fn frame_count(&self) -> anyhow::Result<u64>;
    fn nearest_frame(&self, ts_epoch_ns: i64) -> anyhow::Result<Option<i64>>;
    fn current_path(&self) -> Option<PathBuf>;
    fn is_importing(&self) -> bool;
    /// Re-detect tshark after settings change. `None` means auto-detect.
    fn reload_tshark(&self, path: Option<String>) -> anyhow::Result<()>;
    fn close(&self) -> anyhow::Result<()>;
}

#[derive(Clone, Debug)]
pub struct CaptureWindowInfo {
    pub id: u64,
    pub title: String,
    pub path: Option<String>,
    pub active: bool,
}

pub trait CaptureFactory: Send + Sync {
    fn create_capture(&self) -> Arc<dyn CaptureApi>;
}

struct HubEntry {
    id: u64,
    capture: Arc<dyn CaptureApi>,
}

struct HubInner {
    next_id: u64,
    entries: Vec<HubEntry>,
    active: Option<u64>,
}

/// Owns every open capture session and forwards `CaptureApi` calls to the
/// foreground capture. MCP and the assistant hold this facade, while each
/// Workbench tab talks to its own session directly.
pub struct CaptureHub {
    factory: Arc<dyn CaptureFactory>,
    inner: Mutex<HubInner>,
    active_subscribers: Mutex<Vec<async_channel::Sender<u64>>>,
}

impl CaptureHub {
    pub fn new(factory: Arc<dyn CaptureFactory>) -> Arc<Self> {
        Arc::new(Self {
            factory,
            inner: Mutex::new(HubInner {
                next_id: 1,
                entries: Vec::new(),
                active: None,
            }),
            active_subscribers: Mutex::new(Vec::new()),
        })
    }

    pub fn create_capture(&self) -> (u64, Arc<dyn CaptureApi>) {
        let capture = self.factory.create_capture();
        let mut inner = self.inner.lock().unwrap();
        let id = inner.next_id;
        inner.next_id = inner.next_id.saturating_add(1);
        inner.entries.push(HubEntry {
            id,
            capture: capture.clone(),
        });
        if inner.active.is_none() {
            inner.active = Some(id);
        }
        (id, capture)
    }

    pub fn remove_capture(&self, id: u64) {
        let new_active = {
            let mut inner = self.inner.lock().unwrap();
            inner.entries.retain(|entry| entry.id != id);
            if inner.active == Some(id) {
                inner.active = inner.entries.last().map(|entry| entry.id);
                inner.active
            } else {
                None
            }
        };
        if let Some(new_active) = new_active {
            let mut subscribers = self.active_subscribers.lock().unwrap();
            subscribers.retain(|sender| sender.try_send(new_active).is_ok());
        }
    }

    pub fn set_active(&self, id: u64) {
        let changed = {
            let mut inner = self.inner.lock().unwrap();
            if !inner.entries.iter().any(|entry| entry.id == id) || inner.active == Some(id) {
                false
            } else {
                inner.active = Some(id);
                true
            }
        };
        if changed {
            let mut subscribers = self.active_subscribers.lock().unwrap();
            subscribers.retain(|sender| sender.try_send(id).is_ok());
        }
    }

    pub fn active_id(&self) -> Option<u64> {
        self.inner.lock().unwrap().active
    }

    pub fn subscribe_active(&self) -> async_channel::Receiver<u64> {
        let (sender, receiver) = async_channel::unbounded();
        self.active_subscribers.lock().unwrap().push(sender);
        receiver
    }

    fn active_capture(&self) -> anyhow::Result<Arc<dyn CaptureApi>> {
        let inner = self.inner.lock().unwrap();
        let id = inner.active.ok_or_else(|| anyhow::anyhow!("no capture is open"))?;
        inner
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.capture.clone())
            .ok_or_else(|| anyhow::anyhow!("the active capture is no longer open"))
    }
}

impl CaptureApi for CaptureHub {
    fn open_file(
        &self,
        path: PathBuf,
        events: Sender<ImportEvent>,
    ) -> anyhow::Result<()> {
        self.active_capture()?.open_file(path, events)
    }

    fn query(&self, filter: &str, offset: usize, limit: usize) -> anyhow::Result<QueryResult> {
        self.active_capture()?.query(filter, offset, limit)
    }

    fn query_sorted(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
    ) -> anyhow::Result<QueryResult> {
        self.active_capture()?
            .query_sorted(filter, offset, limit, sort)
    }

    fn query_sorted_cancellable(
        &self,
        filter: &str,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<QueryResult> {
        self.active_capture()?
            .query_sorted_cancellable(filter, offset, limit, sort, cancel)
    }

    fn list_captures(&self) -> Vec<CaptureWindowInfo> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .iter()
            .map(|entry| {
                let path = entry.capture.current_path();
                let path_text = path.as_ref().map(|path| path.display().to_string());
                let title = path
                    .as_ref()
                    .and_then(|path| path.file_name())
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "新标签页".to_string());
                CaptureWindowInfo {
                    id: entry.id,
                    title,
                    path: path_text,
                    active: inner.active == Some(entry.id),
                }
            })
            .collect()
    }

    fn switch_capture(&self, id: u64) -> anyhow::Result<()> {
        {
            let inner = self.inner.lock().unwrap();
            if !inner.entries.iter().any(|entry| entry.id == id) {
                anyhow::bail!("capture window {id} does not exist");
            }
        }
        self.set_active(id);
        Ok(())
    }

    fn stats(&self) -> anyhow::Result<CaptureStats> {
        self.active_capture()?.stats()
    }

    fn conversations(
        &self,
        protocol: StreamProtocol,
        limit: usize,
    ) -> anyhow::Result<Vec<ConversationRow>> {
        self.active_capture()?.conversations(protocol, limit)
    }

    fn sql_query(&self, sql: &str, limit: usize) -> anyhow::Result<String> {
        self.active_capture()?.sql_query(sql, limit)
    }

    fn filter_sql(&self, filter: &str) -> anyhow::Result<String> {
        self.active_capture()?.filter_sql(filter)
    }

    fn detail(&self, frame_no: i64) -> anyhow::Result<FrameDetail> {
        self.active_capture()?.detail(frame_no)
    }

    fn exact_detail(&self, frame_no: i64) -> anyhow::Result<ExactDetail> {
        self.active_capture()?.exact_detail(frame_no)
    }

    fn follow_stream(
        &self,
        protocol: StreamProtocol,
        stream_id: i64,
    ) -> anyhow::Result<FollowStream> {
        self.active_capture()?.follow_stream(protocol, stream_id)
    }

    fn frame_count(&self) -> anyhow::Result<u64> {
        self.active_capture()?.frame_count()
    }

    fn nearest_frame(&self, ts_epoch_ns: i64) -> anyhow::Result<Option<i64>> {
        self.active_capture()?.nearest_frame(ts_epoch_ns)
    }

    fn current_path(&self) -> Option<PathBuf> {
        self.active_capture()
            .ok()
            .and_then(|capture| capture.current_path())
    }

    fn is_importing(&self) -> bool {
        self.active_capture()
            .is_ok_and(|capture| capture.is_importing())
    }

    fn reload_tshark(&self, path: Option<String>) -> anyhow::Result<()> {
        self.active_capture()?.reload_tshark(path)
    }

    fn close(&self) -> anyhow::Result<()> {
        self.active_capture()?.close()
    }
}

#[derive(Clone)]
pub struct Captures(pub Arc<dyn CaptureApi>);

impl std::ops::Deref for Captures {
    type Target = dyn CaptureApi;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}
