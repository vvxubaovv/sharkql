//! Public service contracts and data types shared by SharkQL plugins.
//!
//! The UI depends on this crate, never on the concrete tshark/DuckDB engine.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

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

#[derive(Clone)]
pub struct Captures(pub Arc<dyn CaptureApi>);

impl std::ops::Deref for Captures {
    type Target = dyn CaptureApi;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}
