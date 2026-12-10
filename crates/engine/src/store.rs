//! Embedded DuckDB store for one capture.
//!
//! M1 uses a single writer connection guarded by a mutex. Import batches and
//! queries are serialized, which is enough for a file-import-first milestone;
//! the background read pool from the design lands with multi-capture support.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context as _, Result};
use duckdb::types::Value;
use duckdb::{appender_params_from_iter, params_from_iter, Connection};
use parking_lot::Mutex;
use sharkql_api::{
    CaptureStats, ConversationRow, FollowChunk, FollowDirection, FollowStream, FrameDetail,
    FrameRow, PacketSort, PacketSortColumn, ProtocolStat, QueryResult, StreamProtocol,
};

use crate::filter::CompiledFilter;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS frames (
    frame_no       BIGINT PRIMARY KEY,
    ts_epoch_ns    BIGINT,
    ts_rel_ns      BIGINT,
    cap_len        INTEGER,
    frame_len      INTEGER,
    encap_type     INTEGER,
    protocols      VARCHAR,
    top_protocol   VARCHAR,
    eth_src        VARCHAR,
    eth_dst        VARCHAR,
    ip_src         VARCHAR,
    ip_dst         VARCHAR,
    ip_src_num     UHUGEINT,
    ip_dst_num     UHUGEINT,
    ip_proto       UTINYINT,
    ip_ttl         UTINYINT,
    src_port       USMALLINT,
    dst_port       USMALLINT,
    tcp_stream     BIGINT,
    udp_stream     BIGINT,
    tcp_flags      UTINYINT,
    tcp_len        INTEGER,
    tcp_seq        BIGINT,
    tcp_ack        BIGINT,
    tcp_window     BIGINT,
    tcp_payload    BLOB,
    udp_payload    BLOB,
    http_method    VARCHAR,
    http_host      VARCHAR,
    http_uri       VARCHAR,
    http_status    USMALLINT,
    dns_qname      VARCHAR,
    dns_qtype      USMALLINT,
    tls_sni        VARCHAR,
    info           VARCHAR,
    layers         VARCHAR,
    raw            BLOB,
    tcp_retransmission          BOOLEAN,
    tcp_fast_retransmission     BOOLEAN,
    tcp_spurious_retransmission BOOLEAN,
    tcp_out_of_order            BOOLEAN
);

CREATE TABLE IF NOT EXISTS cache_meta (
    key   VARCHAR PRIMARY KEY,
    value VARCHAR
);

"#;

pub struct Store {
    connection: Mutex<Option<Connection>>,
    path: Mutex<Option<PathBuf>>,
}

impl Store {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            connection: Mutex::new(None),
            path: Mutex::new(None),
        })
    }

    pub fn open(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create capture cache dir {}", parent.display()))?;
        }
        let connection =
            Connection::open(path).with_context(|| format!("open DuckDB {}", path.display()))?;
        connection.execute_batch(SCHEMA)?;
        *self.connection.lock() = Some(connection);
        *self.path.lock() = Some(path.to_path_buf());
        Ok(())
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.path.lock().clone()
    }

    pub fn close(&self) {
        *self.connection.lock() = None;
        *self.path.lock() = None;
    }

    pub fn insert_batch(&self, rows: &[FrameRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut guard = self.connection.lock();
        let connection = guard
            .as_mut()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let mut appender = connection.appender("frames")?;
        for row in rows {
            let values = row_values(row);
            appender.append_row(appender_params_from_iter(values))?;
        }
        appender.flush()?;
        Ok(())
    }

    pub fn finish_import(&self) -> Result<()> {
        let guard = self.connection.lock();
        if let Some(connection) = guard.as_ref() {
            connection.execute_batch(
                "INSERT OR REPLACE INTO cache_meta(key, value) VALUES ('complete', '1');\
                 CHECKPOINT;",
            )?;
        }
        Ok(())
    }

    pub fn is_import_complete(&self) -> Result<bool> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let complete: Option<String> = connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'complete'",
                [],
                |row| row.get(0),
            )
            .ok();
        Ok(complete.as_deref() == Some("1"))
    }

    pub fn frame_count(&self) -> Result<u64> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let count: i64 =
            connection.query_row("SELECT count(*) FROM frames", [], |row| row.get(0))?;
        Ok(count.max(0) as u64)
    }

    pub fn nearest_frame(&self, ts_epoch_ns: i64) -> Result<Option<i64>> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let mut statement = connection.prepare(
            "SELECT frame_no FROM frames ORDER BY abs(ts_epoch_ns - ?) ASC LIMIT 1",
        )?;
        let mut rows = statement.query([ts_epoch_ns])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn query(
        &self,
        compiled: &CompiledFilter,
        offset: usize,
        limit: usize,
    ) -> Result<QueryResult> {
        self.query_sorted(compiled, offset, limit, None)
    }

    pub fn query_sorted(
        &self,
        compiled: &CompiledFilter,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
    ) -> Result<QueryResult> {
        let started = Instant::now();
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;

        let total: i64 =
            connection.query_row("SELECT count(*) FROM frames", [], |row| row.get(0))?;
        let count_sql = format!("SELECT count(*) FROM frames WHERE {}", compiled.sql);
        let filtered: i64 = connection.query_row(
            &count_sql,
            params_from_iter(compiled.params.clone()),
            |row| row.get(0),
        )?;

        let sort_sql = match sort {
            Some(sort) => {
                let column = match sort.column {
                    PacketSortColumn::Frame => "frame_no",
                    PacketSortColumn::Time => "ts_epoch_ns",
                    PacketSortColumn::Source => "COALESCE(ip_src_num, 0)",
                    PacketSortColumn::Destination => "COALESCE(ip_dst_num, 0)",
                    PacketSortColumn::Protocol => "COALESCE(top_protocol, '')",
                    PacketSortColumn::Length => "frame_len",
                };
                let direction = if sort.descending { "DESC" } else { "ASC" };
                format!("{column} {direction}, frame_no ASC")
            }
            None => "frame_no ASC".to_string(),
        };
        let rows_sql = format!(
            "SELECT frame_no, ts_epoch_ns, ts_rel_ns, frame_len, cap_len, protocols, top_protocol, \
             ip_src, ip_dst, src_port, dst_port, info, tcp_stream, udp_stream \
             FROM frames WHERE {} ORDER BY {sort_sql} LIMIT ? OFFSET ?",
            compiled.sql
        );
        let mut params = compiled.params.clone();
        params.push(Value::BigInt(limit as i64));
        params.push(Value::BigInt(offset as i64));

        let mut statement = connection.prepare(&rows_sql)?;
        let mut rows = statement.query(params_from_iter(params))?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let protocols: Option<String> = row.get(5)?;
            let src: Option<String> = row.get(7)?;
            let dst: Option<String> = row.get(8)?;
            result.push(FrameRow {
                frame_no: row.get(0)?,
                ts_epoch_ns: row.get(1)?,
                ts_rel_ns: row.get(2).unwrap_or(0),
                frame_len: row.get(3).unwrap_or(0),
                cap_len: row.get(4).unwrap_or(0),
                protocols: protocols.unwrap_or_default(),
                top_protocol: row.get(6).unwrap_or_default(),
                src: src.unwrap_or_default(),
                dst: dst.unwrap_or_default(),
                src_port: row.get(9).unwrap_or(None),
                dst_port: row.get(10).unwrap_or(None),
                info: row.get(11).unwrap_or_default(),
                tcp_stream: row.get(12).unwrap_or(None),
                udp_stream: row.get(13).unwrap_or(None),
                ..FrameRow::default()
            });
        }

        Ok(QueryResult {
            rows: result,
            total: total.max(0) as u64,
            filtered: filtered.max(0) as u64,
            elapsed_ms: started.elapsed().as_millis() as u64,
            sql: rows_sql,
        })
    }

    pub fn conversations(
        &self,
        protocol: StreamProtocol,
        limit: usize,
    ) -> Result<Vec<ConversationRow>> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let (protocol_name, stream_column) = match protocol {
            StreamProtocol::Tcp => ("tcp", "tcp_stream"),
            StreamProtocol::Udp => ("udp", "udp_stream"),
        };
        let sql = format!(
            "SELECT '{protocol_name}', {stream_column}, COALESCE(ip_src, ''), COALESCE(ip_dst, ''), \
                    src_port, dst_port, count(*), COALESCE(sum(frame_len), 0), \
                    COALESCE(min(ts_epoch_ns), 0), COALESCE(max(ts_epoch_ns), 0), \
                    COALESCE(sum(CASE WHEN tcp_retransmission THEN 1 ELSE 0 END), 0), \
                    COALESCE(sum(CASE WHEN tcp_flags IS NOT NULL AND (tcp_flags & 4) <> 0 THEN 1 ELSE 0 END), 0) \
             FROM frames WHERE {stream_column} IS NOT NULL \
             GROUP BY {stream_column}, ip_src, ip_dst, src_port, dst_port \
             ORDER BY 8 DESC, 7 DESC LIMIT ?"
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([limit as i64])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            result.push(ConversationRow {
                protocol: row.get(0)?,
                stream_id: row.get(1)?,
                src: row.get(2)?,
                dst: row.get(3)?,
                src_port: row.get(4).ok(),
                dst_port: row.get(5).ok(),
                packets: row.get::<_, i64>(6).unwrap_or(0).max(0) as u64,
                bytes: row.get::<_, i64>(7).unwrap_or(0).max(0) as u64,
                start_ts_ns: row.get::<_, i64>(8).unwrap_or(0),
                end_ts_ns: row.get::<_, i64>(9).unwrap_or(0),
                retransmissions: row.get::<_, i64>(10).unwrap_or(0).max(0) as u64,
                resets: row.get::<_, i64>(11).unwrap_or(0).max(0) as u64,
            });
        }
        Ok(result)
    }

    pub fn stats(&self) -> Result<CaptureStats> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let (frames, bytes): (i64, i64) = connection.query_row(
            "SELECT count(*), COALESCE(sum(frame_len), 0) FROM frames",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        let mut statement = connection.prepare(
            "SELECT COALESCE(NULLIF(top_protocol, ''), 'UNKNOWN') AS protocol, \
                    count(*) AS frames, COALESCE(sum(frame_len), 0) AS bytes \
             FROM frames GROUP BY 1 ORDER BY frames DESC LIMIT 32",
        )?;
        let mut rows = statement.query([])?;
        let mut protocols = Vec::new();
        while let Some(row) = rows.next()? {
            let protocol: String = row.get(0)?;
            let frames: i64 = row.get(1)?;
            let bytes: i64 = row.get(2)?;
            protocols.push(ProtocolStat {
                protocol,
                frames: frames.max(0) as u64,
                bytes: bytes.max(0) as u64,
            });
        }

        Ok(CaptureStats {
            frames: frames.max(0) as u64,
            bytes: bytes.max(0) as u64,
            protocols,
        })
    }

    pub fn frame_info(&self, frame_no: i64) -> Result<(Vec<u8>, i64, u16)> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let result: Option<(Option<Vec<u8>>, i64, i32)> = connection
            .query_row(
                "SELECT raw, ts_epoch_ns, encap_type FROM frames WHERE frame_no = ?",
                [frame_no],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .ok();
        let Some((raw, ts_epoch_ns, encap_type)) = result else {
            return Err(anyhow!("frame {frame_no} not found"));
        };
        let raw = raw.ok_or_else(|| anyhow!("frame {frame_no} has no raw bytes"))?;
        Ok((raw, ts_epoch_ns, encap_type.max(0) as u16))
    }

    pub fn follow_stream(&self, protocol: StreamProtocol, stream_id: i64) -> Result<FollowStream> {
        let (stream_column, payload_column) = match protocol {
            StreamProtocol::Tcp => ("tcp_stream", "tcp_payload"),
            StreamProtocol::Udp => ("udp_stream", "udp_payload"),
        };
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let endpoint_sql = format!(
            "SELECT ip_src, ip_dst, src_port, dst_port FROM frames \
             WHERE {stream_column} = ? ORDER BY frame_no LIMIT 1"
        );
        let endpoints: Option<(Option<String>, Option<String>, Option<u16>, Option<u16>)> =
            connection
                .query_row(&endpoint_sql, [stream_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .ok();

        let mut stream = FollowStream {
            protocol,
            stream_id,
            ..FollowStream::default()
        };
        if let Some((src_ip, dst_ip, src_port, dst_port)) = endpoints {
            stream.client = format_endpoint(src_ip, src_port);
            stream.server = format_endpoint(dst_ip, dst_port);
        }

        let rows_sql = format!(
            "SELECT frame_no, \
                    COALESCE(ip_src, '') || COALESCE(':' || CAST(src_port AS VARCHAR), ''), \
                    COALESCE(ip_dst, '') || COALESCE(':' || CAST(dst_port AS VARCHAR), ''), \
                    {payload_column}, tcp_seq \
             FROM frames WHERE {stream_column} = ? AND {payload_column} IS NOT NULL \
             ORDER BY frame_no"
        );
        let mut statement = connection.prepare(&rows_sql)?;
        let rows = statement.query_map([stream_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                row.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default(),
                row.get::<_, Option<i64>>(4).unwrap_or(None),
            ))
        })?;

        let mut client_segments = Vec::new();
        let mut server_segments = Vec::new();
        for row in rows {
            let (frame_no, src, dst, data, seq) = row?;
            if data.is_empty() {
                continue;
            }
            if stream.client.is_empty() {
                stream.client = src.clone();
                stream.server = dst.clone();
            }
            let from_client = src == stream.client;
            stream.chunks.push(FollowChunk {
                frame_no,
                from_client,
                data: data.clone(),
            });
            if let Some(seq) = seq {
                let segment = (seq as u32, data, frame_no);
                if from_client {
                    client_segments.push(segment);
                } else {
                    server_segments.push(segment);
                }
            }
        }

        if protocol == StreamProtocol::Tcp {
            for (from_client, segments) in [(true, client_segments), (false, server_segments)] {
                if let Some(direction) = reassemble_tcp(segments, from_client) {
                    stream.directions.push(direction);
                }
            }
        }
        Ok(stream)
    }

    pub fn detail(&self, frame_no: i64) -> Result<FrameDetail> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let pair: Option<(String, Option<Vec<u8>>)> = connection
            .query_row(
                "SELECT layers, raw FROM frames WHERE frame_no = ?",
                [frame_no],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        let Some((layers, raw)) = pair else {
            return Err(anyhow!("frame {frame_no} not found"));
        };
        let value: serde_json::Value = serde_json::from_str(&layers)?;
        let mut detail = crate::ek::detail_from_layers(frame_no, &value);
        detail.raw = raw.unwrap_or_default();
        Ok(detail)
    }
}

fn row_values(row: &FrameRow) -> Vec<Value> {
    vec![
        Value::BigInt(row.frame_no),
        Value::BigInt(row.ts_epoch_ns),
        Value::BigInt(row.ts_rel_ns),
        Value::Int(row.cap_len),
        Value::Int(row.frame_len),
        Value::Int(row.encap_type as i32),
        Value::Text(row.protocols.clone()),
        Value::Text(row.top_protocol.clone()),
        text_or_null(&row.eth_src),
        text_or_null(&row.eth_dst),
        text_or_null(&row.ip_src),
        text_or_null(&row.ip_dst),
        row.ip_src_num.map(Value::UHugeInt).unwrap_or(Value::Null),
        row.ip_dst_num.map(Value::UHugeInt).unwrap_or(Value::Null),
        row.ip_proto.map(Value::UTinyInt).unwrap_or(Value::Null),
        Value::Null,
        row.src_port.map(Value::USmallInt).unwrap_or(Value::Null),
        row.dst_port.map(Value::USmallInt).unwrap_or(Value::Null),
        row.tcp_stream.map(Value::BigInt).unwrap_or(Value::Null),
        row.udp_stream.map(Value::BigInt).unwrap_or(Value::Null),
        row.tcp_flags.map(Value::UTinyInt).unwrap_or(Value::Null),
        row.tcp_len.map(Value::Int).unwrap_or(Value::Null),
        row.tcp_seq.map(Value::BigInt).unwrap_or(Value::Null),
        row.tcp_ack.map(Value::BigInt).unwrap_or(Value::Null),
        row.tcp_window.map(Value::BigInt).unwrap_or(Value::Null),
        if row.tcp_payload.is_empty() {
            Value::Null
        } else {
            Value::Blob(row.tcp_payload.clone())
        },
        if row.udp_payload.is_empty() {
            Value::Null
        } else {
            Value::Blob(row.udp_payload.clone())
        },
        text_or_null(&row.http_method),
        text_or_null(&row.http_host),
        text_or_null(&row.http_uri),
        row.http_status.map(Value::USmallInt).unwrap_or(Value::Null),
        text_or_null(&row.dns_qname),
        row.dns_qtype.map(Value::USmallInt).unwrap_or(Value::Null),
        text_or_null(&row.tls_sni),
        text_or_null(&row.info),
        Value::Text(row.layers.clone()),
        if row.raw.is_empty() {
            Value::Null
        } else {
            Value::Blob(row.raw.clone())
        },
        Value::Boolean(row.tcp_retransmission),
        Value::Boolean(row.tcp_fast_retransmission),
        Value::Boolean(row.tcp_spurious_retransmission),
        Value::Boolean(row.tcp_out_of_order),
    ]
}

fn unwrap_seq(seq: u32, reference: i64) -> i64 {
    let base = reference & !0xFFFF_FFFF_i64;
    let mut candidate = base | i64::from(seq);
    if candidate - reference > (1_i64 << 31) {
        candidate -= 1_i64 << 32;
    } else if reference - candidate > (1_i64 << 31) {
        candidate += 1_i64 << 32;
    }
    candidate
}

fn reassemble_tcp(
    segments: Vec<(u32, Vec<u8>, i64)>,
    from_client: bool,
) -> Option<FollowDirection> {
    if segments.is_empty() {
        return None;
    }
    let reference = i64::from(segments[0].0);
    let unwrapped: Vec<(i64, Vec<u8>, i64)> = segments
        .into_iter()
        .map(|(seq, data, frame)| (unwrap_seq(seq, reference), data, frame))
        .collect();
    let min_seq = unwrapped.iter().map(|(seq, _, _)| *seq).min()?;
    let max_end = unwrapped
        .iter()
        .map(|(seq, data, _)| *seq + data.len() as i64)
        .max()?;
    let cap = 2 * 1024 * 1024usize;
    let length = (max_end - min_seq).max(0).min(cap as i64) as usize;
    if length == 0 {
        return None;
    }

    let mut slots: Vec<Option<u8>> = vec![None; length];
    let mut frames: Vec<i64> = Vec::new();
    for (seq, data, frame) in &unwrapped {
        let offset = (*seq - min_seq) as usize;
        if offset >= length {
            continue;
        }
        for (index, byte) in data.iter().enumerate() {
            let position = offset + index;
            if position >= length {
                break;
            }
            if slots[position].is_none() {
                slots[position] = Some(*byte);
            }
        }
        frames.push(*frame);
    }
    frames.sort_unstable();
    frames.dedup();

    let mut gaps = Vec::new();
    let mut gap_start = None;
    for (index, slot) in slots.iter().enumerate() {
        match (slot.is_none(), gap_start) {
            (true, None) => gap_start = Some(index),
            (false, Some(start)) => {
                gaps.push((start, index - start));
                gap_start = None;
            }
            _ => {}
        }
    }
    if let Some(start) = gap_start {
        gaps.push((start, length - start));
    }

    let data = slots
        .into_iter()
        .map(|slot| slot.unwrap_or(0))
        .collect::<Vec<u8>>();
    Some(FollowDirection {
        from_client,
        data,
        gaps,
        frames,
        segments: unwrapped.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_out_of_order_and_deduplicates() {
        let segments = vec![
            (1000, b"abc".to_vec(), 1),
            (1003, b"def".to_vec(), 2),
            (1000, b"abc".to_vec(), 3),
        ];
        let direction = reassemble_tcp(segments, true).unwrap();
        assert_eq!(direction.data, b"abcdef");
        assert_eq!(direction.gaps, Vec::new());
        assert_eq!(direction.frames, vec![1, 2, 3]);
        assert_eq!(direction.segments, 3);
    }

    #[test]
    fn tracks_sequence_gaps() {
        let segments = vec![(2000, b"ab".to_vec(), 1), (2005, b"fg".to_vec(), 2)];
        let direction = reassemble_tcp(segments, false).unwrap();
        assert_eq!(direction.gaps, vec![(2, 3)]);
        assert_eq!(direction.data.len(), 7);
        assert_eq!(&direction.data[..2], b"ab");
        assert_eq!(&direction.data[5..], b"fg");
    }

    #[test]
    fn unwraps_sequence_wraparound() {
        let reference = (u32::MAX - 2) as i64;
        assert_eq!(unwrap_seq(1, reference), reference + 4);
        assert_eq!(unwrap_seq(u32::MAX, reference), reference + 2);
    }
}

fn format_endpoint(ip: Option<String>, port: Option<u16>) -> String {
    match (ip, port) {
        (Some(ip), Some(port)) => format!("{ip}:{port}"),
        (Some(ip), None) => ip,
        _ => String::new(),
    }
}

fn text_or_null(value: &str) -> Value {
    if value.is_empty() {
        Value::Null
    } else {
        Value::Text(value.to_string())
    }
}
