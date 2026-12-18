//! Embedded DuckDB store for one capture.
//!
//! M1 uses a single writer connection guarded by a mutex. Import batches and
//! queries are serialized, which is enough for a file-import-first milestone;
//! the background read pool from the design lands with multi-capture support.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use duckdb::types::Value;
use serde_json::{json, Value as JsonValue};
use duckdb::{appender_params_from_iter, params_from_iter, Connection};
use parking_lot::Mutex;
use sharkql_api::{
    CaptureStats, ConversationRow, FollowChunk, FollowDirection, FollowStream, FrameDetail,
    FrameRow, PacketSort, PacketSortColumn, ProtocolStat, QueryResult, StreamProtocol,
};

use crate::filter::CompiledFilter;

struct InterruptWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl InterruptWatcher {
    fn start(connection: &Connection, cancel: Option<&Arc<AtomicBool>>) -> Option<Self> {
        let cancel = cancel?.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = stop.clone();
        let interrupt = connection.interrupt_handle();
        let handle = std::thread::Builder::new()
            .name("sharkql-query-interrupt".into())
            .spawn(move || {
                while !stop_for_thread.load(Ordering::SeqCst) {
                    if cancel.load(Ordering::SeqCst) {
                        interrupt.interrupt();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
            .ok()?;
        Some(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for InterruptWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS frames (
    frame_no       BIGINT PRIMARY KEY,
    ts_epoch_ns    BIGINT,
    ts_rel_ns      BIGINT,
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
    http_method    VARCHAR,
    http_host      VARCHAR,
    http_uri       VARCHAR,
    http_status    USMALLINT,
    dns_qname      VARCHAR,
    dns_qtype      USMALLINT,
    tls_sni        VARCHAR,
    info           VARCHAR,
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
        // BLOB-heavy tables compress noticeably better with zstd than the
        // default auto codec; DuckDB still evaluates contains(raw, ?) normally.
        connection.execute_batch("SET force_compression='zstd'")?;
        // Bulk import commits one appender batch at a time. DuckDB's default
        // 16 MiB WAL auto-checkpoint rewrites the growing cache file during
        // those commits, which can block the writer for several seconds at a
        // time. Defer checkpointing to the explicit CHECKPOINT in
        // finish_import so it happens once when the import is complete.
        connection.execute_batch("SET checkpoint_threshold='8GB'; SET wal_autocheckpoint='8GB';")?;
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

    pub fn finish_import(&self, warning: Option<&str>) -> Result<()> {
        let guard = self.connection.lock();
        if let Some(connection) = guard.as_ref() {
            connection.execute_batch(
                "INSERT OR REPLACE INTO cache_meta(key, value) VALUES ('complete', '1');",
            )?;
            if let Some(warning) = warning {
                connection.execute(
                    "INSERT OR REPLACE INTO cache_meta(key, value) VALUES ('warning', ?)",
                    [warning],
                )?;
            } else {
                connection.execute_batch("DELETE FROM cache_meta WHERE key = 'warning';")?;
            }
            connection.execute_batch("CHECKPOINT;")?;
        }
        Ok(())
    }

    pub fn import_warning(&self) -> Result<Option<String>> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let warning: Option<String> = connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'warning'",
                [],
                |row| row.get(0),
            )
            .ok();
        Ok(warning)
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
        self.query_sorted_with_cancel(compiled, offset, limit, sort, None)
    }

    pub fn query_sorted_with_cancel(
        &self,
        compiled: &CompiledFilter,
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
            return Err(anyhow!("query cancelled"));
        }
        let started = Instant::now();
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let _interrupt = InterruptWatcher::start(connection, cancel);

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
            "SELECT frame_no, ts_epoch_ns, ts_rel_ns, frame_len, \
             COALESCE(octet_length(raw), 0) AS cap_len, protocols, top_protocol, \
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

    /// Query rows whose frame numbers were selected by an external
    /// (tshark-backed) display filter.
    pub fn query_external(
        &self,
        frame_nos: &[i64],
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        filter: &str,
    ) -> Result<QueryResult> {
        self.query_external_with_cancel(frame_nos, offset, limit, sort, filter, None)
    }

    pub fn query_external_with_cancel(
        &self,
        frame_nos: &[i64],
        offset: usize,
        limit: usize,
        sort: Option<PacketSort>,
        filter: &str,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
            return Err(anyhow!("query cancelled"));
        }
        let started = Instant::now();
        let mut guard = self.connection.lock();
        let connection = guard
            .as_mut()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let _interrupt = InterruptWatcher::start(connection, cancel);

        connection.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS sharkql_filter_matches(frame_no BIGINT);\
             DELETE FROM sharkql_filter_matches;",
        )?;
        if !frame_nos.is_empty() {
            {
                let mut appender = connection.appender("sharkql_filter_matches")?;
                for frame_no in frame_nos {
                    appender.append_row(appender_params_from_iter([
                        Value::BigInt(*frame_no),
                    ]))?;
                }
                appender.flush()?;
            }
        }

        let total: i64 =
            connection.query_row("SELECT count(*) FROM frames", [], |row| row.get(0))?;
        let filtered: i64 = connection.query_row(
            "SELECT count(*) FROM frames f \
             JOIN sharkql_filter_matches m ON f.frame_no = m.frame_no",
            [],
            |row| row.get(0),
        )?;

        let sort_sql = sort_sql(sort, "f.");
        let rows_sql = format!(
            "SELECT f.frame_no, f.ts_epoch_ns, f.ts_rel_ns, f.frame_len, \
             COALESCE(octet_length(f.raw), 0) AS cap_len, f.protocols, f.top_protocol, \
             f.ip_src, f.ip_dst, f.src_port, f.dst_port, f.info, f.tcp_stream, f.udp_stream \
             FROM frames f JOIN sharkql_filter_matches m ON f.frame_no = m.frame_no \
             ORDER BY {sort_sql} LIMIT ? OFFSET ?"
        );
        let mut params = vec![
            Value::BigInt(limit as i64),
            Value::BigInt(offset as i64),
        ];
        let mut statement = connection.prepare(&rows_sql)?;
        let mut rows = statement.query(params_from_iter(params.drain(..)))?;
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
            sql: format!("-- tshark external filter: {filter}\n{rows_sql}"),
        })
    }

    pub fn count_protocol(&self, protocol: &str) -> Result<u64> {
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let sentinel = format!(":{protocol}:");
        let count: i64 = connection.query_row(
            "SELECT count(*) FROM frames WHERE contains(protocols, ?)",
            [sentinel],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    /// Export only frames that contain a protocol. This is used when a simple
    /// external filter has at most 20k candidate frames.
    pub fn write_protocol_pcapng(
        &self,
        path: &Path,
        protocol: &str,
        frame_nos: &mut Vec<i64>,
    ) -> Result<()> {
        frame_nos.clear();
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let sentinel = format!(":{protocol}:");

        let mut interface_types = Vec::new();
        {
            let mut stmt = connection.prepare(
                "SELECT DISTINCT encap_type FROM frames \
                 WHERE contains(protocols, ?) \
                   AND raw IS NOT NULL AND octet_length(raw) > 0 \
                 ORDER BY encap_type",
            )?;
            let mut rows =
                stmt.query(params_from_iter([Value::Text(sentinel.clone())]))?;
            while let Some(row) = rows.next()? {
                interface_types.push(row.get::<_, Option<i32>>(0)?.unwrap_or(1) as u16);
            }
        }
        if interface_types.is_empty() {
            return Err(anyhow!("no matching frames for protocol {protocol}"));
        }

        let mut interface_ids = HashMap::new();
        let file = File::create(path)
            .with_context(|| format!("create candidate pcapng {}", path.display()))?;
        let mut out = BufWriter::new(file);
        out.write_all(&0x0A0D_0D0Au32.to_le_bytes())?;
        out.write_all(&28u32.to_le_bytes())?;
        out.write_all(&0x1A2B_3C4Du32.to_le_bytes())?;
        out.write_all(&1u16.to_le_bytes())?;
        out.write_all(&0u16.to_le_bytes())?;
        out.write_all(&(-1i64).to_le_bytes())?;
        out.write_all(&28u32.to_le_bytes())?;
        for (index, encap) in interface_types.iter().enumerate() {
            interface_ids.insert(*encap, index as u32);
            write_pcapng_idb(&mut out, crate::capture::pcap_linktype(*encap))?;
        }

        {
            let mut stmt = connection.prepare(
                "SELECT frame_no, ts_epoch_ns, encap_type, frame_len, raw \
                 FROM frames \
                 WHERE contains(protocols, ?) \
                   AND raw IS NOT NULL AND octet_length(raw) > 0 \
                 ORDER BY frame_no",
            )?;
            let mut rows =
                stmt.query(params_from_iter([Value::Text(sentinel.clone())]))?;
            while let Some(row) = rows.next()? {
                let frame_no: i64 = row.get(0)?;
                let ts_epoch_ns: i64 = row.get(1).unwrap_or(0);
                let encap = row.get::<_, Option<i32>>(2)?.unwrap_or(1) as u16;
                let frame_len = row.get::<_, Option<i32>>(3)?.unwrap_or(0).max(0) as u32;
                let raw: Vec<u8> = row.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default();
                if raw.is_empty() {
                    continue;
                }
                let interface_id = *interface_ids
                    .get(&encap)
                    .ok_or_else(|| anyhow!("missing pcapng interface for encapsulation {encap}"))?;
                write_pcapng_epb(&mut out, interface_id, ts_epoch_ns, frame_len, &raw)?;
                frame_nos.push(frame_no);
            }
        }
        out.flush()?;
        Ok(())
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

    pub fn sql_query(&self, sql: &str, limit: usize) -> Result<String> {
        validate_readonly_sql(sql)?;
        if limit == 0 {
            return Err(anyhow!("SQL row limit must be positive"));
        }
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let wrapped = format!(
            "SELECT * FROM ({sql}) AS sharkql_query LIMIT {}",
            limit.saturating_add(1)
        );
        let mut statement = connection.prepare(&wrapped)?;
        let column_count = statement.column_count();
        let mut rows = statement.query([])?;
        let mut raw_rows: Vec<Vec<duckdb::types::Value>> = Vec::new();
        let mut truncated = false;
        while let Some(row) = rows.next()? {
            if raw_rows.len() >= limit {
                truncated = true;
                break;
            }
            let mut values = Vec::with_capacity(column_count);
            for index in 0..column_count {
                values.push(row.get(index)?);
            }
            raw_rows.push(values);
        }
        drop(rows);
        let columns = (0..statement.column_count())
            .filter_map(|index| statement.column_name(index).ok())
            .collect::<Vec<_>>();
        let result = raw_rows
            .into_iter()
            .map(|values| JsonValue::Array(values.into_iter().map(duck_value_to_json).collect()))
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "columns": columns,
            "rows": result,
            "returned": result.len(),
            "limit": limit,
            "truncated": truncated,
        }))?)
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

    /// Return raw frames that give tshark enough TCP/UDP conversation context
    /// to dissect a selected frame correctly. Stateful dissectors such as
    /// MySQL must see earlier segments to reassemble a PDU that spans several
    /// TCP packets. Keep the start of the stream (handshake) and a bounded
    /// tail ending at the selected frame so large streams stay cheap.
    pub fn detail_context(&self, frame_no: i64) -> Result<Vec<(Vec<u8>, i64, u16)>> {
        const HEAD_FRAMES: i64 = 8;
        const TAIL_FRAMES: i64 = 512;
        let guard = self.connection.lock();
        let connection = guard
            .as_ref()
            .ok_or_else(|| anyhow!("capture store is not open"))?;
        let streams: Option<(Option<i64>, Option<i64>)> = connection
            .query_row(
                "SELECT tcp_stream, udp_stream FROM frames WHERE frame_no = ?",
                [frame_no],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        let Some((tcp_stream, udp_stream)) = streams else {
            return Ok(Vec::new());
        };
        let (stream_column, stream_id) = match (tcp_stream, udp_stream) {
            (Some(id), _) => ("tcp_stream", id),
            (None, Some(id)) => ("udp_stream", id),
            (None, None) => return Ok(Vec::new()),
        };
        let sql = format!(
            "WITH ranked AS ( \
                SELECT raw, ts_epoch_ns, encap_type, \
                       row_number() OVER (ORDER BY frame_no) AS rn, \
                       count(*) OVER () AS total \
                FROM frames WHERE {stream_column} = ? AND frame_no <= ? \
                  AND raw IS NOT NULL AND octet_length(raw) > 0 \
            ) \
             SELECT raw, ts_epoch_ns, encap_type FROM ranked \
             WHERE rn <= {HEAD_FRAMES} OR rn > total - {TAIL_FRAMES} \
             ORDER BY rn"
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([stream_id, frame_no])?;
        let mut frames = Vec::new();
        while let Some(row) = rows.next()? {
            let Some(raw) = row.get::<_, Option<Vec<u8>>>(0)? else {
                continue;
            };
            let ts_epoch_ns: i64 = row.get(1).unwrap_or(0);
            let encap_type = row
                .get::<_, Option<i32>>(2)?
                .unwrap_or(1)
                .max(0) as u16;
            frames.push((raw, ts_epoch_ns, encap_type));
        }
        Ok(frames)
    }

    pub fn follow_stream(&self, protocol: StreamProtocol, stream_id: i64) -> Result<FollowStream> {
        let stream_column = match protocol {
            StreamProtocol::Tcp => "tcp_stream",
            StreamProtocol::Udp => "udp_stream",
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
                    raw, tcp_seq, encap_type \
             FROM frames WHERE {stream_column} = ? AND raw IS NOT NULL \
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
                row.get::<_, Option<i32>>(5).unwrap_or(None).unwrap_or(1) as u16,
            ))
        })?;

        let mut client_segments = Vec::new();
        let mut server_segments = Vec::new();
        for row in rows {
            let (frame_no, src, dst, raw, seq, encap_type) = row?;
            let Some(data) = extract_payload(encap_type, &raw, protocol) else {
                continue;
            };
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
        let raw: Option<Vec<u8>> = connection
            .query_row(
                "SELECT raw FROM frames WHERE frame_no = ?",
                [frame_no],
                |row| row.get(0),
            )
            .ok();
        let Some(raw) = raw else {
            return Err(anyhow!("frame {frame_no} not found"));
        };
        Ok(sharkql_api::FrameDetail {
            frame_no,
            layers: Vec::new(),
            raw,
        })
    }
}

fn row_values(row: &FrameRow) -> Vec<Value> {
    vec![
        Value::BigInt(row.frame_no),
        Value::BigInt(row.ts_epoch_ns),
        Value::BigInt(row.ts_rel_ns),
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
        text_or_null(&row.http_method),
        text_or_null(&row.http_host),
        text_or_null(&row.http_uri),
        row.http_status.map(Value::USmallInt).unwrap_or(Value::Null),
        text_or_null(&row.dns_qname),
        row.dns_qtype.map(Value::USmallInt).unwrap_or(Value::Null),
        text_or_null(&row.tls_sni),
        text_or_null(&row.info),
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

fn extract_payload(
    encap_type: u16,
    raw: &[u8],
    protocol: StreamProtocol,
) -> Option<Vec<u8>> {
    let (ip_offset, ip_version) = match encap_type {
        1 => {
            if raw.len() < 14 {
                return None;
            }
            let mut offset = 14usize;
            let mut ethertype = u16::from_be_bytes([raw[12], raw[13]]);
            while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
                if raw.len() < offset + 4 {
                    return None;
                }
                ethertype = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
                offset += 4;
            }
            let version = match ethertype {
                0x0800 => 4,
                0x86DD => 6,
                _ => return None,
            };
            (offset, version)
        }
        113 => {
            if raw.len() < 16 {
                return None;
            }
            let ethertype = u16::from_be_bytes([raw[14], raw[15]]);
            let version = match ethertype {
                0x0800 => 4,
                0x86DD => 6,
                _ => return None,
            };
            (16, version)
        }
        0 | 108 => {
            if raw.len() < 4 {
                return None;
            }
            let family = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let version = if family == 2 {
                4
            } else if matches!(family, 10 | 24 | 28 | 30) {
                6
            } else {
                return None;
            };
            (4, version)
        }
        101 | 12 => {
            let version = raw.first()? >> 4;
            if version != 4 && version != 6 {
                return None;
            }
            (0, version)
        }
        _ => {
            let version = raw.first()? >> 4;
            if version != 4 && version != 6 {
                return None;
            }
            (0, version)
        }
    };
    let ip = raw.get(ip_offset..)?;
    let expected_proto = match protocol {
        StreamProtocol::Tcp => 6u8,
        StreamProtocol::Udp => 17u8,
    };
    let (l4, l4_len, proto) = if ip_version == 4 {
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if ihl < 20 || ip.len() < ihl {
            return None;
        }
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let fragment = u16::from_be_bytes([ip[6], ip[7]]);
        if fragment & 0x1FFF != 0 || fragment & 0x2000 != 0 {
            return None;
        }
        let l4_len = total_len.saturating_sub(ihl).min(ip.len() - ihl);
        (ip.get(ihl..)?.get(..l4_len)?, l4_len, ip[9])
    } else {
        if ip.len() < 40 || ip[0] >> 4 != 6 {
            return None;
        }
        let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let l4_len = payload_len.min(ip.len() - 40);
        let mut offset = 40usize;
        let mut next = ip[6];
        let end = offset + l4_len;
        loop {
            match next {
                6 | 17 => break,
                0 | 43 | 60 => {
                    if ip.len() < offset + 2 {
                        return None;
                    }
                    let length = (usize::from(ip[offset + 1]) + 1) * 8;
                    if length == 0 || offset + length > end {
                        return None;
                    }
                    next = ip[offset];
                    offset += length;
                }
                51 => {
                    if ip.len() < offset + 2 {
                        return None;
                    }
                    let length = (usize::from(ip[offset + 1]) + 2) * 4;
                    if length == 0 || offset + length > end {
                        return None;
                    }
                    next = ip[offset];
                    offset += length;
                }
                44 => return None,
                _ => return None,
            }
        }
        let payload = ip.get(offset..end)?;
        (payload, payload.len(), next)
    };
    if proto != expected_proto || l4.len() < l4_len {
        return None;
    }
    match protocol {
        StreamProtocol::Tcp => {
            if l4.len() < 20 {
                return None;
            }
            let header_len = usize::from(l4[12] >> 4) * 4;
            if header_len < 20 || header_len > l4.len() {
                return None;
            }
            Some(l4[header_len..].to_vec())
        }
        StreamProtocol::Udp => {
            if l4.len() < 8 {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            let payload_len = udp_len.saturating_sub(8);
            if payload_len > l4.len() - 8 {
                return None;
            }
            Some(l4[8..8 + payload_len].to_vec())
        }
    }
}

fn sort_sql(sort: Option<PacketSort>, prefix: &str) -> String {
    match sort {
        Some(sort) => {
            let column = match sort.column {
                PacketSortColumn::Frame => format!("{prefix}frame_no"),
                PacketSortColumn::Time => format!("{prefix}ts_epoch_ns"),
                PacketSortColumn::Source => format!("COALESCE({prefix}ip_src_num, 0)"),
                PacketSortColumn::Destination => format!("COALESCE({prefix}ip_dst_num, 0)"),
                PacketSortColumn::Protocol => format!("COALESCE({prefix}top_protocol, '')"),
                PacketSortColumn::Length => format!("{prefix}frame_len"),
            };
            let direction = if sort.descending { "DESC" } else { "ASC" };
            format!("{column} {direction}, {prefix}frame_no ASC")
        }
        None => format!("{prefix}frame_no ASC"),
    }
}

fn write_pcapng_idb(out: &mut impl Write, linktype: u32) -> std::io::Result<()> {
    out.write_all(&1u32.to_le_bytes())?;
    out.write_all(&20u32.to_le_bytes())?;
    out.write_all(&(linktype as u16).to_le_bytes())?;
    out.write_all(&0u16.to_le_bytes())?;
    out.write_all(&262_144u32.to_le_bytes())?;
    out.write_all(&20u32.to_le_bytes())?;
    Ok(())
}

fn write_pcapng_epb(
    out: &mut impl Write,
    interface_id: u32,
    ts_epoch_ns: i64,
    orig_len: u32,
    data: &[u8],
) -> std::io::Result<()> {
    let padded_len = (data.len() + 3) & !3;
    let total_len = 32u32 + padded_len as u32;
    let timestamp_us = (ts_epoch_ns.max(0) as u64) / 1_000;
    out.write_all(&6u32.to_le_bytes())?;
    out.write_all(&total_len.to_le_bytes())?;
    out.write_all(&interface_id.to_le_bytes())?;
    out.write_all(&((timestamp_us >> 32) as u32).to_le_bytes())?;
    out.write_all(&(timestamp_us as u32).to_le_bytes())?;
    out.write_all(&(data.len() as u32).to_le_bytes())?;
    out.write_all(&orig_len.to_le_bytes())?;
    out.write_all(data)?;
    let padding = padded_len - data.len();
    if padding > 0 {
        out.write_all(&[0u8; 3][..padding])?;
    }
    out.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

fn validate_readonly_sql(sql: &str) -> Result<()> {
    let cleaned = strip_sql_literals(sql)?;
    if cleaned.trim().is_empty() {
        return Err(anyhow!("SQL query must not be empty"));
    }
    if cleaned.contains(';') {
        return Err(anyhow!(
            "only one read-only SQL statement is allowed; remove semicolons"
        ));
    }
    let upper = cleaned.to_ascii_uppercase();
    let first = upper.trim_start();
    if !(first.starts_with("SELECT") || first.starts_with("WITH")) {
        return Err(anyhow!(
            "only SELECT or WITH queries are allowed; for example: SELECT frame_no, info FROM frames LIMIT 20"
        ));
    }
    for function in ["READ_CSV", "READ_PARQUET", "READ_JSON", "GLOB", "HTTPFS"] {
        if upper.contains(function) {
            return Err(anyhow!(
                "read-only SQL rejected external file function `{function}`"
            ));
        }
    }
    for keyword in [
        "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "TRUNCATE", "ATTACH",
        "DETACH", "COPY", "EXPORT", "IMPORT", "INSTALL", "LOAD", "PRAGMA", "CALL", "SET",
        "RESET", "VACUUM", "CHECKPOINT", "GRANT", "REVOKE", "MERGE", "EXECUTE", "READ_CSV",
        "READ_PARQUET", "READ_JSON", "GLOB", "HTTPFS",
    ] {
        if contains_sql_word(&upper, keyword) {
            return Err(anyhow!(
                "read-only SQL rejected `{keyword}`; only queries over the `frames` table are allowed"
            ));
        }
    }
    Ok(())
}

fn contains_sql_word(text: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(position) = text[start..].find(word) {
        let index = start + position;
        let before = text[..index].chars().next_back();
        let after = text[index + word.len()..].chars().next();
        let boundary = |character: Option<char>| {
            character
                .map(|character| !character.is_ascii_alphanumeric() && character != '_')
                .unwrap_or(true)
        };
        if boundary(before) && boundary(after) {
            return true;
        }
        start = index + word.len();
    }
    false
}

fn strip_sql_literals(sql: &str) -> Result<String> {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(character) = chars.next() {
        if let Some(active) = quote {
            if character == active {
                if chars.peek() == Some(&active) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                out.push(' ');
            }
            '-' if chars.peek() == Some(&'-') => {
                chars.next();
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
                out.push(' ');
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut previous = '\0';
                for next in chars.by_ref() {
                    if previous == '*' && next == '/' {
                        break;
                    }
                    previous = next;
                }
                out.push(' ');
            }
            _ => out.push(character),
        }
    }
    if quote.is_some() {
        return Err(anyhow!("SQL contains an unterminated string or identifier"));
    }
    Ok(out)
}

fn duck_value_to_json(value: duckdb::types::Value) -> JsonValue {
    use duckdb::types::Value as DuckValue;
    match value {
        DuckValue::Null => JsonValue::Null,
        DuckValue::Boolean(value) => json!(value),
        DuckValue::TinyInt(value) => json!(value),
        DuckValue::SmallInt(value) => json!(value),
        DuckValue::Int(value) => json!(value),
        DuckValue::BigInt(value) => json!(value),
        DuckValue::HugeInt(value) => json!(value.to_string()),
        DuckValue::UHugeInt(value) => json!(value.to_string()),
        DuckValue::UTinyInt(value) => json!(value),
        DuckValue::USmallInt(value) => json!(value),
        DuckValue::UInt(value) => json!(value),
        DuckValue::UBigInt(value) => json!(value),
        DuckValue::Float(value) => json!(value),
        DuckValue::Double(value) => json!(value),
        DuckValue::Decimal(value) => json!(format!("{value:?}")),
        DuckValue::Timestamp(unit, value) => json!(format!("{unit:?}:{value}")),
        DuckValue::Text(value) => json!(value.chars().take(2_000).collect::<String>()),
        DuckValue::Blob(value) => {
            let mut text = String::with_capacity(value.len() * 2);
            for byte in value.iter().take(1_000) {
                text.push_str(&format!("{byte:02x}"));
            }
            if value.len() > 1_000 {
                text.push_str("...");
            }
            json!(text)
        }
        DuckValue::Enum(value) => json!(value),
        DuckValue::List(values) | DuckValue::Array(values) => {
            JsonValue::Array(values.into_iter().map(duck_value_to_json).collect())
        }
        other => json!(format!("{other:?}").chars().take(2_000).collect::<String>()),
    }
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
    fn validates_read_only_sql() {
        assert!(validate_readonly_sql("SELECT frame_no, info FROM frames LIMIT 5").is_ok());
        assert!(validate_readonly_sql("WITH x AS (SELECT * FROM frames) SELECT count(*) FROM x").is_ok());
        assert!(validate_readonly_sql("SELECT info FROM frames WHERE info LIKE '%delete%'").is_ok());
        assert!(validate_readonly_sql("DELETE FROM frames").is_err());
        assert!(validate_readonly_sql("SELECT * FROM frames; DROP TABLE frames").is_err());
        assert!(validate_readonly_sql("SELECT * FROM read_csv_auto('x.csv')").is_err());
        assert!(validate_readonly_sql("PRAGMA database_list").is_err());
    }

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
