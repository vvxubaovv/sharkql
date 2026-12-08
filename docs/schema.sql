-- ============================================================================
-- SharkQL DuckDB schema
-- ============================================================================
-- 每个捕获一个 capture.duckdb；应用级历史/书签/AI 在 catalog.duckdb。
-- 版本：v1（M1）
-- 说明：
--   * 参数化查询由 sharkql-filter 生成，不把用户输入拼进 SQL。
--   * layers 保存 tshark EK 的完整 layers JSON；核心字段另存强类型列。
--   * pcap_offset/pcap_caplen 指向源 pcap/pcapng，字节视图与 PDML 按需读取。
--   * raw 由 `tshark -T ek -x` 的 frame_raw 写入，用于字节视图与 frame contains。
-- ============================================================================


-- ############################################################################
-- # capture.duckdb
-- ############################################################################

CREATE TABLE IF NOT EXISTS meta (
    key    VARCHAR PRIMARY KEY,
    value  VARCHAR NOT NULL
);

-- 版本写在 meta.schema_version（DuckDB 没有 SQLite 的 PRAGMA user_version）。
-- 首次创建后由 store 插件写入：('schema_version','1')。

-- 典型 meta：
--   schema_version        1
--   capture_id            01J...
--   source_path           F:\captures\demo.pcapng
--   source_size           123456789
--   source_mtime          1767225600
--   source_format         pcapng
--   tshark_version        4.6.6
--   import_mode           full | portable | compact
--   import_complete       true | false
--   last_frame            1000000
--   frame_count           1000000
--   first_ts_ns           1700000000000000000
--   last_ts_ns            1700000001000000000
--   decode_rules_version  3
--   created_at            2026-12-01T00:00:00Z

CREATE TABLE IF NOT EXISTS frames (
    frame_no            BIGINT       NOT NULL,
    ts_epoch_ns         BIGINT       NOT NULL,
    ts_rel_ns           BIGINT,
    ts_delta_ns         BIGINT,

    cap_len             INTEGER      NOT NULL,
    frame_len           INTEGER      NOT NULL,
    interface_id        INTEGER,

    protocols           VARCHAR[]    NOT NULL,
    top_protocol        VARCHAR      NOT NULL,

    eth_src             VARCHAR,
    eth_dst             VARCHAR,
    eth_type            USMALLINT,

    ip_version          UTINYINT,
    ip_src              VARCHAR,
    ip_dst              VARCHAR,
    ip_src_num          UHUGEINT,
    ip_dst_num          UHUGEINT,
    ip_proto            UTINYINT,
    ip_ttl              UTINYINT,

    src_port            USMALLINT,
    dst_port            USMALLINT,

    tcp_stream          BIGINT,
    udp_stream          BIGINT,
    tcp_flags           UTINYINT,
    tcp_len             INTEGER,
    tcp_seq_raw         BIGINT,
    tcp_ack_raw         BIGINT,
    tcp_nxtseq          BIGINT,
    tcp_analysis_flags  UTINYINT,
    tcp_payload         BLOB,           -- EK tcp.payload，用于 Follow TCP Stream
    udp_payload         BLOB,           -- EK udp.payload，用于 Follow UDP Stream

    http_method         VARCHAR,
    http_host           VARCHAR,
    http_uri            VARCHAR,
    http_status         USMALLINT,

    dns_qname           VARCHAR,
    dns_qtype           USMALLINT,
    dns_rcode           UTINYINT,

    tls_sni             VARCHAR,
    tls_version         VARCHAR,

    arp_opcode          USMALLINT,
    icmp_type           UTINYINT,
    icmp_code           UTINYINT,

    expert_level        UTINYINT,       -- 0 none / 1 chat / 2 note / 3 warn / 4 error
    info                VARCHAR,

    layers              VARCHAR,        -- 完整 EK layers JSON 文本；M2 可切换 DuckDB JSON 类型
    raw                 BLOB,           -- tshark -T ek -x 提供的原始帧字节（字节视图 / frame contains）
    tcp_retransmission          BOOLEAN,
    tcp_fast_retransmission     BOOLEAN,
    tcp_spurious_retransmission BOOLEAN,
    tcp_out_of_order            BOOLEAN,
    pcap_offset         BIGINT,
    pcap_caplen         INTEGER,

    PRIMARY KEY (frame_no)
);

-- 导入完成后创建；实时捕获可在停止/空闲时创建。
CREATE INDEX IF NOT EXISTS idx_frames_ip_src_num ON frames(ip_src_num);
CREATE INDEX IF NOT EXISTS idx_frames_ip_dst_num ON frames(ip_dst_num);
CREATE INDEX IF NOT EXISTS idx_frames_tcp_stream ON frames(tcp_stream);
CREATE INDEX IF NOT EXISTS idx_frames_udp_stream ON frames(udp_stream);
CREATE INDEX IF NOT EXISTS idx_frames_ts ON frames(ts_epoch_ns);
CREATE INDEX IF NOT EXISTS idx_frames_src_port ON frames(src_port);
CREATE INDEX IF NOT EXISTS idx_frames_dst_port ON frames(dst_port);
CREATE INDEX IF NOT EXISTS idx_frames_tcp_seq ON frames(tcp_stream, tcp_seq_raw);

-- Decode As 规则；scope = all | range | frame。
CREATE TABLE IF NOT EXISTS decode_rules (
    id           INTEGER PRIMARY KEY,
    selector     VARCHAR   NOT NULL,    -- tcp.port | udp.port | ip.proto | ethertype
    value        VARCHAR   NOT NULL,    -- 80 | 8080-8090 | 6 | 0x0806
    protocol     VARCHAR   NOT NULL,    -- http | dns | ...
    scope        VARCHAR   NOT NULL,    -- all | range | frame
    frame_start  BIGINT,
    frame_end    BIGINT,
    created_at   TIMESTAMP DEFAULT current_timestamp
);

-- 用户标记/备注；颜色可选。
CREATE TABLE IF NOT EXISTS marks (
    frame_no   BIGINT PRIMARY KEY,
    note       VARCHAR,
    color      VARCHAR,
    created_at TIMESTAMP DEFAULT current_timestamp
);

-- 常用视图：AI / SQL 工具 / 内部查询都优先用它，减少列名耦合。
CREATE VIEW IF NOT EXISTS v_packets AS
SELECT
    frame_no,
    ts_epoch_ns,
    ts_rel_ns,
    frame_len,
    cap_len,
    top_protocol,
    protocols,
    ip_version,
    ip_src,
    ip_dst,
    src_port,
    dst_port,
    tcp_stream,
    udp_stream,
    tcp_flags,
    http_method,
    http_host,
    http_uri,
    http_status,
    dns_qname,
    dns_qtype,
    dns_rcode,
    tls_sni,
    expert_level,
    info
FROM frames;

-- 会话视图：TCP/UDP 各一条流；端点按首帧方向取。
CREATE VIEW IF NOT EXISTS v_conversations AS
SELECT
    'tcp' AS proto,
    tcp_stream AS stream,
    first_ts,
    last_ts,
    packets,
    bytes,
    endpoint_a,
    endpoint_b
FROM (
    SELECT
        tcp_stream,
        min(ts_epoch_ns) AS first_ts,
        max(ts_epoch_ns) AS last_ts,
        count(*) AS packets,
        sum(frame_len) AS bytes,
        arg_min(ip_src || ':' || CAST(src_port AS VARCHAR), ts_epoch_ns) AS endpoint_a,
        arg_min(ip_dst || ':' || CAST(dst_port AS VARCHAR), ts_epoch_ns) AS endpoint_b
    FROM frames
    WHERE tcp_stream IS NOT NULL
    GROUP BY tcp_stream
)
UNION ALL
SELECT
    'udp' AS proto,
    udp_stream AS stream,
    first_ts,
    last_ts,
    packets,
    bytes,
    endpoint_a,
    endpoint_b
FROM (
    SELECT
        udp_stream,
        min(ts_epoch_ns) AS first_ts,
        max(ts_epoch_ns) AS last_ts,
        count(*) AS packets,
        sum(frame_len) AS bytes,
        arg_min(ip_src || ':' || CAST(src_port AS VARCHAR), ts_epoch_ns) AS endpoint_a,
        arg_min(ip_dst || ':' || CAST(dst_port AS VARCHAR), ts_epoch_ns) AS endpoint_b
    FROM frames
    WHERE udp_stream IS NOT NULL
    GROUP BY udp_stream
);

-- 协议分布视图（unnest 数组）。
CREATE VIEW IF NOT EXISTS v_protocols AS
SELECT protocol, count(*) AS packets, sum(frame_len) AS bytes
FROM (
    SELECT unnest(protocols) AS protocol, frame_len
    FROM frames
)
GROUP BY protocol;

-- 查询辅助：最近 N 帧（实时 tail）。
CREATE VIEW IF NOT EXISTS v_recent_frames AS
SELECT * FROM frames ORDER BY frame_no DESC LIMIT 1000;


-- ############################################################################
-- # catalog.duckdb
-- ############################################################################

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TIMESTAMP DEFAULT current_timestamp
);

CREATE TABLE IF NOT EXISTS recent_captures (
    id            VARCHAR PRIMARY KEY,
    path          VARCHAR NOT NULL,
    name          VARCHAR NOT NULL,
    opened_at     TIMESTAMP NOT NULL,
    last_frame    BIGINT DEFAULT 0,
    packet_count  BIGINT DEFAULT 0,
    size_bytes    BIGINT DEFAULT 0,
    mode          VARCHAR NOT NULL,      -- file | live
    source_format VARCHAR,               -- pcap | pcapng
    missing       BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS saved_filters (
    id           VARCHAR PRIMARY KEY,
    name         VARCHAR NOT NULL,
    expression   VARCHAR NOT NULL,
    color        VARCHAR,
    created_at   TIMESTAMP DEFAULT current_timestamp,
    last_used_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ai_threads (
    id         VARCHAR PRIMARY KEY,
    title      VARCHAR NOT NULL,
    provider   VARCHAR,
    model      VARCHAR,
    created_at TIMESTAMP DEFAULT current_timestamp,
    updated_at TIMESTAMP DEFAULT current_timestamp
);

CREATE TABLE IF NOT EXISTS ai_messages (
    thread_id  VARCHAR NOT NULL,
    seq        BIGINT NOT NULL,
    role       VARCHAR NOT NULL,         -- system | user | assistant | tool
    content    JSON NOT NULL,
    created_at TIMESTAMP DEFAULT current_timestamp,
    PRIMARY KEY (thread_id, seq)
);

CREATE TABLE IF NOT EXISTS window_state (
    key   VARCHAR PRIMARY KEY,
    value JSON NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_state (
    plugin_id  VARCHAR PRIMARY KEY,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    config     JSON,
    updated_at TIMESTAMP DEFAULT current_timestamp
);

CREATE TABLE IF NOT EXISTS mcp_audit (
    id         VARCHAR PRIMARY KEY,
    ts         TIMESTAMP DEFAULT current_timestamp,
    source     VARCHAR NOT NULL,         -- external | assistant | ui
    tool       VARCHAR NOT NULL,
    args       JSON,
    ok         BOOLEAN NOT NULL,
    elapsed_ms INTEGER,
    error      VARCHAR
);

-- ============================================================================
-- 迁移约定
-- ============================================================================
-- 1. capture 库用 meta.schema_version；catalog 库用 schema_migrations。
-- 2. 迁移脚本按版本顺序执行，单事务；失败回滚并保留 .bak。
-- 3. 新列尽量 NULL 默认，避免长时间重写；旧捕获按需升级。
-- 4. 不删除旧列；用视图/代码兼容。
-- 5. 每次 schema 变更同步更新本文件与 docs/DESIGN.md。
