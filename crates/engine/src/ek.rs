//! Convert `tshark -T ek` layer JSON into the flat row stored in DuckDB.

use std::net::IpAddr;

use chrono::DateTime;
use serde_json::Value;
use sharkql_api::FrameRow;

fn field<'a>(layers: &'a Value, layer: &str, key: &str) -> Option<&'a Value> {
    layers.get(layer)?.get(key)
}

fn text(layers: &Value, layer: &str, key: &str) -> Option<String> {
    match field(layers, layer, key)? {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Array(values) => values.first().and_then(|value| match value {
            Value::String(value) => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        }),
        _ => None,
    }
}

fn find_text(layers: &Value, layer: &str, needle: &str) -> Option<String> {
    let object = layers.get(layer)?.as_object()?;
    for (key, _value) in object {
        if key.contains(needle) {
            if let Some(text) = text(layers, layer, key) {
                return Some(text);
            }
        }
    }
    None
}

fn integer(layers: &Value, layer: &str, key: &str) -> Option<i64> {
    text(layers, layer, key)?.parse().ok()
}

/// EK `*_raw` sequence fields are hex strings such as `000003e9`.
fn hex_integer(layers: &Value, layer: &str, key: &str) -> Option<i64> {
    let value = text(layers, layer, key)?;
    i64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
}

fn unsigned(layers: &Value, layer: &str, key: &str) -> Option<u16> {
    integer(layers, layer, key)?.try_into().ok()
}

fn float(layers: &Value, layer: &str, key: &str) -> Option<f64> {
    text(layers, layer, key)?.parse().ok()
}

fn parse_hex_bytes(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    if value.contains(':') {
        value
            .split(':')
            .map(|part| u8::from_str_radix(part, 16).ok())
            .collect()
    } else {
        if value.len() % 2 != 0 {
            return None;
        }
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
            .collect()
    }
}

pub(crate) fn parse_ip(value: &str) -> Option<(IpAddr, u128)> {
    let ip: IpAddr = value.parse().ok()?;
    let number = match ip {
        IpAddr::V4(ip) => u32::from(ip) as u128,
        IpAddr::V6(ip) => u128::from(ip),
    };
    Some((ip, number))
}

fn flags_text(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & 0x01 != 0 {
        parts.push("FIN");
    }
    if flags & 0x02 != 0 {
        parts.push("SYN");
    }
    if flags & 0x04 != 0 {
        parts.push("RST");
    }
    if flags & 0x08 != 0 {
        parts.push("PSH");
    }
    if flags & 0x10 != 0 {
        parts.push("ACK");
    }
    if flags & 0x20 != 0 {
        parts.push("URG");
    }
    parts.join(", ")
}

fn dns_type_name(value: Option<u16>) -> &'static str {
    match value {
        Some(1) => "A",
        Some(2) => "NS",
        Some(5) => "CNAME",
        Some(6) => "SOA",
        Some(12) => "PTR",
        Some(15) => "MX",
        Some(16) => "TXT",
        Some(28) => "AAAA",
        Some(33) => "SRV",
        Some(65) => "HTTPS",
        _ => "TYPE",
    }
}

pub(crate) fn make_info(
    top_protocol: &str,
    http_method: &str,
    http_uri: &str,
    http_status: Option<u16>,
    dns_qname: &str,
    dns_qtype: Option<u16>,
    tls_sni: &str,
    tcp_flags: Option<u8>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    tcp_seq: Option<i64>,
    tcp_ack: Option<i64>,
    tcp_len: Option<i32>,
    tcp_retransmission: bool,
    tcp_fast_retransmission: bool,
    tcp_spurious_retransmission: bool,
    tcp_out_of_order: bool,
    tcp_keep_alive: bool,
) -> String {
    if !http_method.is_empty() {
        return format!("{http_method} {http_uri}");
    }
    if let Some(status) = http_status {
        return format!("HTTP {status}");
    }
    if !dns_qname.is_empty() {
        return format!("Standard query {} {}", dns_type_name(dns_qtype), dns_qname);
    }
    if !tls_sni.is_empty() {
        return format!("Client Hello (SNI={tls_sni})");
    }
    if top_protocol == "tcp" {
        let flags = tcp_flags.map(flags_text).unwrap_or_default();
        let prefix = if tcp_spurious_retransmission {
            "[TCP Spurious Retransmission] "
        } else if tcp_fast_retransmission {
            "[TCP Fast Retransmission] "
        } else if tcp_retransmission {
            "[TCP Retransmission] "
        } else if tcp_out_of_order {
            "[TCP Out-Of-Order] "
        } else if tcp_keep_alive {
            "[TCP Keep-Alive] "
        } else {
            ""
        };
        return format!(
            "{prefix}{} -> {} [{}] Seq={} Ack={} Len={}",
            src_port.unwrap_or(0),
            dst_port.unwrap_or(0),
            flags,
            tcp_seq.unwrap_or(0),
            tcp_ack.unwrap_or(0),
            tcp_len.unwrap_or(0)
        );
    }
    if top_protocol == "udp" {
        return format!(
            "{} -> {} Len={}",
            src_port.unwrap_or(0),
            dst_port.unwrap_or(0),
            tcp_len.unwrap_or(0)
        );
    }
    top_protocol.to_ascii_uppercase()
}

#[derive(Default)]
struct TcpExpertFlags {
    retransmission: bool,
    fast_retransmission: bool,
    spurious_retransmission: bool,
    out_of_order: bool,
    keep_alive: bool,
}

impl TcpExpertFlags {
    fn from_layers(layers: &Value) -> Self {
        let mut flags = Self::default();
        if let Some(expert) = layers.get("tcp").and_then(|tcp| tcp.get("_ws_expert")) {
            flags.inspect(expert);
        }
        flags
    }

    fn inspect(&mut self, value: &Value) {
        match value {
            Value::String(message) => self.apply(message),
            Value::Array(values) => {
                for value in values {
                    self.inspect(value);
                }
            }
            Value::Object(values) => {
                for value in values.values() {
                    self.inspect(value);
                }
            }
            _ => {}
        }
    }

    fn apply(&mut self, message: &str) {
        let message = message.to_ascii_lowercase();
        self.retransmission |= message.contains("retransmission");
        self.fast_retransmission |= message.contains("fast retransmission");
        self.spurious_retransmission |= message.contains("spurious retransmission");
        self.out_of_order |= message.contains("out of order") || message.contains("out-of-order");
        self.keep_alive |= message.contains("keep-alive") || message.contains("keep alive");
    }
}

/// Parse the `layers` object of one EK packet.
///
/// `fallback_frame_no` is used when tshark omits `frame.number`.
pub fn parse_layers(layers: &Value, fallback_frame_no: i64) -> Option<FrameRow> {
    let frame_no = integer(layers, "frame", "frame_frame_number").unwrap_or(fallback_frame_no);

    let ts_epoch_ns = text(layers, "frame", "frame_frame_time_epoch")
        .and_then(|value| DateTime::parse_from_rfc3339(&value).ok())
        .and_then(|value| value.timestamp_nanos_opt())
        .unwrap_or(0);
    let ts_rel_ns = float(layers, "frame", "frame_frame_time_relative")
        .map(|value| (value * 1_000_000_000.0).max(0.0) as i64)
        .unwrap_or(0);

    let frame_len = integer(layers, "frame", "frame_frame_len").unwrap_or(0) as i32;
    let cap_len = integer(layers, "frame", "frame_frame_cap_len").unwrap_or(0) as i32;
    let encap_type = integer(layers, "frame", "frame_frame_encap_type").unwrap_or(1) as u16;
    let protocol_string = text(layers, "frame", "frame_frame_protocols").unwrap_or_default();
    let protocols: Vec<&str> = protocol_string
        .split(':')
        .filter(|part| !part.is_empty() && *part != "ethertype")
        .collect();
    let top_protocol = protocols.last().copied().unwrap_or("data").to_string();
    let protocols_sentinel = if protocol_string.is_empty() {
        ":".to_string()
    } else {
        format!(":{}:", protocol_string.replace(':', ":"))
    };

    let eth_src = text(layers, "eth", "eth_eth_src").unwrap_or_default();
    let eth_dst = text(layers, "eth", "eth_eth_dst").unwrap_or_default();

    let mut ip_src = text(layers, "ip", "ip_ip_src").unwrap_or_default();
    let mut ip_dst = text(layers, "ip", "ip_ip_dst").unwrap_or_default();
    let mut ip_proto = unsigned(layers, "ip", "ip_ip_proto").map(|value| value as u8);
    if ip_src.is_empty() {
        ip_src = text(layers, "ipv6", "ipv6_ipv6_src").unwrap_or_default();
        ip_dst = text(layers, "ipv6", "ipv6_ipv6_dst").unwrap_or_default();
        ip_proto = unsigned(layers, "ipv6", "ipv6_ipv6_nxt").map(|value| value as u8);
    }

    let ip_src_num = parse_ip(&ip_src).map(|(_, number)| number);
    let ip_dst_num = parse_ip(&ip_dst).map(|(_, number)| number);

    let tcp_src_port = unsigned(layers, "tcp", "tcp_tcp_srcport");
    let tcp_dst_port = unsigned(layers, "tcp", "tcp_tcp_dstport");
    let udp_src_port = unsigned(layers, "udp", "udp_udp_srcport");
    let udp_dst_port = unsigned(layers, "udp", "udp_udp_dstport");
    let src_port = tcp_src_port.or(udp_src_port);
    let dst_port = tcp_dst_port.or(udp_dst_port);

    let tcp_stream = integer(layers, "tcp", "tcp_tcp_stream");
    let udp_stream = integer(layers, "udp", "udp_udp_stream");
    // EK emits `tcp.flags` as a decimal string (e.g. SYN+ACK = "18", PSH+ACK = "24").
    let tcp_flags = text(layers, "tcp", "tcp_tcp_flags").and_then(|value| value.parse::<u8>().ok());
    let tcp_len = integer(layers, "tcp", "tcp_tcp_len").map(|value| value as i32);
    let tcp_seq = hex_integer(layers, "tcp", "tcp_tcp_seq_raw");
    let tcp_ack = hex_integer(layers, "tcp", "tcp_tcp_ack_raw");
    let tcp_window = integer(layers, "tcp", "tcp_tcp_window_size");
    // `tshark -T ek` does not expose tcp.analysis.* booleans directly; it
    // attaches expert messages to the TCP layer. Read only those messages
    // instead of serializing and lowercasing every layer of the packet.
    let expert = TcpExpertFlags::from_layers(layers);
    let tcp_retransmission = expert.retransmission;
    let tcp_fast_retransmission = expert.fast_retransmission;
    let tcp_spurious_retransmission = expert.spurious_retransmission;
    let tcp_out_of_order = expert.out_of_order;
    let tcp_keep_alive = expert.keep_alive;
    let tcp_payload = text(layers, "tcp", "tcp_tcp_payload_raw")
        .or_else(|| text(layers, "tcp", "tcp_tcp_payload"))
        .and_then(|value| parse_hex_bytes(&value))
        .unwrap_or_default();
    let udp_payload = text(layers, "udp", "udp_udp_payload_raw")
        .or_else(|| text(layers, "udp", "udp_udp_payload"))
        .and_then(|value| parse_hex_bytes(&value))
        .unwrap_or_default();

    let http_method = text(layers, "http", "http_http_request_method").unwrap_or_default();
    let http_host = text(layers, "http", "http_http_host").unwrap_or_default();
    let http_uri = text(layers, "http", "http_http_request_uri").unwrap_or_default();
    let http_status = unsigned(layers, "http", "http_http_response_code");

    let dns_qname = text(layers, "dns", "dns_dns_qry_name").unwrap_or_default();
    let dns_qtype = unsigned(layers, "dns", "dns_dns_qry_type");
    let tls_sni = find_text(layers, "tls", "server_name")
        .or_else(|| find_text(layers, "tls", "sni"))
        .unwrap_or_default();

    let src = if !ip_src.is_empty() {
        ip_src.clone()
    } else {
        eth_src.clone()
    };
    let dst = if !ip_dst.is_empty() {
        ip_dst.clone()
    } else {
        eth_dst.clone()
    };

    // `tshark -T ek -x` emits the full frame as a colon-separated hex string.
    // It is stored separately so the byte view and `frame contains` do not need
    // to re-read the source pcap.
    let raw = layers
        .get("frame_raw")
        .and_then(Value::as_str)
        .and_then(parse_hex_bytes)
        .unwrap_or_default();

    let info = make_info(
        &top_protocol,
        &http_method,
        &http_uri,
        http_status,
        &dns_qname,
        dns_qtype,
        &tls_sni,
        tcp_flags,
        src_port,
        dst_port,
        tcp_seq,
        tcp_ack,
        tcp_len,
        tcp_retransmission,
        tcp_fast_retransmission,
        tcp_spurious_retransmission,
        tcp_out_of_order,
        tcp_keep_alive,
    );

    Some(FrameRow {
        frame_no,
        ts_epoch_ns,
        ts_rel_ns,
        frame_len,
        cap_len,
        encap_type,
        protocols: protocols_sentinel,
        top_protocol,
        src,
        dst,
        src_port,
        dst_port,
        info,
        eth_src,
        eth_dst,
        ip_src,
        ip_dst,
        ip_src_num,
        ip_dst_num,
        ip_proto,
        tcp_stream,
        udp_stream,
        tcp_flags,
        tcp_len,
        tcp_retransmission,
        tcp_fast_retransmission,
        tcp_spurious_retransmission,
        tcp_out_of_order,
        tcp_seq,
        tcp_ack,
        tcp_window,
        tcp_payload,
        udp_payload,
        http_method,
        http_host,
        http_uri,
        http_status,
        dns_qname,
        dns_qtype,
        tls_sni,
        // Full packet trees are loaded on demand for the selected frame.
        // Storing them for every frame duplicated stream reassembly data
        // (HTTP bodies, MIME multipart, TCP segments) tens of times.
        layers: String::new(),
        raw,
    })
}

/// Build a display tree from an EK `layers` object.
pub fn detail_from_layers(frame_no: i64, layers: &Value) -> sharkql_api::FrameDetail {
    let mut order = Vec::<String>::new();
    let push_layer = |order: &mut Vec<String>, name: &str| {
        if layers.get(name).is_some_and(Value::is_object)
            && !order.iter().any(|existing| existing == name)
        {
            order.push(name.to_string());
        }
    };

    // EK emits protocol layers as an unordered JSON object. Use the wire
    // order tshark recorded in frame.protocols so protocol trees such as
    // ETH / IP / TCP / MySQL stay in their natural order. The fallback list
    // below keeps the familiar ordering when frame.protocols is unavailable.
    push_layer(&mut order, "frame");
    if let Some(protocols) = layers
        .get("frame")
        .and_then(|frame| frame.get("frame_frame_protocols"))
        .and_then(Value::as_str)
    {
        for protocol in protocols.split(':') {
            if protocol.is_empty() || protocol == "ethertype" || protocol == "frame" {
                continue;
            }
            if layers.get(protocol).is_some_and(Value::is_object) {
                push_layer(&mut order, protocol);
                continue;
            }
            let normalized = protocol.replace('-', "_").replace('.', "_");
            let matched = layers.as_object().and_then(|object| {
                object.iter().find_map(|(key, value)| {
                    (value.is_object()
                        && !key.ends_with("_raw")
                        && key.replace('-', "_").replace('.', "_") == normalized)
                        .then(|| key.clone())
                })
            });
            if let Some(key) = matched {
                push_layer(&mut order, &key);
            }
        }
    }
    for name in [
        "frame", "eth", "null", "ip", "ipv6", "tcp", "udp", "http", "dns", "tls", "mysql",
        "arp", "icmp",
    ] {
        push_layer(&mut order, name);
    }
    let mut remaining: Vec<&String> = layers
        .as_object()
        .map(|object| {
            object
                .keys()
                .filter(|key| !key.ends_with("_raw") && !order.contains(key))
                .collect()
        })
        .unwrap_or_default();
    remaining.sort();
    for key in remaining {
        push_layer(&mut order, key);
    }
    let mut result = Vec::new();

    for layer_name in order {
        let Some(object) = layers.get(&layer_name).and_then(Value::as_object) else {
            continue;
        };
        let mut fields = Vec::new();
        for (key, value) in object {
            if key == "text" || key == "_ws_expert" || key.ends_with("_raw") {
                continue;
            }
            let name = normalize_field(&layer_name, key);
            let label = field_label(&name);
            let value = render_value(value);
            if value.is_empty() {
                continue;
            }
            fields.push(sharkql_api::DetailField {
                name: name.clone(),
                label,
                value,
            });
        }
        if !fields.is_empty() {
            result.push(sharkql_api::DetailLayer {
                name: layer_name,
                fields,
            });
        }
    }

    sharkql_api::FrameDetail {
        frame_no,
        layers: result,
        raw: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn composes_tcp_expert_info() {
        let layers = json!({
            "frame": {"frame_frame_number": "7", "frame_frame_protocols": "eth:ip:tcp"},
            "tcp": {
                "tcp_tcp_srcport": "9200",
                "tcp_tcp_dstport": "9441",
                "_ws_expert": {"_ws_expert__ws_expert_message": "This frame is a (suspected) retransmission"}
            }
        });
        let row = parse_layers(&layers, 7).unwrap();
        assert!(row.info.starts_with("[TCP Retransmission] 9200 -> 9441"), "{}", row.info);
    }

    #[test]
    fn derives_tcp_analysis_flags_from_expert_messages() {
        let rows = [
            ("This frame is a (suspected) retransmission", true, false, false),
            ("This frame is a (suspected) fast retransmission", true, true, false),
            ("This frame is a (suspected) spurious retransmission", true, false, true),
            ("This frame is out of order", false, false, false),
        ];
        for (message, retransmission, fast, spurious) in rows {
            let layers = json!({
                "tcp": {"_ws_expert": {"_ws_expert__ws_expert_message": message}}
            });
            let row = parse_layers(&layers, 7).unwrap();
            assert_eq!(row.tcp_retransmission, retransmission, "{message}");
            assert_eq!(row.tcp_fast_retransmission, fast, "{message}");
            assert_eq!(row.tcp_spurious_retransmission, spurious, "{message}");
            assert_eq!(
                row.tcp_out_of_order,
                message.contains("out of order"),
                "{message}"
            );
        }
    }

    #[test]
    fn derives_tcp_flags_from_expert_message_arrays() {
        let layers = json!({
            "tcp": {
                "_ws_expert": [
                    {"_ws_expert__ws_expert_message": "Duplicate ACK (#1)"},
                    {"_ws_expert__ws_expert_message": "This frame is a (suspected) fast retransmission"}
                ]
            }
        });
        let row = parse_layers(&layers, 7).unwrap();
        assert!(row.tcp_retransmission);
        assert!(row.tcp_fast_retransmission);
        assert!(!row.tcp_spurious_retransmission);
    }

    #[test]
    fn detail_tree_includes_mysql_fields_and_follows_wire_order() {
        let layers = json!({
            "frame": {
                "frame_frame_number": "4",
                "frame_frame_protocols": "eth:ethertype:ip:tcp:mysql"
            },
            "eth": {"eth_eth_src": "66:77:88:99:aa:bb"},
            "ip": {"ip_ip_src": "192.168.1.10"},
            "tcp": {
                "tcp_tcp_srcport": "3306",
                "tcp_tcp_srcport_raw": "0cea"
            },
            "mysql": {
                "mysql_mysql_packet_number": "0",
                "mysql_mysql_packet_number_raw": "00",
                "mysql_mysql_command": "3",
                "mysql_mysql_query": "SET NAMES utf8mb4"
            }
        });

        let detail = detail_from_layers(4, &layers);
        let names: Vec<&str> = detail.layers.iter().map(|layer| layer.name.as_str()).collect();
        assert_eq!(names, ["frame", "eth", "ip", "tcp", "mysql"]);
        let mysql = detail
            .layers
            .iter()
            .find(|layer| layer.name == "mysql")
            .expect("MySQL protocol layer");
        let query = mysql
            .fields
            .iter()
            .find(|field| field.name == "mysql.query")
            .expect("decoded MySQL query field");
        assert_eq!(query.label, "Query");
        assert_eq!(query.value, "SET NAMES utf8mb4");
        assert!(mysql
            .fields
            .iter()
            .all(|field| !field.name.ends_with(".raw")));
    }

    #[test]
    fn detail_tree_keeps_unknown_protocol_layers() {
        let layers = json!({
            "frame": {"frame_frame_protocols": "eth:ethertype:ip:tcp:redis"},
            "ip": {"ip_ip_src": "192.168.1.10"},
            "redis": {"redis_redis_command": "GET key"}
        });
        let detail = detail_from_layers(8, &layers);
        let names: Vec<&str> = detail.layers.iter().map(|layer| layer.name.as_str()).collect();
        assert_eq!(names, ["frame", "ip", "redis"]);
        assert_eq!(detail.layers[2].fields[0].name, "redis.command");
        assert_eq!(detail.layers[2].fields[0].value, "GET key");
    }

    #[test]
    fn detail_tree_is_protocol_agnostic() {
        let cases = [
            (
                "eth:ethertype:ip:udp:nbns",
                "nbns",
                json!({"nbns_nbns_name": "HOST<00>"}),
                "nbns.name",
                "HOST<00>",
            ),
            (
                "eth:ethertype:arp",
                "arp",
                json!({"arp_arp_opcode": "2"}),
                "arp.opcode",
                "2",
            ),
            (
                "eth:ethertype:ip:tcp:tls",
                "tls",
                json!({"tls_tls_record_length": "34"}),
                "tls.record.length",
                "34",
            ),
            (
                "eth:ethertype:ip:udp:ssdp",
                "ssdp",
                json!({"ssdp_ssdp_location": "http://192.168.1.1/desc.xml"}),
                "ssdp.location",
                "http://192.168.1.1/desc.xml",
            ),
            (
                "eth:ethertype:ip:udp:mdns",
                "mdns",
                json!({"mdns_mdns_name": "printer.local"}),
                "mdns.name",
                "printer.local",
            ),
        ];

        for (protocols, layer, fields, expected_name, expected_value) in cases {
            let layers = json!({
                "frame": {"frame_frame_protocols": protocols},
                (layer): fields,
            });
            let detail = detail_from_layers(1, &layers);
            let names: Vec<&str> = detail.layers.iter().map(|item| item.name.as_str()).collect();
            assert_eq!(names, ["frame", layer], "protocols {protocols}");
            let field = detail
                .layers
                .iter()
                .find(|item| item.name == layer)
                .and_then(|item| {
                    item.fields
                        .iter()
                        .find(|field| field.name == expected_name)
                })
                .unwrap_or_else(|| panic!("missing {expected_name} in {protocols}"));
            assert_eq!(field.value, expected_value);
        }
    }
}

fn normalize_field(layer: &str, key: &str) -> String {
    let prefix = format!("{layer}_{layer}_");
    let bare = key.strip_prefix(&prefix).unwrap_or(key);
    let bare = bare.strip_prefix(&format!("{layer}_")).unwrap_or(bare);
    format!("{layer}.{}", bare.replace('_', "."))
}

fn render_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Array(values) => values
            .iter()
            .map(render_value)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => String::new(),
        Value::Null => String::new(),
    }
}

fn field_label(name: &str) -> String {
    match name {
        "ip.src" => "Source Address".into(),
        "ip.dst" => "Destination Address".into(),
        "ip.proto" => "Protocol".into(),
        "ip.ttl" => "Time to Live".into(),
        "tcp.srcport" => "Source Port".into(),
        "tcp.dstport" => "Destination Port".into(),
        "tcp.stream" => "Stream index".into(),
        "tcp.flags" => "Flags".into(),
        "tcp.len" => "TCP Segment Len".into(),
        "tcp.seq" => "Sequence Number".into(),
        "tcp.ack" => "Acknowledgment Number".into(),
        "http.request.method" => "Request Method".into(),
        "http.host" => "Host".into(),
        "http.request.uri" => "Request URI".into(),
        "http.response.code" => "Status Code".into(),
        "mysql.query" => "Query".into(),
        "mysql.command" => "Command".into(),
        "mysql.packet.length" => "Packet Length".into(),
        "mysql.packet.number" => "Packet Number".into(),
        "mysql.server.version" => "Server Version".into(),
        "mysql.thread.id" => "Thread ID".into(),
        "mysql.auth.plugin" => "Auth Plugin".into(),
        "mysql.response.code" => "Response Code".into(),
        "mysql.user" => "User".into(),
        "dns.qry.name" => "Query Name".into(),
        "dns.qry.type" => "Query Type".into(),
        "frame.number" => "Frame Number".into(),
        "frame.len" => "Frame Length".into(),
        "frame.time" => "Arrival Time".into(),
        "eth.src" => "Source".into(),
        "eth.dst" => "Destination".into(),
        _ => name.replace('.', " "),
    }
}
