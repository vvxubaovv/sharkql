//! Fast import path: parse only the frame fields SharkQL stores from
//! `tshark -T fields` output instead of materializing the full EK JSON tree.

use sharkql_api::FrameRow;

use crate::ek::{make_info, parse_ip};

pub const FIELD_NAMES: [&str; 38] = [
    "frame.number",
    "frame.time_epoch",
    "frame.time_relative",
    "frame.len",
    "frame.cap_len",
    "frame.encap_type",
    "frame.protocols",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.stream",
    "udp.stream",
    "tcp.flags",
    "tcp.len",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.window_size",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.keep_alive",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.response.code",
    "dns.qry.name",
    "dns.qry.type",
    "tls.handshake.extensions_server_name",
];

pub fn parse_fields_line(line: &str, sequence: i64) -> Option<FrameRow> {
    let line = line.trim_end_matches(|character| character == '\r' || character == '\n');
    if line.is_empty() {
        return None;
    }
    if !line.contains("\\\"") && !line.contains("\"\"") {
        if let Some(columns) = split_simple(line) {
            if columns.len() == FIELD_NAMES.len() {
                return parse_fields_row(&columns, sequence);
            }
        }
    }
    let columns = split_quoted(line);
    if columns.len() != FIELD_NAMES.len() {
        return None;
    }
    parse_fields_row(&columns, sequence)
}

/// Most tshark fields are plain `"value"` cells separated by tabs. Avoid
/// allocating a String for every column on this hot path.
fn split_simple(line: &str) -> Option<Vec<&str>> {
    let mut columns = Vec::with_capacity(FIELD_NAMES.len());
    for part in line.split('\t') {
        let value = part.strip_prefix('"')?.strip_suffix('"')?;
        columns.push(value);
    }
    Some(columns)
}

/// Quote-aware fallback for values containing tabs or escaped quotes.
fn split_quoted(line: &str) -> Vec<String> {
    let mut columns = Vec::with_capacity(FIELD_NAMES.len());
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        if in_quotes {
            if character == '\\' {
                if let Some(next) = chars.peek().copied() {
                    if next == '"' || next == '\\' {
                        current.push(next);
                        chars.next();
                        continue;
                    }
                }
                current.push(character);
            } else if character == '"' {
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(character);
            }
        } else {
            match character {
                '"' if current.is_empty() => in_quotes = true,
                '\t' => columns.push(std::mem::take(&mut current)),
                '\r' | '\n' => {}
                _ => current.push(character),
            }
        }
    }
    columns.push(current);
    columns
}

fn parse_fields_row<S: AsRef<str>>(columns: &[S], sequence: i64) -> Option<FrameRow> {
    if columns.len() != FIELD_NAMES.len() {
        return None;
    }
    let col = |index: usize| columns[index].as_ref();
    let frame_no = parse_i64(col(0)).unwrap_or(sequence);
    let ts_epoch_ns = parse_epoch_ns(col(1)).unwrap_or(0);
    let ts_rel_ns = col(2)
        .parse::<f64>()
        .map(|value| (value * 1_000_000_000.0).max(0.0) as i64)
        .unwrap_or(0);
    let frame_len = parse_i32(col(3)).unwrap_or(0);
    let cap_len = parse_i32(col(4)).unwrap_or(0);
    let encap_type = parse_u16(col(5)).unwrap_or(1);
    let protocol_string = col(6);
    let protocol_names: Vec<&str> = protocol_string
        .split(':')
        .filter(|part| !part.is_empty() && *part != "ethertype")
        .collect();
    let top_protocol = protocol_names
        .last()
        .copied()
        .unwrap_or("data")
        .to_string();
    let protocols = if protocol_string.is_empty() {
        ":".to_string()
    } else {
        format!(":{protocol_string}:")
    };

    let eth_src = col(7).to_string();
    let eth_dst = col(8).to_string();
    let mut ip_src = col(9).to_string();
    let mut ip_dst = col(10).to_string();
    let mut ip_proto = parse_u8(col(11));
    if ip_src.is_empty() {
        ip_src = col(12).to_string();
        ip_dst = col(13).to_string();
        ip_proto = parse_u8(col(14));
    }
    let ip_src_num = parse_ip(&ip_src).map(|(_, number)| number);
    let ip_dst_num = parse_ip(&ip_dst).map(|(_, number)| number);

    let tcp_src_port = parse_u16(col(15));
    let tcp_dst_port = parse_u16(col(16));
    let udp_src_port = parse_u16(col(17));
    let udp_dst_port = parse_u16(col(18));
    let src_port = tcp_src_port.or(udp_src_port);
    let dst_port = tcp_dst_port.or(udp_dst_port);
    let tcp_stream = parse_i64(col(19));
    let udp_stream = parse_i64(col(20));
    let tcp_flags = parse_u8_auto(col(21));
    let tcp_len = parse_i32(col(22));
    let tcp_seq = parse_i64_auto(col(23));
    let tcp_ack = parse_i64_auto(col(24));
    let tcp_window = parse_i64(col(25));
    let tcp_retransmission = truthy(col(26));
    let tcp_fast_retransmission = truthy(col(27));
    let tcp_spurious_retransmission = truthy(col(28));
    let tcp_out_of_order = truthy(col(29));
    let tcp_keep_alive = truthy(col(30));
    let http_method = col(31).to_string();
    let http_host = col(32).to_string();
    let http_uri = col(33).to_string();
    let http_status = parse_u16(col(34));
    let dns_qname = col(35).to_string();
    let dns_qtype = parse_u16(col(36));
    let tls_sni = col(37).to_string();

    let src = if ip_src.is_empty() {
        eth_src.clone()
    } else {
        ip_src.clone()
    };
    let dst = if ip_dst.is_empty() {
        eth_dst.clone()
    } else {
        ip_dst.clone()
    };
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
        protocols,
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
        tcp_payload: Vec::new(),
        udp_payload: Vec::new(),
        http_method,
        http_host,
        http_uri,
        http_status,
        dns_qname,
        dns_qtype,
        tls_sni,
        layers: String::new(),
        raw: Vec::new(),
    })
}

fn truthy(value: &str) -> bool {
    matches!(value, "1" | "true" | "True" | "TRUE")
}

fn parse_i64(value: &str) -> Option<i64> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.parse().ok()).flatten()
}

fn parse_i64_auto(value: &str) -> Option<i64> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn parse_u8_auto(value: &str) -> Option<u8> {
    parse_i64_auto(value)?.try_into().ok()
}

fn parse_i32(value: &str) -> Option<i32> {
    parse_i64(value)?.try_into().ok()
}

fn parse_u16(value: &str) -> Option<u16> {
    parse_i64(value)?.try_into().ok()
}

fn parse_u8(value: &str) -> Option<u8> {
    parse_i64(value)?.try_into().ok()
}

fn parse_epoch_ns(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let seconds: i64 = seconds.parse().ok()?;
    let mut nanos = 0i64;
    let mut digits = 0usize;
    for byte in fraction.bytes().take(9) {
        if !byte.is_ascii_digit() {
            break;
        }
        nanos = nanos * 10 + i64::from(byte - b'0');
        digits += 1;
    }
    for _ in digits..9 {
        nanos *= 10;
    }
    if seconds < 0 {
        Some(seconds * 1_000_000_000 - nanos)
    } else {
        Some(seconds * 1_000_000_000 + nanos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_line(mut values: Vec<&str>) -> String {
        values.resize(FIELD_NAMES.len(), "");
        values
            .into_iter()
            .map(|value| format!("\"{value}\""))
            .collect::<Vec<_>>()
            .join("\t")
    }

    #[test]
    fn parses_fields_row_into_same_metadata_as_ek() {
        let line = row_line(vec![
            "4",
            "1700000000.029999000",
            "0.029999000",
            "139",
            "139",
            "1",
            "eth:ethertype:ip:tcp:http",
            "00:11:22:33:44:55",
            "66:77:88:99:aa:bb",
            "10.0.0.1",
            "93.184.216.34",
            "6",
            "",
            "",
            "",
            "49152",
            "80",
            "",
            "",
            "0",
            "",
            "0x0018",
            "85",
            "1001",
            "5001",
            "64240",
            "",
            "",
            "",
            "",
            "",
            "GET",
            "example.com",
            "/index.html",
            "",
            "",
            "",
            "",
        ]);
        let row = parse_fields_line(&line, 4).expect("HTTP fields row");
        assert_eq!(row.frame_no, 4);
        assert_eq!(row.ts_epoch_ns, 1_700_000_000_029_999_000);
        assert_eq!(row.frame_len, 139);
        assert_eq!(row.top_protocol, "http");
        assert_eq!(row.protocols, ":eth:ethertype:ip:tcp:http:");
        assert_eq!(row.tcp_flags, Some(0x18));
        assert_eq!(row.src_port, Some(49152));
        assert_eq!(row.dst_port, Some(80));
        assert_eq!(row.tcp_seq, Some(1001));
        assert_eq!(row.tcp_ack, Some(5001));
        assert_eq!(row.http_method, "GET");
        assert_eq!(row.http_host, "example.com");
        assert_eq!(row.http_uri, "/index.html");
        assert_eq!(row.info, "GET /index.html");
        assert!(row.raw.is_empty());
    }

    #[test]
    fn parses_quoted_field_with_tab() {
        let line = row_line(vec![
            "1", "1.0", "0.0", "60", "60", "1", "eth:ip:tcp", "", "", "", "", "", "", "", "", "", "",
            "", "", "", "", "", "", "", "", "", "", "", "", "", "", "GET", "example.com",
            "/a\tb", "200", "", "", "",
        ]);
        let columns = split_quoted(&line);
        assert_eq!(columns.len(), FIELD_NAMES.len());
        assert_eq!(columns[33], "/a\tb");
    }
}
