//! Small completion helper for the display-filter input.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSuggestion {
    pub label: String,
    pub detail: String,
    pub insert: String,
    pub namespace: bool,
}

const NAMESPACES: &[(&str, &str)] = &[
    ("frame", "Frame fields"),
    ("eth", "Ethernet fields"),
    ("ip", "IP fields"),
    ("tcp", "TCP fields"),
    ("tcp.analysis", "TCP analysis flags"),
    ("tcp.flags", "TCP flags"),
    ("udp", "UDP fields"),
    ("dns", "DNS fields"),
    ("http", "HTTP fields"),
    ("tls", "TLS fields"),
    ("icmp", "ICMP protocol"),
    ("arp", "ARP protocol"),
];

const FIELDS: &[(&str, &str)] = &[
    ("frame.number", "帧编号"),
    ("frame.len", "帧长度"),
    ("frame.cap_len", "捕获长度"),
    ("frame.time", "绝对时间"),
    ("frame.time_relative", "相对时间"),
    ("frame contains", "帧字节包含"),
    ("eth.src", "源 MAC"),
    ("eth.dst", "目的 MAC"),
    ("eth.addr", "MAC 地址"),
    ("ip.src", "源 IP"),
    ("ip.dst", "目的 IP"),
    ("ip.addr", "源/目的 IP"),
    ("ip.proto", "IP 协议号"),
    ("ip.ttl", "TTL"),
    ("tcp.srcport", "源端口"),
    ("tcp.dstport", "目的端口"),
    ("tcp.port", "源/目的端口"),
    ("tcp.stream", "TCP 流编号"),
    ("tcp.seq", "序列号"),
    ("tcp.ack", "确认号"),
    ("tcp.len", "TCP payload 长度"),
    ("tcp.window_size", "窗口大小"),
    ("tcp.flags", "TCP Flags"),
    ("tcp.flags.syn", "SYN"),
    ("tcp.flags.ack", "ACK"),
    ("tcp.flags.fin", "FIN"),
    ("tcp.flags.rst", "RST"),
    ("tcp.flags.reset", "RST"),
    ("tcp.flags.psh", "PSH"),
    ("tcp.flags.urg", "URG"),
    ("tcp.analysis.retransmission", "重传"),
    ("tcp.analysis.fast_retransmission", "快速重传"),
    ("tcp.analysis.spurious_retransmission", "伪重传"),
    ("tcp.analysis.out_of_order", "乱序"),
    ("tcp.analysis.flags", "TCP 分析标记"),
    ("tcp contains", "TCP payload 包含"),
    ("udp.stream", "UDP 流编号"),
    ("udp.port", "UDP 端口"),
    ("dns.qry.name", "DNS 查询名"),
    ("dns.qry.type", "DNS 查询类型"),
    ("http.request.method", "HTTP 方法"),
    ("http.request.uri", "HTTP URI"),
    ("http.host", "HTTP Host"),
    ("http.response.code", "HTTP 状态码"),
    ("tls.handshake.extensions_server_name", "TLS SNI"),
];

fn token_start(input: &str) -> usize {
    let mut start = input.len();
    for (index, ch) in input.char_indices().rev() {
        if ch.is_whitespace() || matches!(ch, '(' | ')' | '!' | '&' | '|' | '=' | '<' | '>' | ',') {
            break;
        }
        start = index;
    }
    start
}

pub fn suggestions(input: &str) -> Vec<FilterSuggestion> {
    let start = token_start(input);
    let token = &input[start..];
    if token.is_empty()
        || !token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_'))
    {
        return Vec::new();
    }
    let lower = token.to_ascii_lowercase();
    let mut out = Vec::new();
    for (name, detail) in NAMESPACES {
        if name.starts_with(&lower) {
            out.push(FilterSuggestion {
                label: (*name).to_string(),
                detail: (*detail).to_string(),
                insert: (*name).to_string(),
                namespace: true,
            });
        }
    }
    for (name, detail) in FIELDS {
        if name.starts_with(&lower) {
            out.push(FilterSuggestion {
                label: (*name).to_string(),
                detail: (*detail).to_string(),
                insert: (*name).to_string(),
                namespace: false,
            });
        }
    }
    out.truncate(12);
    out
}

pub fn apply_suggestion(input: &str, insert: &str, namespace: bool) -> String {
    let start = token_start(input);
    let mut out = String::with_capacity(input.len() + insert.len() + 2);
    out.push_str(&input[..start]);
    out.push_str(insert);
    if namespace {
        if !insert.ends_with('.') {
            out.push('.');
        }
    } else {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_ip_namespace_then_fields() {
        let found = suggestions("i");
        assert!(found.iter().any(|item| item.label == "ip" && item.namespace));
        assert!(found.iter().any(|item| item.label == "ip.addr"));
        assert_eq!(apply_suggestion("i", "ip", true), "ip.");
    }

    #[test]
    fn suggests_fields_after_dot() {
        let found = suggestions("ip.");
        assert!(found.iter().any(|item| item.label == "ip.addr"));
        assert!(found.iter().all(|item| item.label.starts_with("ip.")));
        assert_eq!(apply_suggestion("ip.", "ip.addr", false), "ip.addr ");
    }

    #[test]
    fn replaces_only_the_last_token() {
        let value = "tcp.port == 80 && i";
        assert_eq!(apply_suggestion(value, "ip", true), "tcp.port == 80 && ip.");
    }
}
