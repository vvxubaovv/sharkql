//! Wireshark display-filter subset -> DuckDB SQL.
//!
//! M1 supports the common field/operator set used by the packet list:
//! comparisons, `contains`, `in`, boolean logic, protocol existence, CIDR and
//! TCP flag bits. Unsupported fields return a descriptive error rather than a
//! silently different result.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use anyhow::Result;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use duckdb::types::Value;

#[derive(Clone, Debug)]
pub struct CompiledFilter {
    pub sql: String,
    pub params: Vec<Value>,
    pub used_fields: Vec<String>,
}

impl CompiledFilter {
    /// Render a copy-friendly SQL statement with parameters inlined.
    pub fn preview_sql(&self, table: &str, limit: usize) -> String {
        let mut sql = self.sql.clone();
        for parameter in &self.params {
            sql = sql.replacen('?', &sql_literal(parameter), 1);
        }
        format!("SELECT * FROM {table} WHERE {sql} LIMIT {limit}")
    }
}

fn sql_literal(value: &Value) -> String {
    match value {
        Value::Null => "NULL".into(),
        Value::Boolean(value) => value.to_string(),
        Value::TinyInt(value) => value.to_string(),
        Value::SmallInt(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::BigInt(value) => value.to_string(),
        Value::HugeInt(value) => value.to_string(),
        Value::UTinyInt(value) => value.to_string(),
        Value::USmallInt(value) => value.to_string(),
        Value::UInt(value) => value.to_string(),
        Value::UBigInt(value) => value.to_string(),
        Value::UHugeInt(value) => value.to_string(),
        Value::Float(value) => value.to_string(),
        Value::Double(value) => value.to_string(),
        Value::Text(value) => format!("'{}'", value.replace('\'', "''")),
        Value::Blob(value) => format!(
            "from_hex('{}')",
            value
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>()
        ),
        other => format!("{other:?}"),
    }
}

#[derive(Clone, Debug)]
pub struct FilterError {
    pub message: String,
    pub position: usize,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.message, self.position)
    }
}

impl std::error::Error for FilterError {}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
    Matches,
    In,
}

#[derive(Clone, Copy, Debug)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
}

#[derive(Clone, Debug)]
enum Literal {
    Text(String),
    Int(i64),
    Float(f64),
    Ip(IpAddr),
    Cidr(IpAddr, u8),
    Bool(bool),
}

#[derive(Clone, Debug)]
enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp(String, CmpOp, Literal),
    Contains(String, String),
    Matches(String, String),
    In(String, Vec<Literal>),
    Exists(String),
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
}

impl Lexer {
    fn new(input: &str) -> Self {
        Self {
            chars: input.chars().collect(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(ch) if ch.is_whitespace()) {
            self.pos += 1;
        }
    }

    fn tokenize(mut self) -> Result<Vec<(Token, usize)>, FilterError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws();
            let start = self.pos;
            let Some(ch) = self.peek() else { break };
            match ch {
                '(' => {
                    self.bump();
                    tokens.push((Token::LParen, start));
                }
                ')' => {
                    self.bump();
                    tokens.push((Token::RParen, start));
                }
                '{' => {
                    self.bump();
                    tokens.push((Token::LBrace, start));
                }
                '}' => {
                    self.bump();
                    tokens.push((Token::RBrace, start));
                }
                ',' => {
                    self.bump();
                    tokens.push((Token::Comma, start));
                }
                '"' => {
                    self.bump();
                    let mut value = String::new();
                    loop {
                        match self.bump() {
                            Some('"') => break,
                            Some('\\') => match self.bump() {
                                Some('n') => value.push('\n'),
                                Some('r') => value.push('\r'),
                                Some('t') => value.push('\t'),
                                Some('"') => value.push('"'),
                                Some('\\') => value.push('\\'),
                                Some(other) => value.push(other),
                                None => {
                                    return Err(FilterError {
                                        message: "unterminated string escape".into(),
                                        position: start,
                                    })
                                }
                            },
                            Some(other) => value.push(other),
                            None => {
                                return Err(FilterError {
                                    message: "unterminated string".into(),
                                    position: start,
                                })
                            }
                        }
                    }
                    tokens.push((Token::Str(value), start));
                }
                '=' if self.chars.get(self.pos + 1) == Some(&'=') => {
                    self.pos += 2;
                    tokens.push((Token::Eq, start));
                }
                '!' if self.chars.get(self.pos + 1) == Some(&'=') => {
                    self.pos += 2;
                    tokens.push((Token::Ne, start));
                }
                '!' => {
                    self.bump();
                    tokens.push((Token::Not, start));
                }
                '>' if self.chars.get(self.pos + 1) == Some(&'=') => {
                    self.pos += 2;
                    tokens.push((Token::Ge, start));
                }
                '>' => {
                    self.bump();
                    tokens.push((Token::Gt, start));
                }
                '<' if self.chars.get(self.pos + 1) == Some(&'=') => {
                    self.pos += 2;
                    tokens.push((Token::Le, start));
                }
                '<' => {
                    self.bump();
                    tokens.push((Token::Lt, start));
                }
                '=' => {
                    self.bump();
                    tokens.push((Token::Eq, start));
                }
                '&' if self.chars.get(self.pos + 1) == Some(&'&') => {
                    self.pos += 2;
                    tokens.push((Token::And, start));
                }
                '|' if self.chars.get(self.pos + 1) == Some(&'|') => {
                    self.pos += 2;
                    tokens.push((Token::Or, start));
                }
                _ if is_word_char(ch) => {
                    let mut word = String::new();
                    while let Some(ch) = self.peek() {
                        if is_word_char(ch) {
                            word.push(ch);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let token = match word.to_ascii_lowercase().as_str() {
                        "and" => Token::And,
                        "or" => Token::Or,
                        "not" => Token::Not,
                        "eq" => Token::Eq,
                        "ne" => Token::Ne,
                        "gt" => Token::Gt,
                        "lt" => Token::Lt,
                        "ge" => Token::Ge,
                        "le" => Token::Le,
                        "contains" => Token::Contains,
                        "matches" => Token::Matches,
                        "in" => Token::In,
                        _ => Token::Word(word),
                    };
                    tokens.push((token, start));
                }
                other => {
                    return Err(FilterError {
                        message: format!("unexpected character `{other}`"),
                        position: start,
                    })
                }
            }
        }
        Ok(tokens)
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']')
}

struct Parser {
    tokens: Vec<(Token, usize)>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<(Token, usize)>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos).map(|(token, _)| token)
    }

    fn position(&self) -> usize {
        self.tokens
            .get(self.pos)
            .map(|(_, pos)| *pos)
            .or_else(|| self.tokens.last().map(|(_, pos)| *pos + 1))
            .unwrap_or(0)
    }

    fn bump(&mut self) -> Option<Token> {
        let token = self.peek()?.clone();
        self.pos += 1;
        Some(token)
    }

    fn expect(&mut self, expected: &Token) -> Result<(), FilterError> {
        match self.peek() {
            Some(token) if token == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(FilterError {
                message: format!("expected {expected:?}, found {other:?}"),
                position: self.position(),
            }),
            None => Err(FilterError {
                message: format!("expected {expected:?}, found end of filter"),
                position: self.position(),
            }),
        }
    }

    fn parse(mut self) -> Result<Expr, FilterError> {
        let expr = self.parse_or()?;
        if let Some(token) = self.peek() {
            return Err(FilterError {
                message: format!("unexpected token {token:?}"),
                position: self.position(),
            });
        }
        Ok(expr)
    }

    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.bump();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.bump();
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.bump();
            return Ok(Expr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.bump();
            let expr = self.parse_or()?;
            self.expect(&Token::RParen)?;
            return Ok(expr);
        }

        let token = self.bump().ok_or_else(|| FilterError {
            message: "expected a field or protocol".into(),
            position: self.position(),
        })?;
        let Token::Word(field) = token else {
            return Err(FilterError {
                message: format!("expected a field or protocol, found {token:?}"),
                position: self.position(),
            });
        };

        let op = match self.peek() {
            Some(Token::Eq) => Some(CmpOp::Eq),
            Some(Token::Ne) => Some(CmpOp::Ne),
            Some(Token::Gt) => Some(CmpOp::Gt),
            Some(Token::Lt) => Some(CmpOp::Lt),
            Some(Token::Ge) => Some(CmpOp::Ge),
            Some(Token::Le) => Some(CmpOp::Le),
            _ => None,
        };
        if let Some(op) = op {
            self.bump();
            let literal = self.parse_literal(&field)?;
            return Ok(Expr::Cmp(field, op, literal));
        }

        if matches!(self.peek(), Some(Token::Contains)) {
            self.bump();
            let value = match self.bump() {
                Some(Token::Str(value)) | Some(Token::Word(value)) => value,
                other => {
                    return Err(FilterError {
                        message: format!("expected a string or byte string, found {other:?}"),
                        position: self.position(),
                    })
                }
            };
            return Ok(Expr::Contains(field, value));
        }
        if matches!(self.peek(), Some(Token::Matches)) {
            self.bump();
            let value = self.parse_string()?;
            return Ok(Expr::Matches(field, value));
        }
        if matches!(self.peek(), Some(Token::In)) {
            self.bump();
            self.expect(&Token::LBrace)?;
            let mut values = Vec::new();
            loop {
                values.push(self.parse_literal(&field)?);
                match self.bump() {
                    Some(Token::Comma) => continue,
                    Some(Token::RBrace) => break,
                    _ => {
                        return Err(FilterError {
                            message: "expected `,` or `}` in set".into(),
                            position: self.position(),
                        })
                    }
                }
            }
            return Ok(Expr::In(field, values));
        }

        Ok(Expr::Exists(field))
    }

    fn parse_string(&mut self) -> Result<String, FilterError> {
        match self.bump() {
            Some(Token::Str(value)) => Ok(value),
            other => Err(FilterError {
                message: format!("expected a quoted string, found {other:?}"),
                position: self.position(),
            }),
        }
    }

    fn parse_literal(&mut self, field: &str) -> Result<Literal, FilterError> {
        let token = self.bump().ok_or_else(|| FilterError {
            message: "expected a value".into(),
            position: self.position(),
        })?;

        match token {
            Token::Str(value) => Ok(Literal::Text(value)),
            Token::Word(value) => {
                if value.eq_ignore_ascii_case("true") {
                    return Ok(Literal::Bool(true));
                }
                if value.eq_ignore_ascii_case("false") {
                    return Ok(Literal::Bool(false));
                }
                if let Some((addr, prefix)) = value.split_once('/') {
                    if let (Ok(addr), Ok(prefix)) = (IpAddr::from_str(addr), prefix.parse::<u8>()) {
                        let max = if addr.is_ipv4() { 32 } else { 128 };
                        if prefix <= max {
                            return Ok(Literal::Cidr(addr, prefix));
                        }
                    }
                }
                if let Ok(addr) = IpAddr::from_str(&value) {
                    return Ok(Literal::Ip(addr));
                }
                if let Some(number) = parse_int(&value) {
                    return Ok(Literal::Int(number));
                }
                if let Ok(number) = value.parse::<f64>() {
                    return Ok(Literal::Float(number));
                }
                if is_string_field(field) || field.starts_with("eth.") || field.ends_with("port") {
                    return Ok(Literal::Text(value));
                }
                Err(FilterError {
                    message: format!("`{value}` is not a valid value for `{field}`"),
                    position: self.position(),
                })
            }
            other => Err(FilterError {
                message: format!("expected a value, found {other:?}"),
                position: self.position(),
            }),
        }
    }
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

fn parse_time_ns(text: &str) -> Option<i64> {
    if let Ok(value) = DateTime::parse_from_rfc3339(text) {
        return value.timestamp_nanos_opt();
    }
    if let Ok(value) = DateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f%:z") {
        return value.timestamp_nanos_opt();
    }
    if let Ok(value) = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f") {
        return Local
            .from_local_datetime(&value)
            .single()
            .and_then(|value| value.timestamp_nanos_opt());
    }
    None
}

fn parse_int(value: &str) -> Option<i64> {
    if let Some(hex) = value.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn is_string_field(field: &str) -> bool {
    matches!(
        field,
        "http.request.method"
            | "http.host"
            | "http.request.uri"
            | "dns.qry.name"
            | "tls.handshake.extensions_server_name"
            | "eth.src"
            | "eth.dst"
            | "info"
    )
}

pub fn compile(input: &str) -> Result<CompiledFilter, FilterError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(CompiledFilter {
            sql: "TRUE".into(),
            params: Vec::new(),
            used_fields: Vec::new(),
        });
    }
    let tokens = Lexer::new(trimmed).tokenize()?;
    let expr = Parser::new(tokens).parse()?;
    let mut compiler = Compiler {
        params: Vec::new(),
        used_fields: Vec::new(),
    };
    let sql = compiler.expr(&expr)?;
    Ok(CompiledFilter {
        sql,
        params: compiler.params,
        used_fields: compiler.used_fields,
    })
}

struct Compiler {
    params: Vec<Value>,
    used_fields: Vec<String>,
}

impl Compiler {
    fn expr(&mut self, expr: &Expr) -> Result<String, FilterError> {
        match expr {
            Expr::And(left, right) => {
                Ok(format!("({} AND {})", self.expr(left)?, self.expr(right)?))
            }
            Expr::Or(left, right) => Ok(format!("({} OR {})", self.expr(left)?, self.expr(right)?)),
            Expr::Not(inner) => Ok(format!("(NOT {})", self.expr(inner)?)),
            Expr::Exists(field) => self.exists(field),
            Expr::Cmp(field, op, literal) => self.cmp(field, *op, literal),
            Expr::Contains(field, value) => self.contains(field, value),
            Expr::Matches(field, value) => self.matches(field, value),
            Expr::In(field, values) => self.in_set(field, values),
        }
    }

    fn note(&mut self, field: &str) {
        if !self.used_fields.iter().any(|item| item == field) {
            self.used_fields.push(field.to_string());
        }
    }

    fn exists(&mut self, field: &str) -> Result<String, FilterError> {
        self.note(field);
        if let Some(column) = analysis_column(field) {
            return Ok(format!("{column} = TRUE"));
        }
        if field == "tcp.analysis.flags" {
            return Ok(analysis_any_sql());
        }
        if field == "tcp.flags.reset" {
            return Ok("(tcp_flags IS NOT NULL AND (tcp_flags & 4) <> 0)".into());
        }
        if is_protocol(field) {
            if field == "frame" {
                return Ok("TRUE".into());
            }
            self.params.push(Value::Text(format!(":{field}:")));
            return Ok("contains(protocols, ?)".into());
        }
        match field {
            "ip.src" => Ok("ip_src IS NOT NULL".into()),
            "ip.dst" => Ok("ip_dst IS NOT NULL".into()),
            "ip.addr" => Ok("(ip_src IS NOT NULL OR ip_dst IS NOT NULL)".into()),
            "tcp" => Ok("contains(protocols, ':tcp:')".into()),
            "udp" => Ok("contains(protocols, ':udp:')".into()),
            "tcp.port" => {
                Ok("(ip_proto = 6 AND (src_port IS NOT NULL OR dst_port IS NOT NULL))".into())
            }
            "udp.port" => {
                Ok("(ip_proto = 17 AND (src_port IS NOT NULL OR dst_port IS NOT NULL))".into())
            }
            "tcp.stream" => Ok("tcp_stream IS NOT NULL".into()),
            "udp.stream" => Ok("udp_stream IS NOT NULL".into()),
            "tcp.flags" | "tcp.flags.syn" | "tcp.flags.ack" | "tcp.flags.fin" | "tcp.flags.rst"
            | "tcp.flags.psh" | "tcp.flags.urg" => Ok("tcp_flags IS NOT NULL".into()),
            "http.request.method" => Ok("http_method IS NOT NULL".into()),
            "http.host" => Ok("http_host IS NOT NULL".into()),
            "dns.qry.name" => Ok("dns_qname IS NOT NULL".into()),
            "tls.handshake.extensions_server_name" => Ok("tls_sni IS NOT NULL".into()),
            "eth.addr" => Ok("(eth_src IS NOT NULL OR eth_dst IS NOT NULL)".into()),
            _ => {
                if is_generic_protocol_name(field) {
                    self.params
                        .push(Value::Text(format!(":{}:", field.to_ascii_lowercase())));
                    return Ok("contains(protocols, ?)".into());
                }
                self.simple_column(field)
                    .map(|col| format!("{col} IS NOT NULL"))
            }
        }
    }

    fn simple_column(&self, field: &str) -> Result<&'static str, FilterError> {
        match field {
            "frame.number" => Ok("frame_no"),
            "frame.len" => Ok("frame_len"),
            "frame.cap_len" => Ok("octet_length(raw)"),
            "ip.proto" => Ok("ip_proto"),
            "ip.ttl" => Ok("ip_ttl"),
            "tcp.srcport" => Ok("src_port"),
            "tcp.dstport" => Ok("dst_port"),
            "tcp.len" => Ok("tcp_len"),
            "tcp.seq" => Ok("tcp_seq"),
            "tcp.ack" => Ok("tcp_ack"),
            "tcp.window_size" => Ok("tcp_window"),
            "tcp.stream" => Ok("tcp_stream"),
            "udp.stream" => Ok("udp_stream"),
            "http.response.code" => Ok("http_status"),
            "dns.qry.type" => Ok("dns_qtype"),
            "eth.src" => Ok("eth_src"),
            "eth.dst" => Ok("eth_dst"),
            "http.request.method" => Ok("http_method"),
            "http.host" => Ok("http_host"),
            "http.request.uri" => Ok("http_uri"),
            "dns.qry.name" => Ok("dns_qname"),
            "tls.handshake.extensions_server_name" => Ok("tls_sni"),
            "info" => Ok("info"),
            _ => Err(FilterError {
                message: format!("unsupported field `{field}` in M1"),
                position: 0,
            }),
        }
    }

    fn cmp(&mut self, field: &str, op: CmpOp, literal: &Literal) -> Result<String, FilterError> {
        self.note(field);

        if field == "frame.time" {
            let value = match literal {
                Literal::Text(text) => parse_time_ns(text).ok_or_else(|| FilterError {
                    message: format!("invalid time `{text}`; use ISO 8601"),
                    position: 0,
                })?,
                _ => {
                    return Err(FilterError {
                        message: "`frame.time` expects a quoted ISO 8601 time".into(),
                        position: 0,
                    })
                }
            };
            self.params.push(Value::BigInt(value));
            return Ok(format!("(ts_epoch_ns {} ?)", op.as_sql()));
        }
        if field == "frame.time_relative" {
            let seconds = match literal {
                Literal::Int(value) => *value as f64,
                Literal::Float(value) => *value,
                _ => {
                    return Err(FilterError {
                        message: "`frame.time_relative` expects seconds".into(),
                        position: 0,
                    })
                }
            };
            self.params
                .push(Value::BigInt((seconds * 1_000_000_000.0) as i64));
            return Ok(format!("(ts_rel_ns {} ?)", op.as_sql()));
        }
        if field == "ip.addr" {
            return self.ip_multi(field, "ip_src_num", "ip_dst_num", op, literal);
        }
        if field == "ip.src" || field == "ip.dst" {
            let col = if field == "ip.src" {
                "ip_src_num"
            } else {
                "ip_dst_num"
            };
            return self.ip_one(col, op, literal);
        }
        if field == "eth.addr" {
            return self.text_multi("eth_src", "eth_dst", op, literal);
        }
        if field == "tcp.port" || field == "udp.port" {
            let proto = if field == "tcp.port" { 6 } else { 17 };
            let value = self.scalar_for_field(field, literal)?;
            let sql = match op {
                CmpOp::Eq => format!(
                    "(ip_proto = {proto} AND (src_port = ? OR dst_port = ?))"
                ),
                CmpOp::Ne => format!(
                    "(ip_proto = {proto} AND (src_port IS NOT NULL OR dst_port IS NOT NULL) AND NOT (src_port = ? OR dst_port = ?))"
                ),
                CmpOp::Gt | CmpOp::Lt | CmpOp::Ge | CmpOp::Le => {
                    let operator = op.as_sql();
                    format!(
                        "(ip_proto = {proto} AND (src_port {operator} ? OR dst_port {operator} ?))"
                    )
                }
            };
            self.params.push(value.clone());
            self.params.push(value);
            return Ok(sql);
        }
        if let Some(column) = analysis_column(field) {
            let value = match literal {
                Literal::Int(value) => *value,
                _ => {
                    return Err(FilterError {
                        message: format!("`{field}` expects 0 or 1"),
                        position: 0,
                    })
                }
            };
            if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
                return Err(FilterError {
                    message: format!("`{field}` only supports == and !="),
                    position: 0,
                });
            }
            let true_expr = format!("(ip_proto = 6 AND {column} = TRUE)");
            return Ok(match (op, value != 0) {
                (CmpOp::Eq, true) => true_expr,
                (CmpOp::Eq, false) => format!("(COALESCE(ip_proto, 0) <> 6 OR {column} = FALSE)"),
                (CmpOp::Ne, true) => format!("(COALESCE(ip_proto, 0) <> 6 OR {column} = FALSE)"),
                (CmpOp::Ne, false) => true_expr,
                _ => unreachable!(),
            });
        }
        if field == "tcp.analysis.flags" {
            let value = match literal {
                Literal::Int(value) => *value,
                _ => {
                    return Err(FilterError {
                        message: "`tcp.analysis.flags` expects 0 or 1".into(),
                        position: 0,
                    })
                }
            };
            if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
                return Err(FilterError {
                    message: "`tcp.analysis.flags` only supports == and !=".into(),
                    position: 0,
                });
            }
            let any = analysis_any_sql();
            return Ok(match (op, value != 0) {
                (CmpOp::Eq, true) => any,
                (CmpOp::Eq, false) | (CmpOp::Ne, true) => format!("NOT {any}"),
                (CmpOp::Ne, false) => any,
                _ => unreachable!(),
            });
        }
        if let Some(mask) = flag_mask(field) {
            let value = match literal {
                Literal::Bool(value) => i64::from(*value),
                Literal::Int(value) => *value,
                _ => {
                    return Err(FilterError {
                        message: format!("`{field}` expects 0 or 1"),
                        position: 0,
                    })
                }
            };
            let present = "(tcp_flags IS NOT NULL)";
            let want_set = match op {
                CmpOp::Eq => value != 0,
                CmpOp::Ne => value == 0,
                _ => {
                    return Err(FilterError {
                        message: format!("`{field}` only supports == and !="),
                        position: 0,
                    })
                }
            };
            return Ok(match (mask, want_set) {
                (mask, true) => format!("({present} AND (tcp_flags & {mask}) <> 0)"),
                (mask, false) => format!("({present} AND (tcp_flags & {mask}) = 0)"),
            });
        }
        if field == "tcp.flags" {
            let value = match literal {
                Literal::Int(value) => *value,
                _ => {
                    return Err(FilterError {
                        message: "`tcp.flags` expects an integer mask".into(),
                        position: 0,
                    })
                }
            };
            return Ok(format!("tcp_flags = {value}"));
        }

        let col = self.simple_column(field)?;
        let value = self.scalar_for_field(field, literal)?;
        self.params.push(value);
        Ok(format!("({col} {} ?)", op.as_sql()))
    }

    fn ip_one(&mut self, col: &str, op: CmpOp, literal: &Literal) -> Result<String, FilterError> {
        match literal {
            Literal::Ip(ip) => {
                self.params.push(Value::UHugeInt(ip_to_u128(*ip)));
                Ok(format!("({col} {} ?)", op.as_sql()))
            }
            Literal::Cidr(ip, prefix) => {
                if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
                    return Err(FilterError {
                        message: "CIDR only supports == and !=".into(),
                        position: 0,
                    });
                }
                let (start, end) = cidr_range(*ip, *prefix);
                self.params.push(Value::UHugeInt(start));
                self.params.push(Value::UHugeInt(end));
                if matches!(op, CmpOp::Eq) {
                    Ok(format!("({col} IS NOT NULL AND {col} BETWEEN ? AND ?)"))
                } else {
                    Ok(format!(
                        "({col} IS NOT NULL AND NOT ({col} BETWEEN ? AND ?))"
                    ))
                }
            }
            _ => Err(FilterError {
                message: "IP field expects an IP address or CIDR".into(),
                position: 0,
            }),
        }
    }

    fn ip_multi(
        &mut self,
        _field: &str,
        left: &str,
        right: &str,
        op: CmpOp,
        literal: &Literal,
    ) -> Result<String, FilterError> {
        let exists = format!("({left} IS NOT NULL OR {right} IS NOT NULL)");
        match literal {
            Literal::Ip(ip) => {
                let value = Value::UHugeInt(ip_to_u128(*ip));
                self.params.push(value.clone());
                self.params.push(value);
                Ok(match op {
                    CmpOp::Eq => format!("({left} = ? OR {right} = ?)"),
                    CmpOp::Ne => format!("({exists} AND NOT ({left} = ? OR {right} = ?))"),
                    _ => {
                        let operator = op.as_sql();
                        format!("({left} {operator} ? OR {right} {operator} ?)")
                    }
                })
            }
            Literal::Cidr(ip, prefix) => {
                if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
                    return Err(FilterError {
                        message: "CIDR only supports == and !=".into(),
                        position: 0,
                    });
                }
                let (start, end) = cidr_range(*ip, *prefix);
                self.params.push(Value::UHugeInt(start));
                self.params.push(Value::UHugeInt(end));
                self.params.push(Value::UHugeInt(start));
                self.params.push(Value::UHugeInt(end));
                let inside = format!("({left} BETWEEN ? AND ? OR {right} BETWEEN ? AND ?)");
                Ok(if matches!(op, CmpOp::Eq) {
                    inside
                } else {
                    format!("({exists} AND NOT {inside})")
                })
            }
            _ => Err(FilterError {
                message: "`ip.addr` expects an IP address or CIDR".into(),
                position: 0,
            }),
        }
    }

    fn text_multi(
        &mut self,
        left: &str,
        right: &str,
        op: CmpOp,
        literal: &Literal,
    ) -> Result<String, FilterError> {
        let value = self.scalar(literal)?;
        self.params.push(value.clone());
        self.params.push(value);
        let exists = format!("({left} IS NOT NULL OR {right} IS NOT NULL)");
        Ok(match op {
            CmpOp::Eq => format!("({left} = ? OR {right} = ?)"),
            CmpOp::Ne => format!("({exists} AND NOT ({left} = ? OR {right} = ?))"),
            _ => {
                let operator = op.as_sql();
                format!("({left} {operator} ? OR {right} {operator} ?)")
            }
        })
    }

    fn contains(&mut self, field: &str, value: &str) -> Result<String, FilterError> {
        self.note(field);
        if field == "frame" || field == "tcp" || field == "http" {
            let bytes = parse_hex_bytes(value).ok_or_else(|| FilterError {
                message: format!(
                    "`{field} contains` expects a byte string such as 47:45:54, not \"{value}\""
                ),
                position: 0,
            })?;
            let hex = bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>();
            self.params.push(Value::Text(hex));
            if field == "frame" {
                return Ok("contains(hex(raw), ?)".into());
            }
            return Ok(format!(
                "(contains(hex(raw), ?) AND contains(protocols, ':{field}:'))"
            ));
        }
        let col = self.simple_column(field)?;
        self.params.push(Value::Text(value.to_string()));
        Ok(format!("contains({col}, ?)"))
    }

    fn matches(&mut self, field: &str, value: &str) -> Result<String, FilterError> {
        self.note(field);
        let col = self.simple_column(field)?;
        self.params.push(Value::Text(value.to_string()));
        Ok(format!("regexp_matches({col}, ?)"))
    }

    fn in_set(&mut self, field: &str, values: &[Literal]) -> Result<String, FilterError> {
        self.note(field);
        if field == "ip.addr" {
            let mut parts = Vec::new();
            for value in values {
                parts.push(self.ip_multi(field, "ip_src_num", "ip_dst_num", CmpOp::Eq, value)?);
            }
            return Ok(format!("({})", parts.join(" OR ")));
        }
        if field == "tcp.port" || field == "udp.port" {
            let mut parts = Vec::new();
            for value in values {
                parts.push(self.cmp(field, CmpOp::Eq, value)?);
            }
            return Ok(format!("({})", parts.join(" OR ")));
        }
        let col = self.simple_column(field)?;
        let mut placeholders = Vec::new();
        for value in values {
            let value = self.scalar_for_field(field, value)?;
            self.params.push(value);
            placeholders.push("?");
        }
        Ok(format!("{col} IN ({})", placeholders.join(", ")))
    }

    fn scalar(&mut self, literal: &Literal) -> Result<Value, FilterError> {
        match literal {
            Literal::Text(value) => Ok(Value::Text(value.clone())),
            Literal::Int(value) => Ok(Value::BigInt(*value)),
            Literal::Float(value) => Ok(Value::Double(*value)),
            Literal::Bool(value) => Ok(Value::Boolean(*value)),
            Literal::Ip(ip) => Ok(Value::UHugeInt(ip_to_u128(*ip))),
            Literal::Cidr(_, _) => Err(FilterError {
                message: "CIDR is only valid for IP fields".into(),
                position: 0,
            }),
        }
    }

    fn scalar_for_field(&mut self, field: &str, literal: &Literal) -> Result<Value, FilterError> {
        if is_ip_field(field) {
            return match literal {
                Literal::Ip(ip) => Ok(Value::UHugeInt(ip_to_u128(*ip))),
                _ => Err(FilterError {
                    message: format!("`{field}` expects an IP address"),
                    position: 0,
                }),
            };
        }
        if is_string_field(field) {
            return match literal {
                Literal::Text(value) => Ok(Value::Text(value.clone())),
                Literal::Int(value) => Ok(Value::Text(value.to_string())),
                Literal::Float(value) => Ok(Value::Text(value.to_string())),
                Literal::Bool(value) => Ok(Value::Text(value.to_string())),
                Literal::Ip(ip) => Ok(Value::Text(ip.to_string())),
                Literal::Cidr(_, _) => Err(FilterError {
                    message: "CIDR is not valid for a string field".into(),
                    position: 0,
                }),
            };
        }
        if field == "tcp.port" || field == "udp.port" || field.ends_with("port") {
            return match literal {
                Literal::Int(value) => Ok(Value::BigInt(*value)),
                Literal::Text(value) => Ok(Value::BigInt(parse_service_port(value)?)),
                Literal::Ip(_) | Literal::Cidr(_, _) | Literal::Bool(_) | Literal::Float(_) => {
                    Err(FilterError {
                        message: "port expects a number or service name".into(),
                        position: 0,
                    })
                }
            };
        }
        self.scalar(literal)
    }
}

fn is_ip_field(field: &str) -> bool {
    matches!(field, "ip.src" | "ip.dst" | "ip.addr")
}

fn is_protocol(field: &str) -> bool {
    matches!(
        field,
        "frame" | "eth" | "ip" | "ipv6" | "tcp" | "udp" | "http" | "dns" | "tls" | "arp" | "icmp"
    )
}

fn is_generic_protocol_name(field: &str) -> bool {
    !field.is_empty()
        && !matches!(field, "info" | "true" | "false")
        && !field.contains(['.', ':', '/'])
        && field
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

fn analysis_column(field: &str) -> Option<&'static str> {
    match field {
        "tcp.analysis.retransmission" => Some("tcp_retransmission"),
        "tcp.analysis.fast_retransmission" => Some("tcp_fast_retransmission"),
        "tcp.analysis.spurious_retransmission" => Some("tcp_spurious_retransmission"),
        "tcp.analysis.out_of_order" => Some("tcp_out_of_order"),
        _ => None,
    }
}

fn analysis_any_sql() -> String {
    "(COALESCE(tcp_retransmission, FALSE) OR COALESCE(tcp_fast_retransmission, FALSE) \
     OR COALESCE(tcp_spurious_retransmission, FALSE) OR COALESCE(tcp_out_of_order, FALSE))"
        .to_string()
}

fn flag_mask(field: &str) -> Option<u8> {
    match field {
        "tcp.flags.fin" => Some(0x01),
        "tcp.flags.syn" => Some(0x02),
        "tcp.flags.rst" | "tcp.flags.reset" => Some(0x04),
        "tcp.flags.psh" => Some(0x08),
        "tcp.flags.ack" => Some(0x10),
        "tcp.flags.urg" => Some(0x20),
        _ => None,
    }
}

impl CmpOp {
    fn as_sql(self) -> &'static str {
        match self {
            CmpOp::Eq => "=",
            CmpOp::Ne => "!=",
            CmpOp::Gt => ">",
            CmpOp::Lt => "<",
            CmpOp::Ge => ">=",
            CmpOp::Le => "<=",
        }
    }
}

fn parse_service_port(value: &str) -> Result<i64, FilterError> {
    let lower = value.to_ascii_lowercase();
    let port = match lower.as_str() {
        "http" => 80,
        "https" => 443,
        "dns" => 53,
        "ssh" => 22,
        "ftp" => 21,
        "smtp" => 25,
        "ntp" => 123,
        "snmp" => 161,
        "syslog" => 514,
        _ => value.parse::<i64>().map_err(|_| FilterError {
            message: format!("unknown service name `{value}`"),
            position: 0,
        })?,
    };
    Ok(port)
}

fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip) as u128,
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn cidr_range(ip: IpAddr, prefix: u8) -> (u128, u128) {
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let max = if width == 32 {
        u32::MAX as u128
    } else {
        u128::MAX
    };
    let value = ip_to_u128(ip);
    if prefix == 0 {
        return (0, max);
    }
    let host_bits = width - prefix as u32;
    let mask = (max << host_bits) & max;
    let host_mask = max >> prefix;
    let start = value & mask;
    let end = start | host_mask;
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_boolean_logic() {
        let compiled = compile("tcp.port == 443 && !(arp || icmp)").unwrap();
        assert!(compiled.sql.contains("ip_proto = 6"));
        assert!(compiled.sql.contains("contains(protocols"));
        assert_eq!(compiled.params.len(), 4);
    }

    #[test]
    fn parses_cidr() {
        let compiled = compile("ip.addr == 10.0.0.0/8").unwrap();
        assert!(compiled.sql.contains("BETWEEN"));
        assert_eq!(compiled.params.len(), 4);
    }

    #[test]
    fn rejects_unknown_field() {
        assert!(compile("ip.srx == 1.2.3.4").is_err());
    }

    #[test]
    fn compiles_bare_protocol_names_locally() {
        let compiled = compile("mysql").unwrap();
        assert_eq!(compiled.sql, "contains(protocols, ?)");
        assert_eq!(compiled.params, vec![Value::Text(":mysql:".into())]);
        assert!(compile("MYSQL && tcp.port == 3306").is_ok());
        let info = compile("info").unwrap();
        assert_eq!(info.sql, "info IS NOT NULL");
    }

    #[test]
    fn compiles_tcp_analysis_filters() {
        for field in [
            "tcp.analysis.retransmission",
            "tcp.analysis.fast_retransmission",
            "tcp.analysis.spurious_retransmission",
            "tcp.analysis.out_of_order",
            "tcp.flags.reset",
        ] {
            assert!(compile(field).is_ok(), "bare {field}");
            let compiled = compile(&format!("{field} == 1")).unwrap();
            assert!(!compiled.sql.is_empty(), "comparison {field}");
        }
        assert!(compile("tcp.analysis.flags == 1").is_ok());
    }

    #[test]
    fn preview_inlines_parameters() {
        let compiled = compile("tcp.port == 80 && http.request.method == \"GET\"").unwrap();
        let preview = compiled.preview_sql("frames", 1000);
        assert!(!preview.contains('?'));
        assert!(preview.contains("src_port = 80"));
        assert!(preview.contains("'GET'"));
        assert!(preview.ends_with("LIMIT 1000"));
    }
}
