//! Parse tshark's PDML (Packet Details Markup Language) into a flat tree.
//!
//! PDML carries the same nested protocol/field structure Wireshark renders,
//! plus `pos`/`size` byte offsets used to highlight the hex view.

use anyhow::{Context as _, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use sharkql_api::{ExactDetail, ExactItem};

#[derive(Default)]
struct Node {
    name: String,
    label: String,
    value: String,
    pos: u32,
    size: u32,
    is_proto: bool,
    hidden: bool,
    children: Vec<Node>,
}

impl Node {
    fn from_start(start: &BytesStart<'_>) -> Self {
        let mut node = Node {
            name: String::new(),
            ..Node::default()
        };
        let tag = String::from_utf8_lossy(start.name().as_ref()).to_string();
        node.is_proto = tag == "proto";
        node.name = tag;

        let mut showname = String::new();
        let mut show = String::new();
        for attribute in start.attributes().flatten() {
            let key = String::from_utf8_lossy(attribute.key.as_ref()).to_string();
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map(|value| value.to_string())
                .unwrap_or_default();
            match key.as_str() {
                "name" if node.is_proto => node.name = value,
                "name" => node.name = value,
                "showname" => showname = value,
                "show" => show = value,
                "pos" => node.pos = value.parse().unwrap_or(0),
                "size" => node.size = value.parse().unwrap_or(0),
                "hide" => node.hidden = value.eq_ignore_ascii_case("yes"),
                _ => {}
            }
        }

        if node.is_proto {
            node.label = if showname.is_empty() {
                node.name.to_ascii_uppercase()
            } else {
                showname
            };
        } else {
            let (label, inline_value) = match showname.split_once(": ") {
                Some((label, value)) => (label.to_string(), value.to_string()),
                None => (showname, String::new()),
            };
            node.label = if label.is_empty() {
                node.name.clone()
            } else {
                label
            };
            node.value = if !show.is_empty() { show } else { inline_value };
        }
        node
    }
}

/// Parse a PDML document for one frame.
pub fn parse(xml: &str, frame_no: i64, raw: Vec<u8>) -> Result<ExactDetail> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Node> = Vec::new();
    let mut roots: Vec<Node> = Vec::new();

    loop {
        match reader.read_event().context("read PDML event")? {
            Event::Start(start) => stack.push(Node::from_start(&start)),
            Event::Empty(start) => {
                let node = Node::from_start(&start);
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    roots.push(node);
                }
            }
            Event::End(_) => {
                if let Some(node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        roots.push(node);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let mut protocols = Vec::new();
    for root in &roots {
        collect_protocols(root, &mut protocols);
    }

    let mut items = Vec::new();
    let mut active: Vec<(u64, u64, u16)> = Vec::new();
    for protocol in protocols {
        if protocol.hidden || protocol.name == "geninfo" {
            continue;
        }
        let start = u64::from(protocol.pos);
        let end = start + u64::from(protocol.size);
        let has_range = protocol.size > 0;
        // PDML protocols are siblings ordered by dissector nesting. Attach a
        // protocol under the deepest previous protocol whose byte range starts
        // at or before it. The end is inclusive because a payload dissector
        // often starts exactly at the transport header's end.
        while let Some((parent_start, parent_end, _)) = active.last().copied() {
            if start >= parent_start && (!has_range || start <= parent_end) {
                break;
            }
            active.pop();
        }
        let level = active.last().map(|(_, _, level)| level + 1).unwrap_or(0);
        if has_range {
            active.push((start, end, level));
        }
        items.push(ExactItem {
            depth: level,
            label: protocol.label.clone(),
            value: String::new(),
            pos: protocol.pos,
            size: protocol.size,
            is_proto: true,
        });
        for child in &protocol.children {
            flatten_fields(child, level + 1, &mut items);
        }
    }

    // PDML is produced from a one-frame temp pcap, so tshark numbers it as
    // frame 1. Restore the original frame number shown in the protocol header.
    if let Some(frame_proto) = items.first_mut().filter(|item| item.is_proto) {
        if let Some(colon) = frame_proto.label.find(':') {
            if frame_proto.label.starts_with("Frame ") {
                frame_proto.label = format!("Frame {frame_no}{}", &frame_proto.label[colon..]);
            }
        }
    }
    for item in &mut items {
        if item.label == "Frame Number" {
            item.value = frame_no.to_string();
        }
    }

    Ok(ExactDetail {
        frame_no,
        items,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_pdml_and_restores_frame_number() {
        let xml = r#"<pdml><packet>
            <proto name="geninfo" showname="General information">
              <field name="num" showname="Number: 1" show="1" size="0" pos="0"/>
            </proto>
            <proto name="frame" showname="Frame 1: Packet, 10 bytes">
              <field name="frame.number" showname="Frame Number: 1" show="1" size="0" pos="0"/>
              <field name="eth.dst" showname="Destination: aa:bb" show="aa:bb" size="6" pos="0">
                <field name="eth.dst.ig" showname=".... ..0. = IG bit: Individual" show="0" size="1" pos="0"/>
              </field>
            </proto>
        </packet></pdml>"#;
        let parsed = parse(xml, 4, vec![1, 2, 3]).unwrap();
        assert_eq!(parsed.items[0].label, "Frame 4: Packet, 10 bytes");
        assert_eq!(parsed.items[0].depth, 0);
        let number = parsed
            .items
            .iter()
            .find(|item| item.label == "Frame Number")
            .unwrap();
        assert_eq!(number.value, "4");
        let destination = parsed
            .items
            .iter()
            .find(|item| item.label == "Destination")
            .unwrap();
        assert_eq!((destination.pos, destination.size), (0, 6));
        assert!(parsed
            .items
            .iter()
            .any(|item| item.label == "Frame 4: Packet, 10 bytes"));
    }

    #[test]
    fn nests_sibling_protocols_by_byte_range() {
        let xml = r#"<pdml><packet>
            <proto name="frame" showname="Frame 1" pos="0" size="100">
              <field name="frame.number" showname="Frame Number: 1" show="1" size="0" pos="0"/>
            </proto>
            <proto name="eth" showname="Ethernet II" pos="0" size="14"/>
            <proto name="ip" showname="Internet Protocol" pos="14" size="20"/>
            <proto name="tcp" showname="TCP" pos="34" size="20"/>
            <proto name="http" showname="HTTP" pos="54" size="46"/>
        </packet></pdml>"#;
        let parsed = parse(xml, 1, Vec::new()).unwrap();
        let depth = |label: &str| {
            parsed
                .items
                .iter()
                .find(|item| item.label == label)
                .map(|item| item.depth)
                .unwrap()
        };
        assert_eq!(depth("Frame 1"), 0);
        assert_eq!(depth("Ethernet II"), 1);
        assert_eq!(depth("Internet Protocol"), 2);
        assert_eq!(depth("TCP"), 3);
        assert_eq!(depth("HTTP"), 4);
    }
}

fn collect_protocols<'a>(node: &'a Node, protocols: &mut Vec<&'a Node>) {
    if node.is_proto {
        protocols.push(node);
        return;
    }
    for child in &node.children {
        collect_protocols(child, protocols);
    }
}

fn flatten_fields(node: &Node, depth: u16, items: &mut Vec<ExactItem>) {
    if node.hidden || node.name == "geninfo" || node.is_proto {
        return;
    }
    if !node.label.is_empty() {
        items.push(ExactItem {
            depth,
            label: node.label.clone(),
            value: node.value.clone(),
            pos: node.pos,
            size: node.size,
            is_proto: false,
        });
    }
    for child in &node.children {
        flatten_fields(child, depth.saturating_add(1), items);
    }
}
