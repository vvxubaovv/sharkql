//! Read raw packet bytes directly from classic pcap or pcapng files while
//! tshark emits only the metadata fields SharkQL stores. This avoids asking
//! tshark to serialize a full EK/PDML tree (and a hex copy of every byte) for
//! every packet during import.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{anyhow, Context, Result};

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        let bytes = [bytes[0], bytes[1]];
        match self {
            Endian::Little => u16::from_le_bytes(bytes),
            Endian::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        let bytes = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        }
    }
}

enum Format {
    Pcap { endian: Endian },
    PcapNg { endian: Endian },
}

pub(crate) struct CaptureFrameReader {
    reader: BufReader<File>,
    format: Format,
    interfaces: Vec<u32>,
    block: Vec<u8>,
}

impl CaptureFrameReader {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open capture {}", path.display()))?;
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .context("read capture file header")?;
        match magic {
            [0xD4, 0xC3, 0xB2, 0xA1] => {
                skip_exact(&mut reader, 20)?;
                Ok(Self {
                    reader,
                    format: Format::Pcap {
                        endian: Endian::Little,
                    },
                    interfaces: Vec::new(),
                    block: Vec::new(),
                })
            }
            [0xA1, 0xB2, 0xC3, 0xD4] => {
                skip_exact(&mut reader, 20)?;
                Ok(Self {
                    reader,
                    format: Format::Pcap {
                        endian: Endian::Big,
                    },
                    interfaces: Vec::new(),
                    block: Vec::new(),
                })
            }
            [0x4D, 0x3C, 0xB2, 0xA1] => {
                skip_exact(&mut reader, 20)?;
                Ok(Self {
                    reader,
                    format: Format::Pcap {
                        endian: Endian::Little,
                    },
                    interfaces: Vec::new(),
                    block: Vec::new(),
                })
            }
            [0xA1, 0xB2, 0x3C, 0x4D] => {
                skip_exact(&mut reader, 20)?;
                Ok(Self {
                    reader,
                    format: Format::Pcap {
                        endian: Endian::Big,
                    },
                    interfaces: Vec::new(),
                    block: Vec::new(),
                })
            }
            [0x0A, 0x0D, 0x0D, 0x0A] => {
                let mut length_bytes = [0u8; 4];
                let mut byte_order_magic = [0u8; 4];
                reader.read_exact(&mut length_bytes)?;
                reader.read_exact(&mut byte_order_magic)?;
                let endian = match byte_order_magic {
                    [0x4D, 0x3C, 0x2B, 0x1A] => Endian::Little,
                    [0x1A, 0x2B, 0x3C, 0x4D] => Endian::Big,
                    _ => return Err(anyhow!("invalid pcapng byte-order magic")),
                };
                let total_length = endian.u32(&length_bytes) as usize;
                if total_length < 28 {
                    return Err(anyhow!("invalid pcapng section header length {total_length}"));
                }
                skip_exact(&mut reader, total_length - 12)?;
                Ok(Self {
                    reader,
                    format: Format::PcapNg { endian },
                    interfaces: Vec::new(),
                    block: Vec::new(),
                })
            }
            _ => Err(anyhow!("unsupported capture format (expected pcap or pcapng)")),
        }
    }

    /// Read the next captured frame in file order. Returns `None` at EOF.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>> {
        match self.format {
            Format::Pcap { endian } => {
                let mut header = [0u8; 16];
                if !read_exact_or_eof(&mut self.reader, &mut header)? {
                    return Ok(None);
                }
                let included_length = endian.u32(&header[8..12]) as usize;
                if included_length > 64 * 1024 * 1024 {
                    return Err(anyhow!(
                        "pcap packet length {included_length} exceeds limit"
                    ));
                }
                let mut data = vec![0u8; included_length];
                self.reader
                    .read_exact(&mut data)
                    .context("read pcap packet data")?;
                Ok(Some(data))
            }
            Format::PcapNg { mut endian } => loop {
                let mut type_bytes = [0u8; 4];
                if !read_exact_or_eof(&mut self.reader, &mut type_bytes)? {
                    return Ok(None);
                }
                let is_section_header = type_bytes == [0x0A, 0x0D, 0x0D, 0x0A];
                let mut length_bytes = [0u8; 4];
                self.reader.read_exact(&mut length_bytes)?;
                let mut already_read_body = 0usize;
                if is_section_header {
                    let mut byte_order_magic = [0u8; 4];
                    self.reader.read_exact(&mut byte_order_magic)?;
                    endian = match byte_order_magic {
                        [0x4D, 0x3C, 0x2B, 0x1A] => Endian::Little,
                        [0x1A, 0x2B, 0x3C, 0x4D] => Endian::Big,
                        _ => return Err(anyhow!("invalid pcapng byte-order magic")),
                    };
                    self.format = Format::PcapNg { endian };
                    self.interfaces.clear();
                    already_read_body = 4;
                }
                let block_length = endian.u32(&length_bytes) as usize;
                if block_length < 12 || block_length > 64 * 1024 * 1024 {
                    return Err(anyhow!("invalid pcapng block length {block_length}"));
                }
                let body_length = block_length - 12;
                if body_length < already_read_body {
                    return Err(anyhow!("invalid pcapng block body length"));
                }
                let bytes_to_read = body_length - already_read_body;
                self.block.resize(bytes_to_read, 0);
                self.reader
                    .read_exact(&mut self.block)
                    .context("read pcapng block body")?;
                skip_exact(&mut self.reader, 4)?;
                if is_section_header {
                    continue;
                }
                let block_type = endian.u32(&type_bytes);
                let body = &self.block[..];
                match block_type {
                    // Interface Description Block.
                    1 => {
                        if body.len() < 8 {
                            return Err(anyhow!("truncated pcapng interface block"));
                        }
                        let _linktype = endian.u16(&body[0..2]);
                        let snap_length = endian.u32(&body[4..8]);
                        self.interfaces.push(snap_length);
                    }
                    // Enhanced Packet Block or obsolete Packet Block.
                    2 | 6 => {
                        if body.len() < 20 {
                            return Err(anyhow!("truncated pcapng packet block"));
                        }
                        let captured_length = endian.u32(&body[12..16]) as usize;
                        if captured_length > body.len() - 20 {
                            return Err(anyhow!("truncated pcapng captured packet data"));
                        }
                        return Ok(Some(body[20..20 + captured_length].to_vec()));
                    }
                    // Simple Packet Block.
                    3 => {
                        if body.len() < 4 {
                            return Err(anyhow!("truncated pcapng simple packet block"));
                        }
                        let original_length = endian.u32(&body[0..4]) as usize;
                        let snap_length = self.interfaces.first().copied().unwrap_or(0) as usize;
                        let captured_length = if snap_length == 0 {
                            original_length
                        } else {
                            original_length.min(snap_length)
                        };
                        if captured_length > body.len() - 4 {
                            return Err(anyhow!("truncated pcapng simple packet data"));
                        }
                        return Ok(Some(body[4..4 + captured_length].to_vec()));
                    }
                    _ => {}
                }
            },
        }
    }
}

fn skip_exact(reader: &mut impl Read, mut length: usize) -> Result<()> {
    let mut buffer = [0u8; 4096];
    while length > 0 {
        let chunk = length.min(buffer.len());
        reader.read_exact(&mut buffer[..chunk])?;
        length -= chunk;
    }
    Ok(())
}

fn read_exact_or_eof(reader: &mut impl Read, buffer: &mut [u8]) -> Result<bool> {
    let mut read = 0;
    while read < buffer.len() {
        match reader.read(&mut buffer[read..])? {
            0 if read == 0 => return Ok(false),
            0 => return Err(anyhow!("unexpected end of capture file")),
            count => read += count,
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(bytes).unwrap();
        file.flush().unwrap();
        file
    }

    #[test]
    fn reads_classic_pcap_packets() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 20]);
        for packet in [b"abc".as_slice(), b"hello"] {
            bytes.extend_from_slice(&[0u8; 8]);
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(packet);
        }
        let file = temp_file(&bytes);
        let mut reader = CaptureFrameReader::open(file.path()).unwrap();
        assert_eq!(reader.next_frame().unwrap().unwrap(), b"abc");
        assert_eq!(reader.next_frame().unwrap().unwrap(), b"hello");
        assert!(reader.next_frame().unwrap().is_none());
    }

    #[test]
    fn reads_pcapng_enhanced_and_simple_packets() {
        fn block(block_type: u32, body: &[u8]) -> Vec<u8> {
            let mut padded_body = body.to_vec();
            while padded_body.len() % 4 != 0 {
                padded_body.push(0);
            }
            let total = 12 + padded_body.len();
            let mut out = Vec::new();
            out.extend_from_slice(&block_type.to_le_bytes());
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(&padded_body);
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out
        }
        let mut bytes = Vec::new();
        // Section Header Block: type + length + byte-order magic + version +
        // section length + trailing length.
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.push(0x0A);
        bytes.push(0x0D);
        bytes.push(0x0D);
        bytes.push(0x0A);
        bytes.extend_from_slice(&((12 + shb.len()) as u32).to_le_bytes());
        bytes.extend_from_slice(&shb);
        bytes.extend_from_slice(&((12 + shb.len()) as u32).to_le_bytes());
        // Interface Description Block with snaplen 0 (unlimited).
        let mut idb = Vec::new();
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&block(1, &idb));
        // Enhanced Packet Block.
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(b"abc");
        bytes.extend_from_slice(&block(6, &epb));
        // Simple Packet Block.
        let mut spb = Vec::new();
        spb.extend_from_slice(&5u32.to_le_bytes());
        spb.extend_from_slice(b"hello");
        bytes.extend_from_slice(&block(3, &spb));

        let file = temp_file(&bytes);
        let mut reader = CaptureFrameReader::open(file.path()).unwrap();
        assert_eq!(reader.next_frame().unwrap().unwrap(), b"abc");
        assert_eq!(reader.next_frame().unwrap().unwrap(), b"hello");
        assert!(reader.next_frame().unwrap().is_none());
    }
}
