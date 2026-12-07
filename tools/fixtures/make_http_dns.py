#!/usr/bin/env python3
"""Generate tests/fixtures/http_dns.pcap (8 packets, Ethernet/IPv4/TCP/UDP).

Usage:
    python tools/fixtures/make_http_dns.py [output.pcap]

No third-party dependencies. Checksums are computed for IPv4/TCP/UDP so the
capture is accepted by tshark/Wireshark without checksum warnings.
"""

import struct
import sys
from pathlib import Path

CLIENT_MAC = bytes.fromhex("001122334455")
SERVER_MAC = bytes.fromhex("66778899aabb")
CLIENT_IP = "10.0.0.1"
SERVER_IP = "93.184.216.34"
CPORT = 49152
SPORT = 80


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1, ttl: int = 64) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, ident, 0x4000, ttl, proto, 0,
        bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))),
    )
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
        flags: int, payload: bytes = b"", window: int = 64240) -> bytes:
    offset = 5 << 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset, flags, window, 0, 0)
    pseudo = (bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
              + struct.pack("!BBH", 0, 6, len(hdr) + len(payload)))
    hdr = hdr[:16] + struct.pack("!H", csum(pseudo + hdr + payload)) + hdr[18:]
    return hdr + payload


def eth(src_mac: bytes, dst_mac: bytes, payload: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + payload


def frame(src_ip: str, dst_ip: str, src_mac: bytes, dst_mac: bytes,
          sport: int, dport: int, seq: int, ack: int, flags: int,
          payload: bytes = b"") -> bytes:
    return eth(src_mac, dst_mac, ipv4(src_ip, dst_ip, 6,
               tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload)))


def udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = (bytes(map(int, src_ip.split("."))) + bytes(map(int, dst_ip.split(".")))
              + struct.pack("!BBH", 0, 17, 8 + len(payload)))
    chk = csum(pseudo + hdr + payload)
    return hdr[:6] + struct.pack("!H", chk) + payload


def dns_query(qname: str = "example.com") -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return header + q + struct.pack("!HH", 1, 1)


def build() -> list[tuple[bytes, float]]:
    request = (b"GET /index.html HTTP/1.1\r\n"
               b"Host: example.com\r\n"
               b"User-Agent: SharkQL/0.1\r\n"
               b"Accept: */*\r\n\r\n")
    response = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                b"Content-Length: 13\r\n"
                b"Server: sharkql-test\r\n\r\n"
                b"Hello, world!")

    packets: list[tuple[bytes, float]] = []
    cseq, sseq = 1000, 5000
    packets.append((frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC, CPORT, SPORT, cseq, 0, 0x02), 1700000000.0))
    packets.append((frame(SERVER_IP, CLIENT_IP, SERVER_MAC, CLIENT_MAC, SPORT, CPORT, sseq, cseq + 1, 0x12), 1700000000.010))
    cseq += 1
    sseq += 1
    packets.append((frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC, CPORT, SPORT, cseq, sseq, 0x10), 1700000000.020))
    packets.append((frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC, CPORT, SPORT, cseq, sseq, 0x18, request), 1700000000.030))
    cseq += len(request)
    packets.append((frame(SERVER_IP, CLIENT_IP, SERVER_MAC, CLIENT_MAC, SPORT, CPORT, sseq, cseq, 0x18, response), 1700000000.100))
    sseq += len(response)
    packets.append((frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC, CPORT, SPORT, cseq, sseq, 0x11), 1700000000.120))
    packets.append((frame(SERVER_IP, CLIENT_IP, SERVER_MAC, CLIENT_MAC, SPORT, CPORT, sseq, cseq + 1, 0x11), 1700000000.130))

    dns = dns_query()
    packets.append((
        eth(CLIENT_MAC, SERVER_MAC,
            ipv4(CLIENT_IP, "8.8.8.8", 17,
                 udp(CLIENT_IP, "8.8.8.8", 5353, 53, dns), ident=7)),
        1700000000.200,
    ))
    return packets


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "tests/fixtures/http_dns.pcap"
    out.parent.mkdir(parents=True, exist_ok=True)
    packets = build()
    with out.open("wb") as f:
        f.write(struct.pack("!IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for data, ts in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("!IIII", sec, usec, len(data), len(data)))
            f.write(data)
    print(f"wrote {len(packets)} packets to {out}")


if __name__ == "__main__":
    main()
