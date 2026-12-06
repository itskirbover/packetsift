//! Pure-Rust, zero-copy-friendly decoders for link-layer, network, transport,
//! and application-layer protocols commonly observed in network forensics.

use std::fmt;
use std::net::Ipv4Addr;

use crate::pcap::{LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW};

/// Standard IP protocol numbers.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// TCP control flag bitmasks.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

/// Transport-layer protocol and parsed header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Other(u8),
}

/// Parsed TCP header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

impl TcpHeader {
    pub fn is_syn(&self) -> bool {
        (self.flags & TCP_SYN) != 0
    }

    pub fn is_ack(&self) -> bool {
        (self.flags & TCP_ACK) != 0
    }

    pub fn is_fin(&self) -> bool {
        (self.flags & TCP_FIN) != 0
    }

    pub fn is_rst(&self) -> bool {
        (self.flags & TCP_RST) != 0
    }

    pub fn is_syn_only(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN
    }

    pub fn is_null_scan(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN | TCP_PSH | TCP_URG)) == 0
    }

    pub fn is_xmas_scan(&self) -> bool {
        (self.flags & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG)
    }

    pub fn flags_string(&self) -> String {
        let mut s = String::new();
        if self.is_syn() {
            s.push('S');
        }
        if self.is_ack() {
            s.push('A');
        }
        if self.is_fin() {
            s.push('F');
        }
        if self.is_rst() {
            s.push('R');
        }
        if (self.flags & TCP_PSH) != 0 {
            s.push('P');
        }
        if (self.flags & TCP_URG) != 0 {
            s.push('U');
        }
        if s.is_empty() {
            s.push_str("NONE");
        }
        s
    }
}

/// Parsed UDP header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
}

/// High-level decoded packet representation.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedPacket {
    pub timestamp_sec: f64,
    pub wire_len: u32,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub protocol: u8,
    pub transport: Transport,
    pub payload: Vec<u8>,
}

impl DecodedPacket {
    pub fn src_port(&self) -> Option<u16> {
        match self.transport {
            Transport::Tcp(t) => Some(t.src_port),
            Transport::Udp(u) => Some(u.src_port),
            Transport::Other(_) => None,
        }
    }

    pub fn dst_port(&self) -> Option<u16> {
        match self.transport {
            Transport::Tcp(t) => Some(t.dst_port),
            Transport::Udp(u) => Some(u.dst_port),
            Transport::Other(_) => None,
        }
    }

    pub fn proto_name(&self) -> &'static str {
        match self.protocol {
            PROTO_TCP => "TCP",
            PROTO_UDP => "UDP",
            PROTO_ICMP => "ICMP",
            _ => "OTHER",
        }
    }
}

impl fmt::Display for DecodedPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.transport {
            Transport::Tcp(t) => write!(
                f,
                "{}:{} -> {}:{} TCP [{}] ({}B)",
                self.src_ip,
                t.src_port,
                self.dst_ip,
                t.dst_port,
                t.flags_string(),
                self.payload.len()
            ),
            Transport::Udp(u) => write!(
                f,
                "{}:{} -> {}:{} UDP ({}B)",
                self.src_ip,
                u.src_port,
                self.dst_ip,
                u.dst_port,
                self.payload.len()
            ),
            Transport::Other(p) => write!(
                f,
                "{} -> {} IP_PROTO({}) ({}B)",
                self.src_ip,
                self.dst_ip,
                p,
                self.payload.len()
            ),
        }
    }
}

/// Decode a raw link-layer frame from a PCAP record into a `DecodedPacket`.
///
/// Returns `None` for non-IPv4 traffic (such as ARP or IPv6) or truncated frames.
pub fn decode_frame(
    link_type: u32,
    timestamp_sec: f64,
    wire_len: u32,
    frame: &[u8],
) -> Option<DecodedPacket> {
    let ip_slice = extract_ipv4_slice(link_type, frame)?;
    decode_ipv4(timestamp_sec, wire_len, ip_slice)
}

/// Strip the link-layer header (Ethernet II with optional 802.1Q VLAN tags,
/// Linux SLL, or raw IP) and return the inner IPv4 packet slice.
fn extract_ipv4_slice(link_type: u32, frame: &[u8]) -> Option<&[u8]> {
    match link_type {
        LINKTYPE_RAW => Some(frame),
        LINKTYPE_ETHERNET => {
            if frame.len() < 14 {
                return None;
            }
            let mut offset = 12;
            let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
            offset += 2;

            // Unwrap 802.1Q / 802.1ad VLAN tags (up to 2 levels).
            for _ in 0..2 {
                if ethertype == 0x8100 || ethertype == 0x88a8 {
                    if frame.len() < offset + 4 {
                        return None;
                    }
                    ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
                    offset += 4;
                } else {
                    break;
                }
            }

            if ethertype == 0x0800 {
                Some(&frame[offset..])
            } else {
                None
            }
        }
        LINKTYPE_LINUX_SLL => {
            if frame.len() < 16 {
                return None;
            }
            let proto = u16::from_be_bytes([frame[14], frame[15]]);
            if proto == 0x0800 {
                Some(&frame[16..])
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Decode an IPv4 packet and its inner TCP/UDP transport header.
pub fn decode_ipv4(timestamp_sec: f64, wire_len: u32, data: &[u8]) -> Option<DecodedPacket> {
    if data.len() < 20 {
        return None;
    }
    let version = data[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let packet_end = if total_len >= ihl && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };

    let ttl = data[8];
    let protocol = data[9];
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let l4 = &data[ihl..packet_end];

    let (transport, payload) = match protocol {
        PROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || l4.len() < data_offset {
                return None;
            }
            let flags = l4[13];
            let window = u16::from_be_bytes([l4[14], l4[15]]);
            let tcp = TcpHeader {
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
            };
            (Transport::Tcp(tcp), l4[data_offset..].to_vec())
        }
        PROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let length = u16::from_be_bytes([l4[4], l4[5]]);
            let udp_end = if (length as usize) >= 8 && (length as usize) <= l4.len() {
                length as usize
            } else {
                l4.len()
            };
            let udp = UdpHeader {
                src_port,
                dst_port,
                length,
            };
            (Transport::Udp(udp), l4[8..udp_end].to_vec())
        }
        other => (Transport::Other(other), l4.to_vec()),
    };

    Some(DecodedPacket {
        timestamp_sec,
        wire_len,
        src_ip,
        dst_ip,
        ttl,
        protocol,
        transport,
        payload,
    })
}

/// Parsed DNS query or response metadata (RFC 1035).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub qname: String,
    pub qtype: u16,
}

impl DnsMessage {
    /// True if the DNS response returned `NXDOMAIN` (RCODE = 3).
    pub fn is_nxdomain(&self) -> bool {
        self.is_response && self.rcode == 3
    }

    /// Human-readable query type label.
    pub fn qtype_name(&self) -> &'static str {
        match self.qtype {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            10 => "NULL",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            255 => "ANY",
            _ => "OTHER",
        }
    }
}

/// Parse a DNS message from a UDP (or TCP-unwrapped) payload.
pub fn parse_dns(payload: &[u8]) -> Option<DnsMessage> {
    if payload.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);

    if qdcount == 0 {
        return None;
    }

    let (qname, next_offset) = decode_dns_name(payload, 12)?;
    if qname.is_empty() || payload.len() < next_offset + 4 {
        return None;
    }

    let qtype = u16::from_be_bytes([payload[next_offset], payload[next_offset + 1]]);
    Some(DnsMessage {
        tx_id,
        is_response,
        rcode,
        qdcount,
        ancount,
        qname: qname.to_ascii_lowercase(),
        qtype,
    })
}

/// Decode a length-prefixed RFC 1035 domain name starting at `start_offset`.
///
/// Guards against cyclic compression pointers, reserved RFC 1035 label type bits,
/// and FQDNs exceeding the RFC 1035 253-character maximum length.
pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut visited_offsets = Vec::new();
    let mut offset = start_offset;
    let mut jumped = false;
    let mut end_offset = start_offset;
    let mut total_len = 0usize;

    loop {
        if offset >= packet.len() || visited_offsets.contains(&offset) {
            return None;
        }
        visited_offsets.push(offset);
        let len = packet[offset];

        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }

        // Compression pointer (top two bits set: 0b11xx_xxxx).
        if (len & 0xc0) == 0xc0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (packet[offset + 1] as usize);
            if ptr >= packet.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }

        // Reject reserved RFC 1035 label types (0b01 and 0b10).
        if (len & 0xc0) != 0 {
            return None;
        }

        let label_len = len as usize;
        let start = offset + 1;
        let end = start + label_len;
        if end > packet.len() {
            return None;
        }
        total_len += label_len + usize::from(!labels.is_empty());
        if total_len > 253 {
            return None;
        }
        let label = String::from_utf8_lossy(&packet[start..end]).into_owned();
        labels.push(label);
        offset = end;
    }

    Some((labels.join("."), end_offset))
}

/// Parsed HTTP/1.x request metadata extracted from a plaintext TCP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub authorization: Option<String>,
    pub body_preview: String,
}

/// Parse an HTTP/1.x request from a plaintext TCP payload if present.
pub fn parse_http_request(payload: &[u8]) -> Option<HttpRequest> {
    if payload.len() < 12 {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;

    let valid_method = matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    );
    if !valid_method || !version.starts_with("HTTP/") {
        return None;
    }

    let mut host = None;
    let mut user_agent = None;
    let mut authorization = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let val = val.trim().to_string();
            match name.to_ascii_lowercase().as_str() {
                "host" => host = Some(val),
                "user-agent" => user_agent = Some(val),
                "authorization" => authorization = Some(val),
                _ => {}
            }
        }
    }

    let body_preview = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.chars().take(256).collect())
        .unwrap_or_default();

    Some(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        host,
        user_agent,
        authorization,
        body_preview,
    })
}

/// Extract the plaintext Server Name Indication (SNI) hostname from a TLS
/// ClientHello handshake record, if present.
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: ContentType=0x16 (Handshake), Version (2B), Length (2B)
    if payload.len() < 43 || payload[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = (5 + record_len).min(payload.len());
    let hs = &payload[5..record_end];

    // Handshake header: HandshakeType=0x01 (ClientHello), Length (3B)
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }

    // Skip: handshake header (4B) + client version (2B) + random (32B) = 38B
    let mut idx = 38;
    // Session ID
    if idx >= hs.len() {
        return None;
    }
    let sid_len = hs[idx] as usize;
    idx += 1 + sid_len;

    // Cipher suites
    if idx + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[idx], hs[idx + 1]]) as usize;
    idx += 2 + cs_len;

    // Compression methods
    if idx >= hs.len() {
        return None;
    }
    let comp_len = hs[idx] as usize;
    idx += 1 + comp_len;

    // Extensions total length
    if idx + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[idx], hs[idx + 1]]) as usize;
    idx += 2;
    let ext_end = (idx + ext_total).min(hs.len());

    while idx + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[idx], hs[idx + 1]]);
        let ext_len = u16::from_be_bytes([hs[idx + 2], hs[idx + 3]]) as usize;
        idx += 4;
        if idx + ext_len > ext_end {
            break;
        }
        // Extension 0x0000 = server_name (SNI)
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = hs[idx + 2];
            let name_len = u16::from_be_bytes([hs[idx + 3], hs[idx + 4]]) as usize;
            if name_type == 0 && idx + 5 + name_len <= ext_end {
                let sni = std::str::from_utf8(&hs[idx + 5..idx + 5 + name_len]).ok()?;
                return Some(sni.to_ascii_lowercase());
            }
        }
        idx += ext_len;
    }
    None
}

