use std::io::Cursor;
use std::net::Ipv4Addr;

use packetsift::packet::{
    PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN, Transport, decode_frame, parse_dns, parse_http_request,
    parse_tls_sni,
};
use packetsift::pcap::{Endianness, LINKTYPE_ETHERNET, PcapReader, PcapWriter};

fn build_eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: &[u8],
    vlan_tag: Option<u16>,
) -> Vec<u8> {
    let mut frame = Vec::new();
    // Ethernet dst/src MAC
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    if let Some(vid) = vlan_tag {
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    let ip_total_len = (20 + 20 + payload.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    frame.extend_from_slice(&ip);

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame.extend_from_slice(payload);
    frame
}

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0x11; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let udp_len = (8 + payload.len()) as u16;
    let ip_total_len = 20 + udp_len;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    frame.extend_from_slice(&ip);

    let mut udp = [0u8; 8];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn pcap_roundtrip_little_endian() {
    let mut buf = Vec::new();
    let frame = build_eth_ipv4_tcp(
        [10, 0, 0, 5],
        [93, 184, 216, 34],
        54321,
        443,
        TCP_SYN,
        b"",
        None,
    );
    {
        let mut writer = PcapWriter::new(&mut buf, LINKTYPE_ETHERNET).unwrap();
        writer.write_packet(1_700_000_000, 250_000, &frame).unwrap();
        writer.flush().unwrap();
    }

    let reader = PcapReader::new(Cursor::new(buf)).unwrap();
    assert_eq!(reader.header().endianness, Endianness::Little);
    assert_eq!(reader.header().network, LINKTYPE_ETHERNET);

    let (_, packets) = reader.read_all().unwrap();
    assert_eq!(packets.len(), 1);
    assert!((packets[0].timestamp_sec - 1_700_000_000.25).abs() < 1e-6);

    let decoded = decode_frame(
        LINKTYPE_ETHERNET,
        packets[0].timestamp_sec,
        packets[0].orig_len,
        &packets[0].data,
    )
    .expect("should decode IPv4/TCP frame");
    assert_eq!(decoded.src_ip, Ipv4Addr::new(10, 0, 0, 5));
    assert_eq!(decoded.dst_ip, Ipv4Addr::new(93, 184, 216, 34));
    match decoded.transport {
        Transport::Tcp(tcp) => {
            assert_eq!(tcp.src_port, 54321);
            assert_eq!(tcp.dst_port, 443);
            assert!(tcp.is_syn_only());
        }
        other => panic!("expected TCP, got {other:?}"),
    }
}

#[test]
fn pcap_big_endian_header_parses() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&0xa1b2c3d4u32.to_be_bytes());
    raw.extend_from_slice(&2u16.to_be_bytes());
    raw.extend_from_slice(&4u16.to_be_bytes());
    raw.extend_from_slice(&[0u8; 8]);
    raw.extend_from_slice(&65535u32.to_be_bytes());
    raw.extend_from_slice(&LINKTYPE_ETHERNET.to_be_bytes());

    let reader = PcapReader::new(Cursor::new(raw)).unwrap();
    assert_eq!(reader.header().endianness, Endianness::Big);
    assert_eq!(reader.header().version_major, 2);
    assert_eq!(reader.header().version_minor, 4);
}

#[test]
fn vlan_tagged_ethernet_frame_decodes() {
    let frame = build_eth_ipv4_tcp(
        [192, 168, 1, 10],
        [10, 10, 0, 2],
        40000,
        80,
        TCP_SYN | TCP_ACK,
        b"hello",
        Some(42),
    );
    let pkt = decode_frame(LINKTYPE_ETHERNET, 10.0, frame.len() as u32, &frame).unwrap();
    assert_eq!(pkt.src_ip, Ipv4Addr::new(192, 168, 1, 10));
    assert_eq!(pkt.dst_port(), Some(80));
    assert_eq!(pkt.payload, b"hello");
}

#[test]
fn dns_query_decodes_labels_and_qtype() {
    let mut dns = vec![
        0x12, 0x34, // tx_id
        0x01, 0x00, // standard query
        0x00, 0x01, // qdcount = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in ["api", "example", "com"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&16u16.to_be_bytes()); // TXT
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN

    let frame = build_eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 55555, 53, &dns);
    let pkt = decode_frame(LINKTYPE_ETHERNET, 1.0, frame.len() as u32, &frame).unwrap();
    let msg = parse_dns(&pkt.payload).expect("valid DNS query");
    assert_eq!(msg.qname, "api.example.com");
    assert_eq!(msg.qtype_name(), "TXT");
    assert!(!msg.is_response);
}

#[test]
fn http_request_parses_headers_and_auth() {
    let raw = b"POST /login HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQ=\r\nUser-Agent: curl/8.5\r\n\r\nuser=admin";
    let req = parse_http_request(raw).expect("valid HTTP request");
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/login");
    assert_eq!(req.host.as_deref(), Some("intranet.local"));
    assert_eq!(
        req.authorization.as_deref(),
        Some("Basic YWRtaW46cGFzc3dvcmQ=")
    );
    assert_eq!(req.body_preview, "user=admin");
}

#[test]
fn tls_client_hello_extracts_sni() {
    let host = b"cdn.updates-example.net";
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // extension: server_name
    sni_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0xaa; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // cipher suite
    body.push(0x01); // compression len
    body.push(0x00); // null compression
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);

    assert_eq!(
        parse_tls_sni(&record).as_deref(),
        Some("cdn.updates-example.net")
    );
}

#[test]
fn pcap_nanosecond_timestamps_and_oversized_record_rejection() {
    // Little-endian nanosecond PCAP header (0xa1b23c4d -> 4d 3c b2 a1)
    let mut raw = Vec::new();
    raw.extend_from_slice(&0xa1b23c4du32.to_le_bytes());
    raw.extend_from_slice(&2u16.to_le_bytes());
    raw.extend_from_slice(&4u16.to_le_bytes());
    raw.extend_from_slice(&[0u8; 8]);
    raw.extend_from_slice(&65535u32.to_le_bytes());
    raw.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());

    let frame = build_eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, TCP_SYN, b"", None);
    raw.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    raw.extend_from_slice(&500_000_000u32.to_le_bytes()); // 0.5 seconds in nanoseconds
    raw.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    raw.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    raw.extend_from_slice(&frame);

    let mut reader = PcapReader::new(Cursor::new(raw)).unwrap();
    assert!(reader.header().nanosecond_resolution);
    let pkt = reader.next_packet().unwrap().unwrap();
    assert!(
        (pkt.timestamp_sec - 1_700_000_000.5).abs() < 1e-6,
        "expected .5s nanosecond timestamp, got {}",
        pkt.timestamp_sec
    );

    // Malformed record claiming 500 MiB incl_len must fail without OOM.
    let mut bad = Vec::new();
    bad.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    bad.extend_from_slice(&2u16.to_le_bytes());
    bad.extend_from_slice(&4u16.to_le_bytes());
    bad.extend_from_slice(&[0u8; 8]);
    bad.extend_from_slice(&u32::MAX.to_le_bytes());
    bad.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    bad.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    bad.extend_from_slice(&0u32.to_le_bytes());
    bad.extend_from_slice(&(500 * 1024 * 1024u32).to_le_bytes());
    bad.extend_from_slice(&(500 * 1024 * 1024u32).to_le_bytes());

    let mut bad_reader = PcapReader::new(Cursor::new(bad)).unwrap();
    assert!(bad_reader.next_packet().is_err());
}

#[test]
fn dns_decoder_rejects_cyclic_pointers_and_reserved_label_bits() {
    // Self-referential DNS compression pointer at offset 12 -> 0xc00c
    let mut cyclic = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    cyclic.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    assert!(parse_dns(&cyclic).is_none());

    // Reserved label type 0b01xxxxxx (0x41)
    let mut reserved = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    reserved.extend_from_slice(&[0x41, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
    assert!(parse_dns(&reserved).is_none());
}
