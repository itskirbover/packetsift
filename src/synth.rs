//! Synthetic Wireshark-compatible `.pcap` generator and offline evaluation suite.
//!
//! Generates RFC-valid Ethernet II + IPv4 + TCP/UDP + DNS/HTTP/TLS packets so
//! students, recruiters, and CI pipelines can test and benchmark `packetsift`
//! locally with zero root privileges or external capture files.

use std::io::Cursor;
use std::path::Path;
use std::time::Instant;

use crate::detect::{AnalysisReport, DetectorConfig, analyze_summary};
use crate::flow::TrafficSummary;
use crate::packet::{PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_PSH, TCP_SYN, decode_frame};
use crate::pcap::{LINKTYPE_ETHERNET, PcapError, PcapReader, PcapWriter};

/// Supported synthetic traffic capture scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Mixed,
    Benign,
    PortScan,
    Beacon,
    DnsTunnel,
    Dga,
    Secrets,
    Exfil,
}

impl Scenario {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "mixed" | "all" => Some(Scenario::Mixed),
            "benign" | "clean" => Some(Scenario::Benign),
            "portscan" | "scan" => Some(Scenario::PortScan),
            "beacon" | "c2" => Some(Scenario::Beacon),
            "dns-tunnel" | "dnstunnel" | "tunnel" => Some(Scenario::DnsTunnel),
            "dga" => Some(Scenario::Dga),
            "secrets" | "http" => Some(Scenario::Secrets),
            "exfil" | "exfiltration" => Some(Scenario::Exfil),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Scenario::Mixed => "mixed",
            Scenario::Benign => "benign",
            Scenario::PortScan => "portscan",
            Scenario::Beacon => "beacon",
            Scenario::DnsTunnel => "dns-tunnel",
            Scenario::Dga => "dga",
            Scenario::Secrets => "secrets",
            Scenario::Exfil => "exfil",
        }
    }
}

/// Generate a complete standard `.pcap` byte buffer for the chosen scenario.
pub fn generate_pcap_bytes(scenario: Scenario) -> Result<Vec<u8>, PcapError> {
    let mut buf = Vec::new();
    let mut writer = PcapWriter::new(&mut buf, LINKTYPE_ETHERNET)?;
    let base_ts: u32 = 1_760_000_000;

    // Always include realistic baseline benign traffic so detectors must separate
    // signal from noise.
    write_benign_baseline(&mut writer, base_ts)?;

    match scenario {
        Scenario::Benign => {}
        Scenario::PortScan => write_port_scan(&mut writer, base_ts + 40)?,
        Scenario::Beacon => write_c2_beacon(&mut writer, base_ts + 20)?,
        Scenario::DnsTunnel => write_dns_tunnel(&mut writer, base_ts + 30)?,
        Scenario::Dga => write_dga_burst(&mut writer, base_ts + 50)?,
        Scenario::Secrets => write_cleartext_http_secret(&mut writer, base_ts + 60)?,
        Scenario::Exfil => write_exfiltration(&mut writer, base_ts + 70)?,
        Scenario::Mixed => {
            write_port_scan(&mut writer, base_ts + 40)?;
            write_c2_beacon(&mut writer, base_ts + 20)?;
            write_dns_tunnel(&mut writer, base_ts + 30)?;
            write_dga_burst(&mut writer, base_ts + 50)?;
            write_cleartext_http_secret(&mut writer, base_ts + 60)?;
            write_exfiltration(&mut writer, base_ts + 70)?;
        }
    }

    writer.flush()?;
    Ok(buf)
}

/// Write a synthetic `.pcap` capture directly to disk.
pub fn generate_pcap_file<P: AsRef<Path>>(path: P, scenario: Scenario) -> Result<usize, PcapError> {
    let bytes = generate_pcap_bytes(scenario)?;
    std::fs::write(path, &bytes)?;
    Ok(bytes.len())
}

/// Parse a `.pcap` byte slice and run the full `packetsift` analysis pipeline.
pub fn analyze_pcap_bytes(
    source_name: &str,
    bytes: &[u8],
    config: &DetectorConfig,
) -> Result<AnalysisReport, PcapError> {
    let mut reader = PcapReader::new(Cursor::new(bytes))?;
    let link_type = reader.header().network;
    let mut summary = TrafficSummary::default();

    while let Some(rec) = reader.next_packet()? {
        if let Some(pkt) = decode_frame(link_type, rec.timestamp_sec, rec.orig_len, &rec.data) {
            summary.ingest(&pkt);
        }
    }
    Ok(analyze_summary(source_name, &summary, config))
}

/// Results from running the built-in labeled benchmark evaluation suite.
#[derive(Debug, Clone)]
pub struct EvalSummary {
    pub scenarios_run: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub total_packets_processed: usize,
    pub elapsed_ms: f64,
    pub packets_per_sec: f64,
    pub per_scenario: Vec<(String, Vec<String>, Vec<String>, bool)>,
}

/// Execute all labeled benign & attack PCAP scenarios and compute accuracy & throughput.
pub fn run_evaluation(config: &DetectorConfig) -> Result<EvalSummary, PcapError> {
    let cases: &[(Scenario, &[&str])] = &[
        (Scenario::Benign, &[]),
        (Scenario::PortScan, &["PS-001"]),
        (Scenario::Beacon, &["PS-002"]),
        (Scenario::DnsTunnel, &["PS-003"]),
        (Scenario::Dga, &["PS-004"]),
        (Scenario::Secrets, &["PS-005"]),
        (Scenario::Exfil, &["PS-006"]),
        (
            Scenario::Mixed,
            &["PS-001", "PS-002", "PS-003", "PS-004", "PS-005", "PS-006"],
        ),
    ];

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut total_packets = 0usize;
    let mut per_scenario = Vec::new();

    let start = Instant::now();
    for &(scenario, expected_rules) in cases {
        let bytes = generate_pcap_bytes(scenario)?;
        let report = analyze_pcap_bytes(scenario.name(), &bytes, config)?;
        total_packets += report.total_packets;

        let mut actual_set: Vec<String> =
            report.findings.iter().map(|f| f.rule_id.clone()).collect();
        actual_set.sort();
        actual_set.dedup();

        let expected_vec: Vec<String> = expected_rules.iter().map(|s| (*s).to_string()).collect();

        for exp in &expected_vec {
            if actual_set.contains(exp) {
                tp += 1;
            } else {
                fn_count += 1;
            }
        }
        for act in &actual_set {
            if !expected_vec.contains(act) {
                fp += 1;
            }
        }

        let passed = expected_vec == actual_set;
        per_scenario.push((
            scenario.name().to_string(),
            expected_vec,
            actual_set,
            passed,
        ));
    }
    let elapsed_sec = start.elapsed().as_secs_f64().max(1e-6);

    let precision = if tp + fp > 0 {
        (tp as f64) / ((tp + fp) as f64)
    } else {
        1.0
    };
    let recall = if tp + fn_count > 0 {
        (tp as f64) / ((tp + fn_count) as f64)
    } else {
        1.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };

    Ok(EvalSummary {
        scenarios_run: cases.len(),
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn_count,
        precision,
        recall,
        f1,
        total_packets_processed: total_packets,
        elapsed_ms: elapsed_sec * 1000.0,
        packets_per_sec: (total_packets as f64) / elapsed_sec,
        per_scenario,
    })
}

fn write_benign_baseline<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    base_ts: u32,
) -> Result<(), PcapError> {
    let client_a = [10, 0, 1, 15];
    let client_b = [10, 0, 1, 22];
    let dns_srv = [8, 8, 8, 8];

    // Normal DNS lookups (human-readable domains).
    let benign_domains = [
        "github.com",
        "docs.rust-lang.org",
        "api.cloudflare.com",
        "wikipedia.org",
        "news.ycombinator.com",
        "packages.ubuntu.com",
    ];
    for (i, dom) in benign_domains.iter().enumerate() {
        let dns = build_dns_packet(0x1000 + i as u16, false, 0, dom, 1);
        let frame = build_eth_ipv4_udp(client_a, dns_srv, 51000 + i as u16, 53, &dns);
        w.write_packet(base_ts + (i as u32) * 3, 120_000, &frame)?;

        let resp = build_dns_packet(0x1000 + i as u16, true, 0, dom, 1);
        let rframe = build_eth_ipv4_udp(dns_srv, client_a, 53, 51000 + i as u16, &resp);
        w.write_packet(base_ts + (i as u32) * 3, 145_000, &rframe)?;
    }

    // Normal irregular HTTPS web browsing (ClientHello SNI + varied download sizes).
    let web_targets: &[([u8; 4], &str, &[u32])] = &[
        ([140, 82, 112, 4], "github.com", &[1, 4, 19, 67, 130]),
        ([104, 18, 32, 7], "docs.rust-lang.org", &[2, 9, 51, 140]),
        ([151, 101, 1, 69], "wikipedia.org", &[5, 25, 88, 210]),
        ([172, 217, 14, 206], "fonts.google.com", &[7, 13, 95]),
    ];

    for (idx, &(srv_ip, sni, offsets)) in web_targets.iter().enumerate() {
        let cli = if idx % 2 == 0 { client_a } else { client_b };
        for (j, &dt) in offsets.iter().enumerate() {
            let sport = 42000 + (idx as u16) * 20 + j as u16;
            let sni_pkt = build_tls_client_hello(sni);
            let req_frame =
                build_eth_ipv4_tcp(cli, srv_ip, sport, 443, TCP_PSH | TCP_ACK, &sni_pkt);
            w.write_packet(base_ts + dt, 200_000, &req_frame)?;

            // Larger inbound web response (typical client downloads > uploads).
            let resp_payload = vec![0x17u8; 1100 + j * 120];
            let resp_frame =
                build_eth_ipv4_tcp(srv_ip, cli, 443, sport, TCP_PSH | TCP_ACK, &resp_payload);
            w.write_packet(base_ts + dt, 260_000, &resp_frame)?;
        }
    }

    // Normal plaintext HTTP health check without credentials.
    let ok_http = b"GET /healthz HTTP/1.1\r\nHost: status.internal.local\r\nUser-Agent: uptime-check/1.0\r\n\r\n";
    let hframe = build_eth_ipv4_tcp(
        client_b,
        [10, 0, 1, 5],
        49111,
        80,
        TCP_PSH | TCP_ACK,
        ok_http,
    );
    w.write_packet(base_ts + 12, 50_000, &hframe)?;

    Ok(())
}

fn write_port_scan<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let scanner = [10, 0, 1, 99];
    let target = [10, 0, 1, 10];
    let ports: [u16; 24] = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306,
        3389, 5432, 5900, 6379, 8080, 8443,
    ];
    for (i, &port) in ports.iter().enumerate() {
        let frame = build_eth_ipv4_tcp(scanner, target, 55000 + i as u16, port, TCP_SYN, b"");
        w.write_packet(start_ts, (i as u32) * 15_000, &frame)?;
    }
    Ok(())
}

fn write_c2_beacon<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let infected = [10, 0, 1, 44];
    let c2_srv = [198, 51, 100, 77];
    // 14 callbacks at 30-second intervals with ~5% deterministic jitter.
    let jitters_usec: [i64; 14] = [
        400_000, -700_000, 900_000, -500_000, 200_000, -800_000, 600_000, -300_000, 1_100_000,
        -600_000, 500_000, -400_000, 700_000, -200_000,
    ];
    for (i, &jit) in jitters_usec.iter().enumerate() {
        let total_usec = (start_ts as i64 + (i as i64) * 30) * 1_000_000 + jit;
        let ts_s = (total_usec / 1_000_000) as u32;
        let ts_u = (total_usec % 1_000_000) as u32;
        let sni_pkt = build_tls_client_hello("cdn-sync.telemetry-updates.net");
        let frame = build_eth_ipv4_tcp(
            infected,
            c2_srv,
            48000 + i as u16,
            443,
            TCP_PSH | TCP_ACK,
            &sni_pkt,
        );
        w.write_packet(ts_s, ts_u, &frame)?;
    }
    Ok(())
}

fn write_dns_tunnel<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let infected = [10, 0, 1, 44];
    let dns_srv = [8, 8, 8, 8];
    let encoded_chunks = [
        "7f3a9c2e1b4d8f0a6c5e2b9d4f1a8c",
        "e4b91d7a3c8f2e6b0d5a9c1f4e7b2a",
        "2d8c5f1a9e3b7d4c6a0f8e2b5c9d1a",
        "9a1f6c3e8b2d5a7c0e4f9b1d6a3c8e",
        "4c7e2a9f1d6b8c3e5a0f2d9b4c7e1a",
        "b5d19e4a7c2f8b3d6e0a1c9f5b2d8e",
        "8e3c6a1f9d4b2e7c5a0f8d3b1c6e9a",
        "1f9b4d7e2a6c8f3b5d0e9a1c4f7b2e",
        "6a2e8c5f1b9d4a7e3c0f6b2d8e5a1c",
        "d3f71b9e4c6a2d8f5b0e3a9c7d1f4b",
        "5b8d2f6a9c1e4b7d3f0a8c5e2b9d6a",
        "c9e47a1f3d8b5c2e6a0f9d4b1c7e3a",
    ];
    for (i, chunk) in encoded_chunks.iter().enumerate() {
        let qname = format!("{chunk}.t1.exfil-cdn.org");
        let dns = build_dns_packet(0x4000 + i as u16, false, 0, &qname, 16); // TXT
        let frame = build_eth_ipv4_udp(infected, dns_srv, 56000 + i as u16, 53, &dns);
        w.write_packet(start_ts + i as u32, 300_000, &frame)?;
    }
    Ok(())
}

fn write_dga_burst<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let infected = [10, 0, 1, 61];
    let dns_srv = [8, 8, 8, 8];
    let dga_domains = [
        "xk9qzv7mwb3p1t.net",
        "qzwxkj8v4m2p9n.biz",
        "v7x3q9k2m8z5b1.top",
        "j8f4k9q2x7v3z1.xyz",
        "p3z9x7v2k4m8q6.info",
        "w6k2z8x4v9q1m3.cc",
    ];
    for (i, dom) in dga_domains.iter().enumerate() {
        let q = build_dns_packet(0x5000 + i as u16, false, 0, dom, 1);
        let qf = build_eth_ipv4_udp(infected, dns_srv, 57000 + i as u16, 53, &q);
        w.write_packet(start_ts + i as u32, 100_000, &qf)?;

        // NXDOMAIN response (RCODE = 3)
        let r = build_dns_packet(0x5000 + i as u16, true, 3, dom, 1);
        let rf = build_eth_ipv4_udp(dns_srv, infected, 53, 57000 + i as u16, &r);
        w.write_packet(start_ts + i as u32, 140_000, &rf)?;
    }
    Ok(())
}

fn write_cleartext_http_secret<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let client = [10, 0, 1, 30];
    let portal = [10, 0, 1, 5];
    let payload = b"POST /api/v1/login HTTP/1.1\r\nHost: legacy-admin.corp.local\r\nAuthorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=admin&password=SuperSecret123";
    let frame = build_eth_ipv4_tcp(client, portal, 52100, 80, TCP_PSH | TCP_ACK, payload);
    w.write_packet(start_ts, 500_000, &frame)?;
    Ok(())
}

fn write_exfiltration<W: std::io::Write>(
    w: &mut PcapWriter<W>,
    start_ts: u32,
) -> Result<(), PcapError> {
    let staging = [10, 0, 1, 88];
    let drop_srv = [203, 0, 113, 200];
    // Upload ~160 KiB outbound in 120 packets with only tiny ACKs coming back.
    let chunk = vec![0x58u8; 1380];
    for i in 0..120u32 {
        let frame = build_eth_ipv4_tcp(staging, drop_srv, 59123, 8443, TCP_PSH | TCP_ACK, &chunk);
        w.write_packet(start_ts + i / 20, (i % 20) * 40_000, &frame)?;
        if i % 10 == 0 {
            let ack = build_eth_ipv4_tcp(drop_srv, staging, 8443, 59123, TCP_ACK, b"");
            w.write_packet(start_ts + i / 20, (i % 20) * 40_000 + 5_000, &ack)?;
        }
    }
    Ok(())
}

/// Construct a valid Ethernet II + IPv4 + TCP frame.
pub fn build_eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(54 + payload.len());
    frame.extend_from_slice(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
    frame.extend_from_slice(&[0x00, 0x5e, 0x4d, 0x3c, 0x2b, 0x1a]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let ip_total_len = (20 + 20 + payload.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame.extend_from_slice(payload);
    frame
}

/// Construct a valid Ethernet II + IPv4 + UDP frame.
pub fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42 + payload.len());
    frame.extend_from_slice(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
    frame.extend_from_slice(&[0x00, 0x5e, 0x4d, 0x3c, 0x2b, 0x1a]);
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
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut udp = [0u8; 8];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(payload);
    frame
}

/// Construct a valid RFC 1035 DNS query or response payload.
pub fn build_dns_packet(
    tx_id: u16,
    is_response: bool,
    rcode: u8,
    qname: &str,
    qtype: u16,
) -> Vec<u8> {
    let mut dns = Vec::with_capacity(32 + qname.len());
    dns.extend_from_slice(&tx_id.to_be_bytes());
    let flags: u16 = if is_response {
        0x8180 | ((rcode & 0x0f) as u16)
    } else {
        0x0100
    };
    dns.extend_from_slice(&flags.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    dns.extend_from_slice(&0u16.to_be_bytes()); // ancount
    dns.extend_from_slice(&0u16.to_be_bytes()); // nscount
    dns.extend_from_slice(&0u16.to_be_bytes()); // arcount

    for label in qname.trim_end_matches('.').split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&qtype.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    dns
}

/// Construct a minimal TLS 1.2 ClientHello record carrying an SNI extension.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let host = sni.as_bytes();
    let list_len = (1 + 2 + host.len()) as u16;
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0x00);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn ipv4_checksum(header: &[u8; 20]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
