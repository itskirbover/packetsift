use std::net::Ipv4Addr;

use packetsift::detect::{DetectorConfig, analyze_summary};
use packetsift::flow::TrafficSummary;
use packetsift::ml::{modified_z_scores, score_beaconing, score_domain, shannon_entropy};
use packetsift::packet::{
    DecodedPacket, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_PSH, TCP_SYN, TcpHeader, Transport, UdpHeader,
};

fn make_tcp_pkt(
    ts: f64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: Vec<u8>,
) -> DecodedPacket {
    let wire_len = (54 + payload.len()) as u32;
    DecodedPacket {
        timestamp_sec: ts,
        wire_len,
        src_ip,
        dst_ip,
        ttl: 64,
        protocol: PROTO_TCP,
        transport: Transport::Tcp(TcpHeader {
            src_port,
            dst_port,
            seq: 1,
            ack: 0,
            flags,
            window: 65535,
        }),
        payload,
    }
}

fn make_dns_query_pkt(
    ts: f64,
    client: Ipv4Addr,
    server: Ipv4Addr,
    qname: &str,
    qtype: u16,
) -> DecodedPacket {
    let mut dns = vec![0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in qname.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&qtype.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());

    let wire_len = (42 + dns.len()) as u32;
    DecodedPacket {
        timestamp_sec: ts,
        wire_len,
        src_ip: client,
        dst_ip: server,
        ttl: 64,
        protocol: PROTO_UDP,
        transport: Transport::Udp(UdpHeader {
            src_port: 53000,
            dst_port: 53,
            length: (8 + dns.len()) as u16,
        }),
        payload: dns,
    }
}

#[test]
fn dga_classifier_separates_benign_and_random_domains() {
    for benign in [
        "github.com",
        "google.com",
        "stackoverflow.com",
        "cloudflare.com",
        "wikipedia.org",
    ] {
        let s = score_domain(benign);
        assert!(
            s.probability < 0.45,
            "expected benign domain {benign} to score low, got {:.3}",
            s.probability
        );
    }

    for dga in [
        "xk9qzv7mwb3p1t.net",
        "qzwxkj8v4m2p9n.biz",
        "v7x3q9k2m8z5b1.top",
        "j8f4k9q2x7v3z1.xyz",
    ] {
        let s = score_domain(dga);
        assert!(
            s.probability >= 0.65,
            "expected DGA domain {dga} to score high, got {:.3}",
            s.probability
        );
        assert!(!s.contributions.is_empty());
    }
}

#[test]
fn dga_classifier_avoids_false_positives_on_cdn_hyphenated_and_punycode() {
    for benign in [
        "static-assets-us-east-1.example.com",
        "cloud-storage-v2.net",
        "d111111abcdef8.cloudfront.net",
        "xn--bcher-kva.example",
        "my-project-docs-portal.org",
    ] {
        let s = score_domain(benign);
        assert!(
            s.probability < 0.50,
            "expected benign/CDN/punycode domain {benign} to stay below DGA threshold, got {:.3}",
            s.probability
        );
    }
}

#[test]
fn beacon_scorer_identifies_jittered_periodic_callbacks() {
    // 30-second beacon with +/- 1.5s jitter (5%)
    let ts: Vec<f64> = (0..12)
        .map(|i| 1000.0 + (i as f64) * 30.0 + if i % 2 == 0 { 1.2 } else { -1.1 })
        .collect();
    let sizes = vec![128usize; 12];
    let b = score_beaconing(&ts, &sizes).expect("should score periodic beacon");
    assert!(
        b.score >= 0.80,
        "expected high beacon score, got {:.3}",
        b.score
    );
    assert!(b.jitter_cv < 0.15);

    // Random human browsing intervals
    let human_ts = vec![
        1000.0, 1002.0, 1045.0, 1046.5, 1180.0, 1185.0, 1520.0, 1524.0,
    ];
    let human_sizes = vec![50, 1200, 420, 80, 1400, 210, 900, 60];
    let h = score_beaconing(&human_ts, &human_sizes).expect("should compute score");
    assert!(
        h.score < 0.65,
        "expected bursty human browsing to score low, got {:.3}",
        h.score
    );
}

#[test]
fn beacon_scorer_coalesces_tcp_handshake_bursts() {
    // Each 30-second C2 callback emits SYN (+0.00s), PSH+ACK (+0.02s), and FIN (+0.05s).
    let mut ts = Vec::new();
    let mut sizes = Vec::new();
    for i in 0..10 {
        let base = 2000.0 + (i as f64) * 30.0 + if i % 2 == 0 { 0.8 } else { -0.6 };
        ts.push(base);
        sizes.push(0);
        ts.push(base + 0.02);
        sizes.push(144);
        ts.push(base + 0.05);
        sizes.push(0);
    }

    let b = score_beaconing(&ts, &sizes).expect("should detect beacon despite handshake burst");
    assert_eq!(b.interval_count, 9);
    assert!(
        (b.mean_interval_sec - 30.0).abs() < 1.0,
        "expected ~30s interval after burst coalescing, got {:.2}",
        b.mean_interval_sec
    );
    assert!(
        b.score >= 0.80,
        "expected high beacon score, got {:.3}",
        b.score
    );
}

#[test]
fn entropy_and_modified_zscore_work_as_expected() {
    assert!(shannon_entropy("aaaaaaaa") < 0.01);
    assert!(shannon_entropy("4f8a9c1e2b7d6a0f3e9b5c8d") > 3.5);

    let vals = vec![1000.0, 1200.0, 950.0, 1100.0, 1050.0, 250_000.0];
    let zs = modified_z_scores(&vals);
    assert!(
        zs[5] > 10.0,
        "expected large outlier Z-score, got {}",
        zs[5]
    );
    assert!(zs[0].abs() < 2.0);
}

#[test]
fn detectors_fire_on_portscan_c2_dns_tunnel_dga_and_cleartext_auth() {
    let mut summary = TrafficSummary::default();
    let attacker = Ipv4Addr::new(10, 0, 0, 99);
    let victim = Ipv4Addr::new(10, 0, 0, 10);
    let c2 = Ipv4Addr::new(198, 51, 100, 42);
    let dns_srv = Ipv4Addr::new(8, 8, 8, 8);

    // 1. Vertical SYN port scan (25 ports)
    for port in 20..45u16 {
        summary.ingest(&make_tcp_pkt(
            100.0 + (port as f64) * 0.02,
            attacker,
            victim,
            40000 + port,
            port,
            TCP_SYN,
            vec![],
        ));
    }

    // 2. C2 beaconing every 20s with small jitter
    for i in 0..10 {
        let jitter = if i % 2 == 0 { 0.8 } else { -0.7 };
        summary.ingest(&make_tcp_pkt(
            200.0 + (i as f64) * 20.0 + jitter,
            victim,
            c2,
            50000 + i as u16,
            8443,
            TCP_PSH | TCP_ACK,
            vec![0x41; 96],
        ));
    }

    // 3. DNS tunneling (10 high-entropy TXT subdomains)
    let chunks = [
        "9f8e7d6c5b4a3210fedcba9876",
        "1a2b3c4d5e6f708192a3b4c5d6",
        "a9b8c7d6e5f403122134455667",
        "7c8d9e0f1a2b3c4d5e6f7a8b9c",
        "f1e2d3c4b5a69788796a5b4c3d",
        "3e4f5a6b7c8d9e0f123456789a",
        "b2c3d4e5f6a7b8c9d0e1f2a3b4",
        "6d7e8f9a0b1c2d3e4f5a6b7c8d",
        "c1d2e3f4a5b6c7d8e9f0a1b2c3",
        "4a5b6c7d8e9f0a1b2c3d4e5f6a",
    ];
    for (i, chunk) in chunks.iter().enumerate() {
        summary.ingest(&make_dns_query_pkt(
            300.0 + i as f64,
            victim,
            dns_srv,
            &format!("{chunk}.exfil-tunnel.biz"),
            16,
        ));
    }

    // 4. DGA domains
    for (i, d) in [
        "xk9qzv7mwb3p1t.net",
        "qzwxkj8v4m2p9n.biz",
        "v7x3q9k2m8z5b1.top",
        "j8f4k9q2x7v3z1.xyz",
    ]
    .iter()
    .enumerate()
    {
        summary.ingest(&make_dns_query_pkt(400.0 + i as f64, victim, dns_srv, d, 1));
    }

    // 5. Plaintext HTTP Basic Auth
    let http = b"GET /admin HTTP/1.1\r\nHost: internal.corp\r\nAuthorization: Basic YWRtaW46czNjcjN0\r\n\r\n";
    summary.ingest(&make_tcp_pkt(
        500.0,
        victim,
        Ipv4Addr::new(10, 0, 0, 50),
        51234,
        80,
        TCP_PSH | TCP_ACK,
        http.to_vec(),
    ));

    let report = analyze_summary("unit-test.pcap", &summary, &DetectorConfig::default());
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"PS-001"), "missing PS-001 in {rules:?}");
    assert!(rules.contains(&"PS-002"), "missing PS-002 in {rules:?}");
    assert!(rules.contains(&"PS-003"), "missing PS-003 in {rules:?}");
    assert!(rules.contains(&"PS-004"), "missing PS-004 in {rules:?}");
    assert!(rules.contains(&"PS-005"), "missing PS-005 in {rules:?}");
}
