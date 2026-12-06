# packetsift

**Zero-dependency, offline PCAP network threat, C2 beaconing, and DNS/DGA anomaly analyzer written in pure Rust.**

`packetsift` parses raw `.pcap` files from scratch (no `libpcap`, no `serde`, no external crates, `#![forbid(unsafe_code)]`), reconstructs service flows and application metadata (DNS, HTTP, TLS SNI), and combines deterministic detection rules with explainable statistical & ML models to surface real-world network attacks — with **zero cloud APIs, zero external servers, and zero root privileges required**.

---

## Why `packetsift`?

Most network intrusion detection setups require heavy appliances, root packet-capture daemons, or opaque ML pipelines. `packetsift` is a single self-contained CLI built to make network forensics and detection engineering approachable, auditable, and fast:

- **Pure-Rust Binary Protocol Parsing**: Reads little-endian & big-endian libpcap captures (microsecond `0xa1b2c3d4` and nanosecond `0xa1b23c4d`), unwraps Ethernet II / 802.1Q VLAN / Linux SLL / Raw IP frames, and decodes IPv4, TCP, UDP, DNS (RFC 1035 with cyclic-pointer protection), HTTP/1.x requests, and TLS ClientHello SNI.
- **Explainable Offline ML & Statistics**: Every ML-driven alert outputs its exact per-feature log-odds or component breakdown — no black boxes:
  - **DGA Classifier**: Logistic regression over Shannon entropy, character-bigram surprise, consonant clustering, digit density, and label length (with cloud/CDN, punycode, and hyphenated-domain false-positive guards).
  - **C2 Beaconing Scorer**: Sub-second TCP burst coalescing followed by inter-arrival time (IAT) Coefficient of Variation (CV), IQR jitter stability, and payload-size consistency.
  - **Exfiltration Outlier Detector**: Robust Median Absolute Deviation (MAD) modified Z-score over directional outbound byte volume and outbound/inbound asymmetry.
- **Built-in Synthetic PCAP Lab**: Generates Wireshark-compatible `.pcap` captures for benign and attack scenarios (`generate`, `demo`, `eval`) so anyone can test and benchmark locally in one command.
- **Multi-Format Reporting**: Terminal text, JSON, **SARIF 2.1.0** (for GitHub Code Scanning / CI gates via `--fail-on`), and a self-contained dark-mode **HTML dashboard** with inline SVG charts.

---

## Architecture

```text
  .pcap file / synthetic stream
               │
               ▼
    ┌─────────────────────┐
    │  src/pcap.rs        │  Little/big-endian reader & Wireshark-compatible writer
    └──────────┬──────────┘  (nanosecond timestamps, strict 16 MiB record cap)
               ▼
    ┌─────────────────────┐
    │  src/packet.rs      │  Ethernet/VLAN/SLL → IPv4 → TCP/UDP → DNS / HTTP / TLS SNI
    └──────────┬──────────┘
               ▼
    ┌─────────────────────┐
    │  src/flow.rs        │  5-tuple service flows, scan profiles, DNS/HTTP/volume maps
    └──────────┬──────────┘
               ▼
    ┌─────────────────────┐
    │  src/ml.rs          │  Explainable DGA logistic model, Beacon CV/IQR scorer, MAD Z-score
    └──────────┬──────────┘
               ▼
    ┌─────────────────────┐
    │  src/detect.rs      │  MITRE ATT&CK-mapped rules PS-001 through PS-006
    └──────────┬──────────┘
               ▼
    ┌─────────────────────┐
    │  src/report.rs      │  Terminal text │ JSON │ SARIF 2.1.0 │ Self-contained HTML
    └─────────────────────┘
```

---

## Detection Rules & MITRE ATT&CK Coverage

| Rule ID | Detection | MITRE ATT&CK | Signal / Model |
| :--- | :--- | :--- | :--- |
| `PS-001` | Port Scan & Network Sweep | `T1046` | Vertical SYN scans, FIN/NULL/Xmas stealth probes, horizontal host sweeps, SYN/ACK response ratio |
| `PS-002` | Periodic C2 Beaconing | `T1071.001` | Sub-second burst coalescing + IAT Coefficient of Variation (CV), IQR jitter ratio, payload-size consistency, TLS SNI attribution |
| `PS-003` | DNS Tunneling / Exfiltration | `T1071.004` | Unique high-entropy subdomain fan-out per base domain, label length, TXT/NULL query ratio |
| `PS-004` | Domain Generation Algorithm (DGA) | `T1568.002` | Logistic-regression lexical classifier (Shannon entropy, bigram surprise, consonant runs, digit ratio) + NXDOMAIN correlation |
| `PS-005` | Cleartext Credentials & Secrets | `T1552.001` | Plaintext HTTP Basic Auth, Bearer tokens, and credential parameters in query strings or request bodies |
| `PS-006` | Asymmetric Outbound Exfiltration | `T1048` | Robust MAD modified Z-score outlier detection on outbound bytes and outbound/inbound byte ratio |

---

## Quick Start

Requires only a standard Rust toolchain (`cargo`, Rust 1.85+ / Edition 2024). Zero crates are downloaded.

```bash
# 1. Clone and build
git clone https://github.com/itskirbover/packetsift.git
cd packetsift
cargo build --release

# 2. Run an instant offline demo (generates a mixed attack PCAP in memory and analyzes it)
cargo run --release -- demo

# 3. Run the built-in labeled benchmark & accuracy evaluation suite
cargo run --release -- eval

# 4. Generate a Wireshark-compatible synthetic PCAP and analyze it into an offline HTML dashboard
cargo run --release -- generate capture.pcap --scenario mixed
cargo run --release -- inspect capture.pcap --limit 15
cargo run --release -- analyze capture.pcap --format html --output report.html

# 5. Use in CI pipelines with SARIF 2.1.0 and severity exit-code gating (exit 2 on threshold hit)
cargo run --release -- analyze examples/sample-mixed.pcap --format sarif --output findings.sarif --fail-on high
```

### Sample Output (`packetsift demo`)

```text
=== packetsift Analysis Report ===
Source       : synthetic-mixed-demo.pcap
Traffic      : 240 packets | 198.4 KiB | 409.68s | 64 flows
App Layer    : 24 DNS queries | 2 HTTP requests
Findings     : 6

1. [CRITICAL] PS-003 (T1071.004) — Suspected DNS Tunneling / Exfiltration (confidence: 99%)
   Endpoints : 10.0.1.44 -> exfil-cdn.org
   Summary   : 10.0.1.44 queried 12 unique high-entropy subdomains under exfil-cdn.org (avg entropy 4.05, max label 30 chars)
   ML Signals: shannon_entropy=3.97 (+1.57), bigram_surprise=0.27 (+1.23), digit_ratio=0.50 (+1.40), label_length=32.00 (+3.08)

2. [HIGH] PS-004 (T1568.002) — Domain Generation Algorithm (DGA) Activity (confidence: 99%)
   Endpoints : 10.0.1.61 -> 6 algorithmic domains
   Summary   : 10.0.1.61 queried 6 ML-flagged DGA-like domains (avg p=0.95, 6 NXDOMAINs)
   ML Signals: shannon_entropy=3.81 (+1.39), bigram_surprise=0.89 (+4.09), max_consonant_run=6.00 (+2.16)
...
```

---

## Offline Evaluation & Performance

Running `cargo run --release -- eval` exercises all 8 labeled benign and attack PCAP scenarios end-to-end (PCAP write → binary parse → L2–L7 decode → flow aggregation → ML scoring → rule detection):

```text
=== packetsift Offline Evaluation Suite ===
[PASS] scenario=benign      expected=[] actual=[]
[PASS] scenario=portscan    expected=["PS-001"] actual=["PS-001"]
[PASS] scenario=beacon      expected=["PS-002"] actual=["PS-002"]
[PASS] scenario=dns-tunnel  expected=["PS-003"] actual=["PS-003"]
[PASS] scenario=dga         expected=["PS-004"] actual=["PS-004"]
[PASS] scenario=secrets     expected=["PS-005"] actual=["PS-005"]
[PASS] scenario=exfil       expected=["PS-006"] actual=["PS-006"]
[PASS] scenario=mixed       expected=["PS-001", "PS-002", "PS-003", "PS-004", "PS-005", "PS-006"] actual=["PS-001", "PS-002", "PS-003", "PS-004", "PS-005", "PS-006"]

TP=12 FP=0 FN=0 | Precision=100.0% Recall=100.0% F1=100.0%
Throughput: 750 packets in 1.57 ms (~478,000 pkt/s)
```

---

## Included Examples

- [`examples/sample-mixed.pcap`](./examples/sample-mixed.pcap) — Realistic synthetic mixed capture (openable directly in Wireshark or `tcpdump -r`)
- [`examples/sample-findings.json`](./examples/sample-findings.json) — Structured JSON output with ML feature attributions
- [`examples/sample-findings.sarif`](./examples/sample-findings.sarif) — SARIF 2.1.0 report ready for GitHub Code Scanning

---

## Testing & Quality

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

- **18 unit & integration tests** covering PCAP endianness & nanosecond headers, malformed record length bounds, cyclic DNS compression pointers, VLAN unwrapping, TLS SNI extraction, TCP burst coalescing for C2 beacons, CDN/punycode/hyphenated DGA false-positive guards, RFC 8259 JSON control-char escaping, HTML XSS escaping, and end-to-end CLI exit codes.
- **`unsafe_code = "forbid"`** enforced at the crate level in `Cargo.toml`.

## License

MIT — see [LICENSE](./LICENSE).
