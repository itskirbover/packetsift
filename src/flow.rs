//! Network flow, host, DNS, HTTP, and TLS session aggregation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::packet::{
    DecodedPacket, DnsMessage, HttpRequest, PROTO_TCP, PROTO_UDP, Transport, parse_dns,
    parse_http_request, parse_tls_sni,
};

/// Unidirectional destination-service flow key `(src_ip, dst_ip, dst_port, proto)`.
///
/// Grouping by destination port rather than ephemeral client port lets us track
/// repeated C2 callbacks across separate short-lived TCP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceFlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub protocol: u8,
}

/// Aggregated statistics for a `(src_ip -> dst_ip:dst_port)` communication pair.
#[derive(Debug, Clone)]
pub struct ServiceFlow {
    pub key: ServiceFlowKey,
    pub packet_count: usize,
    pub total_bytes: u64,
    pub payload_bytes: u64,
    pub first_seen: f64,
    pub last_seen: f64,
    pub timestamps: Vec<f64>,
    pub payload_sizes: Vec<usize>,
    pub syn_count: usize,
    pub ack_count: usize,
    pub rst_count: usize,
    pub fin_count: usize,
    pub observed_hosts: BTreeSet<String>,
}

impl ServiceFlow {
    fn new(key: ServiceFlowKey, ts: f64) -> Self {
        Self {
            key,
            packet_count: 0,
            total_bytes: 0,
            payload_bytes: 0,
            first_seen: ts,
            last_seen: ts,
            timestamps: Vec::new(),
            payload_sizes: Vec::new(),
            syn_count: 0,
            ack_count: 0,
            rst_count: 0,
            fin_count: 0,
            observed_hosts: BTreeSet::new(),
        }
    }

    /// Duration between first and last packet in seconds.
    pub fn duration_sec(&self) -> f64 {
        (self.last_seen - self.first_seen).max(0.0)
    }
}

/// Per-source scan tracking metrics.
#[derive(Debug, Clone, Default)]
pub struct ScanProfile {
    pub syn_targets: BTreeMap<Ipv4Addr, BTreeSet<u16>>,
    pub stealth_targets: BTreeMap<Ipv4Addr, BTreeSet<u16>>,
    pub syn_only_packets: usize,
    pub syn_ack_responses: usize,
}

/// Observed DNS activity for a `(client_ip, base_domain)` pair.
#[derive(Debug, Clone, Default)]
pub struct DomainStats {
    pub total_queries: usize,
    pub unique_subdomains: BTreeSet<String>,
    pub txt_or_null_queries: usize,
    pub max_label_len: usize,
    pub sample_qnames: Vec<String>,
}

/// Observed HTTP request record attached to source/destination metadata.
#[derive(Debug, Clone)]
pub struct ObservedHttp {
    pub timestamp_sec: f64,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub request: HttpRequest,
}

/// Observed DNS record attached to client/resolver metadata.
#[derive(Debug, Clone)]
pub struct ObservedDns {
    pub timestamp_sec: f64,
    pub client_ip: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub message: DnsMessage,
}

/// Bidirectional byte totals for `(host_a, host_b)` directed from `src -> dst`.
#[derive(Debug, Clone, Default)]
pub struct PairVolume {
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
    pub outbound_packets: usize,
    pub inbound_packets: usize,
}

/// Full summary of all flows, DNS queries, HTTP requests, and host volumes
/// extracted from a packet stream.
#[derive(Debug, Clone, Default)]
pub struct TrafficSummary {
    pub total_packets: usize,
    pub total_bytes: u64,
    pub start_time: Option<f64>,
    pub end_time: Option<f64>,
    pub flows: BTreeMap<ServiceFlowKey, ServiceFlow>,
    pub scan_profiles: BTreeMap<Ipv4Addr, ScanProfile>,
    pub dns_events: Vec<ObservedDns>,
    pub dns_by_client_domain: BTreeMap<(Ipv4Addr, String), DomainStats>,
    pub nxdomain_by_client: BTreeMap<Ipv4Addr, Vec<String>>,
    pub http_events: Vec<ObservedHttp>,
    pub pair_volumes: BTreeMap<(Ipv4Addr, Ipv4Addr), PairVolume>,
}

impl TrafficSummary {
    /// Ingest a decoded packet and update all flow, DNS, HTTP, TLS, and volume tables.
    pub fn ingest(&mut self, pkt: &DecodedPacket) {
        self.total_packets += 1;
        self.total_bytes += pkt.wire_len as u64;
        self.start_time = Some(
            self.start_time
                .map_or(pkt.timestamp_sec, |t| t.min(pkt.timestamp_sec)),
        );
        self.end_time = Some(
            self.end_time
                .map_or(pkt.timestamp_sec, |t| t.max(pkt.timestamp_sec)),
        );

        // Track directional pair volume for exfiltration analysis.
        let out_entry = self
            .pair_volumes
            .entry((pkt.src_ip, pkt.dst_ip))
            .or_default();
        out_entry.outbound_bytes += pkt.wire_len as u64;
        out_entry.outbound_packets += 1;

        let rev_entry = self
            .pair_volumes
            .entry((pkt.dst_ip, pkt.src_ip))
            .or_default();
        rev_entry.inbound_bytes += pkt.wire_len as u64;
        rev_entry.inbound_packets += 1;

        // Track service flow for TCP and UDP.
        if let Some(dst_port) = pkt.dst_port() {
            let key = ServiceFlowKey {
                src_ip: pkt.src_ip,
                dst_ip: pkt.dst_ip,
                dst_port,
                protocol: pkt.protocol,
            };
            let flow = self
                .flows
                .entry(key)
                .or_insert_with(|| ServiceFlow::new(key, pkt.timestamp_sec));
            flow.packet_count += 1;
            flow.total_bytes += pkt.wire_len as u64;
            flow.payload_bytes += pkt.payload.len() as u64;
            flow.first_seen = flow.first_seen.min(pkt.timestamp_sec);
            flow.last_seen = flow.last_seen.max(pkt.timestamp_sec);
            flow.timestamps.push(pkt.timestamp_sec);
            flow.payload_sizes.push(pkt.payload.len());

            if let Transport::Tcp(tcp) = pkt.transport {
                if tcp.is_syn() {
                    flow.syn_count += 1;
                }
                if tcp.is_ack() {
                    flow.ack_count += 1;
                }
                if tcp.is_rst() {
                    flow.rst_count += 1;
                }
                if tcp.is_fin() {
                    flow.fin_count += 1;
                }

                // Scan tracking.
                if tcp.is_syn_only() {
                    let sp = self.scan_profiles.entry(pkt.src_ip).or_default();
                    sp.syn_only_packets += 1;
                    sp.syn_targets
                        .entry(pkt.dst_ip)
                        .or_default()
                        .insert(tcp.dst_port);
                } else if tcp.is_null_scan() || tcp.is_xmas_scan() || (tcp.is_fin() && !tcp.is_ack())
                {
                    let sp = self.scan_profiles.entry(pkt.src_ip).or_default();
                    sp.stealth_targets
                        .entry(pkt.dst_ip)
                        .or_default()
                        .insert(tcp.dst_port);
                } else if tcp.is_syn() && tcp.is_ack() {
                    // Response back to the scanner (dst_ip is the original initiator).
                    let sp = self.scan_profiles.entry(pkt.dst_ip).or_default();
                    sp.syn_ack_responses += 1;
                }

                // Application layer extraction for TCP.
                if !pkt.payload.is_empty() {
                    if let Some(sni) = parse_tls_sni(&pkt.payload) {
                        flow.observed_hosts.insert(sni);
                    } else if let Some(req) = parse_http_request(&pkt.payload) {
                        if let Some(ref host) = req.host {
                            flow.observed_hosts.insert(host.to_ascii_lowercase());
                        }
                        self.http_events.push(ObservedHttp {
                            timestamp_sec: pkt.timestamp_sec,
                            src_ip: pkt.src_ip,
                            dst_ip: pkt.dst_ip,
                            dst_port: tcp.dst_port,
                            request: req,
                        });
                    }
                }
            }

            // DNS inspection on port 53 (UDP or TCP).
            let src_port = pkt.src_port().unwrap_or(0);
            if (pkt.protocol == PROTO_UDP || pkt.protocol == PROTO_TCP)
                && (dst_port == 53 || src_port == 53)
                && !pkt.payload.is_empty()
            {
                let dns_slice = if pkt.protocol == PROTO_TCP && pkt.payload.len() > 2 {
                    &pkt.payload[2..]
                } else {
                    &pkt.payload[..]
                };
                if let Some(msg) = parse_dns(dns_slice) {
                    let (client_ip, server_ip) = if msg.is_response {
                        (pkt.dst_ip, pkt.src_ip)
                    } else {
                        (pkt.src_ip, pkt.dst_ip)
                    };

                    if msg.is_nxdomain() {
                        self.nxdomain_by_client
                            .entry(client_ip)
                            .or_default()
                            .push(msg.qname.clone());
                    } else if !msg.is_response {
                        let base = extract_base_domain(&msg.qname);
                        let stats = self
                            .dns_by_client_domain
                            .entry((client_ip, base))
                            .or_default();
                        stats.total_queries += 1;
                        if let Some((sub, _)) = split_subdomain(&msg.qname) {
                            stats.unique_subdomains.insert(sub.to_string());
                        }
                        if msg.qtype == 16 || msg.qtype == 10 {
                            stats.txt_or_null_queries += 1;
                        }
                        let longest = msg
                            .qname
                            .split('.')
                            .map(str::len)
                            .max()
                            .unwrap_or(0);
                        stats.max_label_len = stats.max_label_len.max(longest);
                        if stats.sample_qnames.len() < 8 {
                            stats.sample_qnames.push(msg.qname.clone());
                        }
                    }

                    self.dns_events.push(ObservedDns {
                        timestamp_sec: pkt.timestamp_sec,
                        client_ip,
                        server_ip,
                        message: msg,
                    });
                }
            }
        }
    }

    /// Capture duration in seconds.
    pub fn duration_sec(&self) -> f64 {
        match (self.start_time, self.end_time) {
            (Some(s), Some(e)) => (e - s).max(0.0),
            _ => 0.0,
        }
    }
}

/// Extract the registrable base domain (last two labels, e.g. `evil.com`).
pub fn extract_base_domain(fqdn: &str) -> String {
    let trimmed = fqdn.trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return trimmed.to_ascii_lowercase();
    }
    format!(
        "{}.{}",
        parts[parts.len() - 2].to_ascii_lowercase(),
        parts[parts.len() - 1].to_ascii_lowercase()
    )
}

/// Split an FQDN into `(subdomain_prefix, base_domain)` if at least 3 labels exist.
pub fn split_subdomain(fqdn: &str) -> Option<(&str, &str)> {
    let trimmed = fqdn.trim_end_matches('.');
    let mut dot_positions = trimmed.match_indices('.').map(|(i, _)| i).rev();
    let _last = dot_positions.next()?;
    let second_last = dot_positions.next()?;
    Some((&trimmed[..second_last], &trimmed[second_last + 1..]))
}
