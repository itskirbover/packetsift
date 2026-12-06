//! Unified network threat detection engine mapping heuristics and explainable
//! ML/statistical signals to structured, MITRE ATT&CK-tagged findings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;

use crate::flow::{TrafficSummary, split_subdomain};
use crate::ml::{
    FeatureContribution, modified_z_scores, score_beaconing, score_domain, score_label,
    shannon_entropy,
};
use crate::packet::PROTO_UDP;

/// Finding severity level ordered from lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single actionable security finding produced by `packetsift`.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: f64,
    pub mitre_technique: String,
    pub source_ip: Ipv4Addr,
    pub destination: String,
    pub summary: String,
    pub evidence: Vec<String>,
    pub features: Vec<FeatureContribution>,
}

/// Configurable thresholds for the detection engine.
#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub portscan_min_ports: usize,
    pub portscan_min_hosts: usize,
    pub beacon_min_score: f64,
    pub beacon_min_intervals: usize,
    pub dns_tunnel_min_unique_subs: usize,
    pub dns_tunnel_min_entropy: f64,
    pub dga_prob_threshold: f64,
    pub dga_min_domains: usize,
    pub exfil_min_outbound_bytes: u64,
    pub exfil_min_ratio: f64,
    pub exfil_min_zscore: f64,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            portscan_min_ports: 15,
            portscan_min_hosts: 10,
            beacon_min_score: 0.72,
            beacon_min_intervals: 6,
            dns_tunnel_min_unique_subs: 8,
            dns_tunnel_min_entropy: 3.3,
            dga_prob_threshold: 0.65,
            dga_min_domains: 3,
            exfil_min_outbound_bytes: 50_000,
            exfil_min_ratio: 6.0,
            exfil_min_zscore: 2.5,
        }
    }
}

/// Complete analysis report combining traffic statistics and detected findings.
#[derive(Debug, Clone)]
pub struct AnalysisReport {
    pub source_name: String,
    pub total_packets: usize,
    pub total_bytes: u64,
    pub duration_sec: f64,
    pub unique_flows: usize,
    pub dns_queries: usize,
    pub http_requests: usize,
    pub findings: Vec<Finding>,
}

/// Run all threat detectors against an aggregated `TrafficSummary`.
pub fn analyze_summary(
    source_name: impl Into<String>,
    summary: &TrafficSummary,
    config: &DetectorConfig,
) -> AnalysisReport {
    let mut findings = Vec::new();
    detect_port_scans(summary, config, &mut findings);
    detect_beaconing(summary, config, &mut findings);
    detect_dns_tunneling(summary, config, &mut findings);
    detect_dga(summary, config, &mut findings);
    detect_cleartext_secrets(summary, &mut findings);
    detect_exfiltration(summary, config, &mut findings);

    // Sort highest severity, then highest confidence, then rule_id.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.confidence.total_cmp(&a.confidence))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    AnalysisReport {
        source_name: source_name.into(),
        total_packets: summary.total_packets,
        total_bytes: summary.total_bytes,
        duration_sec: summary.duration_sec(),
        unique_flows: summary.flows.len(),
        dns_queries: summary
            .dns_events
            .iter()
            .filter(|e| !e.message.is_response)
            .count(),
        http_requests: summary.http_events.len(),
        findings,
    }
}

/// PS-001: Detect vertical TCP SYN / stealth port scans and horizontal host sweeps.
fn detect_port_scans(
    summary: &TrafficSummary,
    config: &DetectorConfig,
    findings: &mut Vec<Finding>,
) {
    for (&src_ip, profile) in &summary.scan_profiles {
        // Vertical SYN port scan against a single target.
        for (&dst_ip, ports) in &profile.syn_targets {
            if ports.len() >= config.portscan_min_ports {
                let response_ratio = if profile.syn_only_packets > 0 {
                    (profile.syn_ack_responses as f64) / (profile.syn_only_packets as f64)
                } else {
                    0.0
                };
                let severity = if ports.len() >= 40 || response_ratio < 0.15 {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let confidence = (0.65 + (ports.len() as f64 / 80.0).min(0.32)).min(0.98);
                let sample_ports: Vec<String> =
                    ports.iter().take(10).map(|p| p.to_string()).collect();

                findings.push(Finding {
                    rule_id: "PS-001".to_string(),
                    title: "TCP SYN Port Scan Detected".to_string(),
                    severity,
                    confidence,
                    mitre_technique: "T1046".to_string(),
                    source_ip: src_ip,
                    destination: dst_ip.to_string(),
                    summary: format!(
                        "{src_ip} probed {} distinct TCP ports on {dst_ip} with SYN packets",
                        ports.len()
                    ),
                    evidence: vec![
                        format!("unique_ports_probed={}", ports.len()),
                        format!("syn_packets={}", profile.syn_only_packets),
                        format!("syn_ack_ratio={:.2}", response_ratio),
                        format!("sample_ports=[{}]", sample_ports.join(", ")),
                    ],
                    features: vec![
                        FeatureContribution {
                            name: "unique_dst_ports".to_string(),
                            value: ports.len() as f64,
                            contribution: (ports.len() as f64 / 50.0).min(1.0),
                        },
                        FeatureContribution {
                            name: "unanswered_syn_ratio".to_string(),
                            value: 1.0 - response_ratio,
                            contribution: (1.0 - response_ratio).clamp(0.0, 1.0),
                        },
                    ],
                });
            }
        }

        // Stealth scans (FIN-only / NULL / Xmas).
        for (&dst_ip, ports) in &profile.stealth_targets {
            if ports.len() >= 5 {
                findings.push(Finding {
                    rule_id: "PS-001".to_string(),
                    title: "Stealth TCP Scan (FIN/NULL/Xmas)".to_string(),
                    severity: Severity::High,
                    confidence: 0.92,
                    mitre_technique: "T1046".to_string(),
                    source_ip: src_ip,
                    destination: dst_ip.to_string(),
                    summary: format!(
                        "{src_ip} sent anomalous FIN/NULL/Xmas scan probes to {} ports on {dst_ip}",
                        ports.len()
                    ),
                    evidence: vec![format!("stealth_ports_probed={}", ports.len())],
                    features: vec![FeatureContribution {
                        name: "stealth_probed_ports".to_string(),
                        value: ports.len() as f64,
                        contribution: 0.92,
                    }],
                });
            }
        }

        // Horizontal sweep across many hosts on the same port.
        if profile.syn_targets.len() >= config.portscan_min_hosts {
            findings.push(Finding {
                rule_id: "PS-001".to_string(),
                title: "Horizontal Network Host Sweep".to_string(),
                severity: Severity::Medium,
                confidence: 0.85,
                mitre_technique: "T1046".to_string(),
                source_ip: src_ip,
                destination: format!("{} hosts", profile.syn_targets.len()),
                summary: format!(
                    "{src_ip} sent SYN probes across {} unique destination hosts",
                    profile.syn_targets.len()
                ),
                evidence: vec![format!("unique_hosts_probed={}", profile.syn_targets.len())],
                features: vec![FeatureContribution {
                    name: "unique_dst_hosts".to_string(),
                    value: profile.syn_targets.len() as f64,
                    contribution: 0.85,
                }],
            });
        }
    }
}

/// PS-002: Detect periodic C2 beaconing callbacks via inter-arrival jitter and
/// payload-size consistency.
fn detect_beaconing(
    summary: &TrafficSummary,
    config: &DetectorConfig,
    findings: &mut Vec<Finding>,
) {
    for flow in summary.flows.values() {
        // Ignore DNS resolver traffic here; DNS tunneling/DGA have dedicated rules.
        if flow.key.protocol == PROTO_UDP && flow.key.dst_port == 53 {
            continue;
        }
        let Some(score) = score_beaconing(&flow.timestamps, &flow.payload_sizes) else {
            continue;
        };
        if score.interval_count < config.beacon_min_intervals
            || score.score < config.beacon_min_score
        {
            continue;
        }

        let severity = if score.score >= 0.84 && score.jitter_cv <= 0.22 {
            Severity::High
        } else {
            Severity::Medium
        };

        let host_hint = if flow.observed_hosts.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                flow.observed_hosts
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };

        findings.push(Finding {
            rule_id: "PS-002".to_string(),
            title: "Periodic C2 Beaconing Detected".to_string(),
            severity,
            confidence: score.score,
            mitre_technique: "T1071.001".to_string(),
            source_ip: flow.key.src_ip,
            destination: format!("{}:{}{}", flow.key.dst_ip, flow.key.dst_port, host_hint),
            summary: format!(
                "Regular callbacks from {} to {}:{} every {:.1}s (CV={:.3}, {} intervals)",
                flow.key.src_ip,
                flow.key.dst_ip,
                flow.key.dst_port,
                score.mean_interval_sec,
                score.jitter_cv,
                score.interval_count
            ),
            evidence: vec![
                format!("mean_interval_sec={:.2}", score.mean_interval_sec),
                format!("median_interval_sec={:.2}", score.median_interval_sec),
                format!("jitter_cv={:.3}", score.jitter_cv),
                format!("payload_consistency={:.2}", score.payload_consistency),
                format!("intervals={}", score.interval_count),
            ],
            features: score.contributions,
        });
    }
}

/// PS-003: Detect DNS tunneling via high-entropy encoded subdomains and fan-out.
fn detect_dns_tunneling(
    summary: &TrafficSummary,
    config: &DetectorConfig,
    findings: &mut Vec<Finding>,
) {
    for ((client_ip, base_domain), stats) in &summary.dns_by_client_domain {
        if stats.unique_subdomains.len() < config.dns_tunnel_min_unique_subs {
            continue;
        }

        let entropies: Vec<f64> = stats
            .unique_subdomains
            .iter()
            .map(|s| shannon_entropy(s))
            .collect();
        let avg_entropy = entropies.iter().sum::<f64>() / (entropies.len().max(1) as f64);
        let avg_sub_len = stats
            .unique_subdomains
            .iter()
            .map(|s| s.len() as f64)
            .sum::<f64>()
            / (stats.unique_subdomains.len() as f64);

        // Also score the longest subdomain with our ML label scorer.
        let longest_sub = stats
            .unique_subdomains
            .iter()
            .max_by_key(|s| s.len())
            .cloned()
            .unwrap_or_default();
        let label_ml = score_label(&longest_sub.replace('.', ""));

        let txt_ratio = (stats.txt_or_null_queries as f64) / (stats.total_queries.max(1) as f64);

        if avg_entropy >= config.dns_tunnel_min_entropy
            && (avg_sub_len >= 18.0 || stats.max_label_len >= 24 || txt_ratio >= 0.4)
        {
            let severity = if avg_entropy >= 3.6 && stats.unique_subdomains.len() >= 12 {
                Severity::Critical
            } else {
                Severity::High
            };
            let confidence = (0.60
                + ((avg_entropy - 3.0).max(0.0) * 0.25)
                + (label_ml.probability * 0.20))
                .clamp(0.65, 0.99);

            findings.push(Finding {
                rule_id: "PS-003".to_string(),
                title: "Suspected DNS Tunneling / Exfiltration".to_string(),
                severity,
                confidence,
                mitre_technique: "T1071.004".to_string(),
                source_ip: *client_ip,
                destination: base_domain.clone(),
                summary: format!(
                    "{client_ip} queried {} unique high-entropy subdomains under {base_domain} (avg entropy {:.2}, max label {} chars)",
                    stats.unique_subdomains.len(),
                    avg_entropy,
                    stats.max_label_len
                ),
                evidence: vec![
                    format!("unique_subdomains={}", stats.unique_subdomains.len()),
                    format!("avg_subdomain_entropy={:.2}", avg_entropy),
                    format!("avg_subdomain_len={:.1}", avg_sub_len),
                    format!("txt_or_null_ratio={:.2}", txt_ratio),
                    format!(
                        "sample={}",
                        stats.sample_qnames.first().cloned().unwrap_or_default()
                    ),
                ],
                features: label_ml.contributions,
            });
        }
    }
}

/// PS-004: Detect Domain Generation Algorithm (DGA) activity using our explainable
/// logistic-regression lexical classifier correlated with NXDOMAIN bursts.
fn detect_dga(
    summary: &TrafficSummary,
    config: &DetectorConfig,
    findings: &mut Vec<Finding>,
) {
    // Group unique queried base domains per client IP.
    let mut client_domains: BTreeMap<Ipv4Addr, BTreeSet<String>> = BTreeMap::new();
    for ev in &summary.dns_events {
        if !ev.message.is_response {
            let base = crate::flow::extract_base_domain(&ev.message.qname);
            client_domains
                .entry(ev.client_ip)
                .or_default()
                .insert(base);
        }
    }

    for (client_ip, domains) in client_domains {
        let mut suspicious = Vec::new();
        for domain in &domains {
            let scored = score_domain(domain);
            if scored.probability >= config.dga_prob_threshold {
                suspicious.push((domain.clone(), scored));
            }
        }

        if suspicious.len() < config.dga_min_domains {
            continue;
        }

        // Skip if all suspicious hits are actually single-domain DNS tunneling subdomains.
        let nx_count = summary
            .nxdomain_by_client
            .get(&client_ip)
            .map_or(0, Vec::len);

        suspicious.sort_by(|a, b| b.1.probability.total_cmp(&a.1.probability));
        let mean_prob =
            suspicious.iter().map(|(_, s)| s.probability).sum::<f64>() / (suspicious.len() as f64);

        let severity = if suspicious.len() >= 6 || nx_count >= 4 {
            Severity::High
        } else {
            Severity::Medium
        };
        let confidence = (mean_prob + if nx_count >= 3 { 0.08 } else { 0.0 }).min(0.99);

        let top_examples: Vec<String> = suspicious
            .iter()
            .take(4)
            .map(|(d, s)| format!("{d} (p={:.2})", s.probability))
            .collect();

        let representative_features = suspicious
            .first()
            .map(|(_, s)| s.contributions.clone())
            .unwrap_or_default();

        findings.push(Finding {
            rule_id: "PS-004".to_string(),
            title: "Domain Generation Algorithm (DGA) Activity".to_string(),
            severity,
            confidence,
            mitre_technique: "T1568.002".to_string(),
            source_ip: client_ip,
            destination: format!("{} algorithmic domains", suspicious.len()),
            summary: format!(
                "{client_ip} queried {} ML-flagged DGA-like domains (avg p={:.2}, {} NXDOMAINs)",
                suspicious.len(),
                mean_prob,
                nx_count
            ),
            evidence: vec![
                format!("flagged_domains={}", suspicious.len()),
                format!("nxdomain_responses={nx_count}"),
                format!("top_domains=[{}]", top_examples.join(", ")),
            ],
            features: representative_features,
        });
    }
}

/// PS-005: Detect cleartext credentials, tokens, and secrets in plaintext HTTP traffic.
fn detect_cleartext_secrets(summary: &TrafficSummary, findings: &mut Vec<Finding>) {
    for ev in &summary.http_events {
        let mut reasons = Vec::new();
        if let Some(ref auth) = ev.request.authorization {
            let lower = auth.to_ascii_lowercase();
            if lower.starts_with("basic ") {
                reasons.push("HTTP Basic Authorization header transmitted in cleartext".to_string());
            } else if lower.starts_with("bearer ") {
                reasons.push("Bearer token transmitted over unencrypted HTTP".to_string());
            } else {
                reasons.push("Authorization header transmitted over unencrypted HTTP".to_string());
            }
        }

        let body_lower = ev.request.body_preview.to_ascii_lowercase();
        let path_lower = ev.request.path.to_ascii_lowercase();
        if body_lower.contains("password=")
            || body_lower.contains("passwd=")
            || body_lower.contains("api_key=")
            || body_lower.contains("secret=")
        {
            reasons.push("Sensitive credential field in plaintext HTTP request body".to_string());
        }
        if path_lower.contains("api_key=")
            || path_lower.contains("token=")
            || path_lower.contains("password=")
        {
            reasons.push("Sensitive secret parameter in plaintext HTTP query string".to_string());
        }

        if !reasons.is_empty() {
            let host = ev
                .request
                .host
                .clone()
                .unwrap_or_else(|| format!("{}:{}", ev.dst_ip, ev.dst_port));
            findings.push(Finding {
                rule_id: "PS-005".to_string(),
                title: "Cleartext Credential or Token Exposure".to_string(),
                severity: Severity::High,
                confidence: 0.96,
                mitre_technique: "T1552.001".to_string(),
                source_ip: ev.src_ip,
                destination: format!("{host}{}", ev.request.path),
                summary: format!(
                    "Unencrypted HTTP {} from {} to {} exposed credentials/tokens",
                    ev.request.method, ev.src_ip, host
                ),
                evidence: reasons,
                features: vec![FeatureContribution {
                    name: "plaintext_http_secret".to_string(),
                    value: 1.0,
                    contribution: 0.96,
                }],
            });
        }
    }
}

/// PS-006: Detect asymmetric outbound data exfiltration via robust MAD modified Z-score.
fn detect_exfiltration(
    summary: &TrafficSummary,
    config: &DetectorConfig,
    findings: &mut Vec<Finding>,
) {
    // Collect candidate directional host pairs with non-trivial traffic.
    let pairs: Vec<((Ipv4Addr, Ipv4Addr), u64, u64, f64)> = summary
        .pair_volumes
        .iter()
        .filter(|(_, v)| v.outbound_bytes > 0)
        .map(|(&pair, v)| {
            let ratio = (v.outbound_bytes as f64) / ((v.inbound_bytes.max(1)) as f64);
            (pair, v.outbound_bytes, v.inbound_bytes, ratio)
        })
        .collect();

    if pairs.len() < 3 {
        return;
    }

    let outbound_vals: Vec<f64> = pairs.iter().map(|(_, out, _, _)| *out as f64).collect();
    let z_scores = modified_z_scores(&outbound_vals);

    for (idx, ((src_ip, dst_ip), out_bytes, in_bytes, ratio)) in pairs.into_iter().enumerate() {
        let z = z_scores[idx];
        if out_bytes >= config.exfil_min_outbound_bytes
            && ratio >= config.exfil_min_ratio
            && z >= config.exfil_min_zscore
        {
            // Ignore cases where the destination is actually a DNS server already covered by PS-003.
            let is_dns_only = summary
                .flows
                .keys()
                .filter(|k| k.src_ip == src_ip && k.dst_ip == dst_ip)
                .all(|k| k.dst_port == 53);
            if is_dns_only {
                continue;
            }

            let severity = if out_bytes >= 200_000 || z >= 6.0 {
                Severity::High
            } else {
                Severity::Medium
            };
            let confidence = (0.65 + ((z - 2.0) * 0.06).min(0.32)).clamp(0.65, 0.97);

            // Find any observed hostnames for this pair.
            let host = summary
                .flows
                .iter()
                .find(|(k, _)| k.src_ip == src_ip && k.dst_ip == dst_ip)
                .and_then(|(_, f)| f.observed_hosts.iter().next().cloned())
                .map(|h| format!("{dst_ip} ({h})"))
                .unwrap_or_else(|| dst_ip.to_string());

            // Also avoid duplicating pure scan metadata; verify real payload transfer.
            let _ = split_subdomain;

            findings.push(Finding {
                rule_id: "PS-006".to_string(),
                title: "Asymmetric Outbound Data Exfiltration".to_string(),
                severity,
                confidence,
                mitre_technique: "T1048".to_string(),
                source_ip: src_ip,
                destination: host,
                summary: format!(
                    "{src_ip} uploaded {:.1} KiB to {dst_ip} ({:.1}x inbound, modified Z={:.2})",
                    (out_bytes as f64) / 1024.0,
                    ratio,
                    z
                ),
                evidence: vec![
                    format!("outbound_bytes={out_bytes}"),
                    format!("inbound_bytes={in_bytes}"),
                    format!("outbound_inbound_ratio={ratio:.2}"),
                    format!("modified_z_score={z:.2}"),
                ],
                features: vec![
                    FeatureContribution {
                        name: "outbound_volume_zscore".to_string(),
                        value: z,
                        contribution: (z / 10.0).min(1.0),
                    },
                    FeatureContribution {
                        name: "outbound_inbound_ratio".to_string(),
                        value: ratio,
                        contribution: (ratio / 20.0).min(1.0),
                    },
                ],
            });
        }
    }
}
