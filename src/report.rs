//! Multi-format report rendering: Terminal text, JSON, SARIF 2.1.0, and
//! self-contained offline HTML dashboard (zero external dependencies).

use std::fmt::Write as _;

use crate::detect::{AnalysisReport, Finding, Severity};

/// Render a human-readable terminal report with explainable ML feature attributions.
pub fn render_text(report: &AnalysisReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== packetsift Analysis Report ===");
    let _ = writeln!(out, "Source       : {}", report.source_name);
    let _ = writeln!(
        out,
        "Traffic      : {} packets | {:.1} KiB | {:.2}s | {} flows",
        report.total_packets,
        (report.total_bytes as f64) / 1024.0,
        report.duration_sec,
        report.unique_flows
    );
    let _ = writeln!(
        out,
        "App Layer    : {} DNS queries | {} HTTP requests",
        report.dns_queries, report.http_requests
    );
    let _ = writeln!(out, "Findings     : {}\n", report.findings.len());

    if report.findings.is_empty() {
        let _ = writeln!(out, "[OK] No suspicious network activity detected.");
        return out;
    }

    for (idx, f) in report.findings.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}. [{}] {} ({}) — {} (confidence: {:.0}%)",
            idx + 1,
            f.severity.as_str(),
            f.rule_id,
            f.mitre_technique,
            f.title,
            f.confidence * 100.0
        );
        let _ = writeln!(out, "   Endpoints : {} -> {}", f.source_ip, f.destination);
        let _ = writeln!(out, "   Summary   : {}", f.summary);
        if !f.evidence.is_empty() {
            let _ = writeln!(out, "   Evidence  : {}", f.evidence.join(" | "));
        }
        if !f.features.is_empty() {
            let feat_str: Vec<String> = f
                .features
                .iter()
                .map(|c| format!("{}={:.2} ({:+.2})", c.name, c.value, c.contribution))
                .collect();
            let _ = writeln!(out, "   ML Signals: {}", feat_str.join(", "));
        }
        let _ = writeln!(out);
    }

    out
}

/// Render an indented JSON report without external serialization crates.
pub fn render_json(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"packetsift\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "  \"source\": \"{}\",",
        json_escape(&report.source_name)
    );
    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"total_packets\": {},", report.total_packets);
    let _ = writeln!(out, "    \"total_bytes\": {},", report.total_bytes);
    let _ = writeln!(out, "    \"duration_sec\": {:.3},", report.duration_sec);
    let _ = writeln!(out, "    \"unique_flows\": {},", report.unique_flows);
    let _ = writeln!(out, "    \"dns_queries\": {},", report.dns_queries);
    let _ = writeln!(out, "    \"http_requests\": {},", report.http_requests);
    let _ = writeln!(out, "    \"finding_count\": {}", report.findings.len());
    out.push_str("  },\n");
    out.push_str("  \"findings\": [\n");

    for (i, f) in report.findings.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"rule_id\": \"{}\",", json_escape(&f.rule_id));
        let _ = writeln!(out, "      \"title\": \"{}\",", json_escape(&f.title));
        let _ = writeln!(out, "      \"severity\": \"{}\",", f.severity.as_str());
        let _ = writeln!(out, "      \"confidence\": {:.3},", f.confidence);
        let _ = writeln!(
            out,
            "      \"mitre_technique\": \"{}\",",
            json_escape(&f.mitre_technique)
        );
        let _ = writeln!(out, "      \"source_ip\": \"{}\",", f.source_ip);
        let _ = writeln!(
            out,
            "      \"destination\": \"{}\",",
            json_escape(&f.destination)
        );
        let _ = writeln!(out, "      \"summary\": \"{}\",", json_escape(&f.summary));

        out.push_str("      \"evidence\": [");
        for (j, ev) in f.evidence.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", json_escape(ev));
        }
        out.push_str("],\n");

        out.push_str("      \"features\": [");
        for (j, feat) in f.features.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{{\"name\": \"{}\", \"value\": {:.4}, \"contribution\": {:.4}}}",
                json_escape(&feat.name),
                feat.value,
                feat.contribution
            );
        }
        out.push_str("]\n");

        if i + 1 < report.findings.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }

    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Render a SARIF 2.1.0 report compatible with GitHub Security / Code Scanning.
pub fn render_sarif(report: &AnalysisReport) -> String {
    let rules = [
        ("PS-001", "Port Scan / Network Sweep", "T1046"),
        ("PS-002", "Periodic C2 Beaconing Activity", "T1071.001"),
        ("PS-003", "DNS Tunneling / Exfiltration", "T1071.004"),
        ("PS-004", "Domain Generation Algorithm (DGA)", "T1568.002"),
        (
            "PS-005",
            "Cleartext Credential / Secret Exposure",
            "T1552.001",
        ),
        ("PS-006", "Asymmetric Outbound Data Exfiltration", "T1048"),
    ];

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"packetsift\",\n");
    let _ = writeln!(
        out,
        "          \"version\": \"{}\",",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str("          \"informationUri\": \"https://github.com/itskirbover/packetsift\",\n");
    out.push_str("          \"rules\": [\n");
    for (idx, (id, name, mitre)) in rules.iter().enumerate() {
        let comma = if idx + 1 < rules.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "            {{\"id\": \"{id}\", \"name\": \"{name}\", \"shortDescription\": {{\"text\": \"{name} (MITRE ATT&CK {mitre})\"}}}}{comma}"
        );
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"results\": [\n");

    for (idx, f) in report.findings.iter().enumerate() {
        let comma = if idx + 1 < report.findings.len() {
            ","
        } else {
            ""
        };
        out.push_str("        {\n");
        let _ = writeln!(
            out,
            "          \"ruleId\": \"{}\",",
            json_escape(&f.rule_id)
        );
        let _ = writeln!(
            out,
            "          \"level\": \"{}\",",
            f.severity.sarif_level()
        );
        let _ = writeln!(
            out,
            "          \"message\": {{\"text\": \"{} | Evidence: {}\"}},",
            json_escape(&f.summary),
            json_escape(&f.evidence.join("; "))
        );
        let _ = writeln!(
            out,
            "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": \"{}\"}}}}}}],",
            json_escape(&report.source_name)
        );
        let _ = writeln!(
            out,
            "          \"properties\": {{\"mitreTechnique\": \"{}\", \"confidence\": {:.3}, \"sourceIp\": \"{}\", \"destination\": \"{}\"}}",
            json_escape(&f.mitre_technique),
            f.confidence,
            f.source_ip,
            json_escape(&f.destination)
        );
        let _ = writeln!(out, "        }}{comma}");
    }

    out.push_str("      ]\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Render a self-contained offline HTML dashboard (no external assets or server required).
pub fn render_html(report: &AnalysisReport) -> String {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for f in &report.findings {
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low | Severity::Info => low += 1,
        }
    }

    let max_bar = crit.max(high).max(med).max(low).max(1) as f64;
    let bar_w = |count: usize| -> usize { ((count as f64 / max_bar) * 260.0).round() as usize };

    let mut cards = String::new();
    if report.findings.is_empty() {
        cards.push_str(
            "<div class=\"empty\">No suspicious activity detected in this capture.</div>",
        );
    } else {
        for f in &report.findings {
            cards.push_str(&render_html_finding(f));
        }
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>packetsift Report — {src}</title>
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3;
    --muted: #8b949e; --crit: #f85149; --high: #f0883e; --med: #d29922; --low: #58a6ff; --ok: #3fb950;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 28px 20px 60px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.75rem; }}
  .sub {{ color: var(--muted); font-size: 0.95rem; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi .val {{ font-size: 1.45rem; font-weight: 700; margin-top: 4px; }}
  .chart-panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px 20px; margin-bottom: 24px; }}
  .finding {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--low); border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }}
  .finding.CRITICAL {{ border-left-color: var(--crit); }}
  .finding.HIGH {{ border-left-color: var(--high); }}
  .finding.MEDIUM {{ border-left-color: var(--med); }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 8px; }}
  .badge {{ font-size: 0.74rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; background: #21262d; border: 1px solid var(--border); }}
  .badge.CRITICAL {{ color: var(--crit); border-color: var(--crit); }}
  .badge.HIGH {{ color: var(--high); border-color: var(--high); }}
  .badge.MEDIUM {{ color: var(--med); border-color: var(--med); }}
  .badge.LOW {{ color: var(--low); border-color: var(--low); }}
  .meta {{ color: var(--muted); font-size: 0.88rem; margin: 4px 0; }}
  .ev-list {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
  .pill {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; background: #0d1117; border: 1px solid var(--border); padding: 3px 8px; border-radius: 6px; }}
  .feat-grid {{ margin-top: 12px; display: grid; gap: 6px; }}
  .feat-row {{ display: grid; grid-template-columns: 165px 1fr 125px; align-items: center; gap: 10px; font-size: 0.82rem; }}
  .bar-bg {{ height: 8px; background: #0d1117; border-radius: 4px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: #58a6ff; }}
  .empty {{ padding: 24px; text-align: center; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; color: var(--ok); font-weight: 600; }}
  footer {{ margin-top: 32px; color: var(--muted); font-size: 0.82rem; text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>packetsift Network Threat Report</h1>
  <div class="sub">Capture: <code>{src}</code> &middot; Offline Zero-Dependency Analysis</div>
  <div class="grid">
    <div class="kpi"><div class="label">Packets</div><div class="val">{pkts}</div></div>
    <div class="kpi"><div class="label">Volume</div><div class="val">{kib:.1} KiB</div></div>
    <div class="kpi"><div class="label">Duration</div><div class="val">{dur:.1}s</div></div>
    <div class="kpi"><div class="label">Service Flows</div><div class="val">{flows}</div></div>
    <div class="kpi"><div class="label">DNS / HTTP</div><div class="val">{dns} / {http}</div></div>
    <div class="kpi"><div class="label">Findings</div><div class="val">{cnt}</div></div>
  </div>
  <div class="chart-panel">
    <strong>Severity Breakdown</strong>
    <svg width="100%" height="118" viewBox="0 0 420 118" role="img" aria-label="Severity counts">
      <text x="0" y="22" fill="#e6edf3" font-size="12">CRITICAL</text>
      <rect x="82" y="10" width="{w_crit}" height="16" rx="4" fill="#f85149"/>
      <text x="{t_crit}" y="22" fill="#8b949e" font-size="12">{crit}</text>

      <text x="0" y="50" fill="#e6edf3" font-size="12">HIGH</text>
      <rect x="82" y="38" width="{w_high}" height="16" rx="4" fill="#f0883e"/>
      <text x="{t_high}" y="50" fill="#8b949e" font-size="12">{high}</text>

      <text x="0" y="78" fill="#e6edf3" font-size="12">MEDIUM</text>
      <rect x="82" y="66" width="{w_med}" height="16" rx="4" fill="#d29922"/>
      <text x="{t_med}" y="78" fill="#8b949e" font-size="12">{med}</text>

      <text x="0" y="106" fill="#e6edf3" font-size="12">LOW / INFO</text>
      <rect x="82" y="94" width="{w_low}" height="16" rx="4" fill="#58a6ff"/>
      <text x="{t_low}" y="106" fill="#8b949e" font-size="12">{low}</text>
    </svg>
  </div>
  {cards}
  <footer>Generated locally by packetsift v{ver} &mdash; pure Rust, zero external dependencies.</footer>
</div>
</body>
</html>
"##,
        src = html_escape(&report.source_name),
        pkts = report.total_packets,
        kib = (report.total_bytes as f64) / 1024.0,
        dur = report.duration_sec,
        flows = report.unique_flows,
        dns = report.dns_queries,
        http = report.http_requests,
        cnt = report.findings.len(),
        w_crit = bar_w(crit),
        t_crit = 90 + bar_w(crit),
        w_high = bar_w(high),
        t_high = 90 + bar_w(high),
        w_med = bar_w(med),
        t_med = 90 + bar_w(med),
        w_low = bar_w(low),
        t_low = 90 + bar_w(low),
        crit = crit,
        high = high,
        med = med,
        low = low,
        cards = cards,
        ver = env!("CARGO_PKG_VERSION"),
    )
}

fn render_html_finding(f: &Finding) -> String {
    let mut ev_html = String::new();
    for ev in &f.evidence {
        let _ = write!(ev_html, "<span class=\"pill\">{}</span>", html_escape(ev));
    }

    let mut feat_html = String::new();
    if !f.features.is_empty() {
        let max_c = f
            .features
            .iter()
            .map(|c| c.contribution.abs())
            .fold(0.01f64, f64::max);
        feat_html.push_str("<div class=\"feat-grid\">");
        for feat in &f.features {
            let pct = ((feat.contribution.abs() / max_c) * 100.0).clamp(4.0, 100.0);
            let _ = write!(
                feat_html,
                "<div class=\"feat-row\"><code>{}</code><div class=\"bar-bg\"><div class=\"bar-fill\" style=\"width:{:.0}%\"></div></div><span>val={:.2} ({:+.2})</span></div>",
                html_escape(&feat.name),
                pct,
                feat.value,
                feat.contribution
            );
        }
        feat_html.push_str("</div>");
    }

    format!(
        r#"<section class="finding {sev}">
  <div class="finding-head">
    <span class="badge {sev}">{sev}</span>
    <span class="badge">{rule}</span>
    <span class="badge">MITRE {mitre}</span>
    <strong>{title}</strong>
    <span class="meta">Confidence: {conf:.0}%</span>
  </div>
  <div class="meta"><code>{src}</code> &rarr; <code>{dst}</code></div>
  <div>{summary}</div>
  <div class="ev-list">{ev}</div>
  {feat}
</section>"#,
        sev = f.severity.as_str(),
        rule = html_escape(&f.rule_id),
        mitre = html_escape(&f.mitre_technique),
        title = html_escape(&f.title),
        conf = f.confidence * 100.0,
        src = f.source_ip,
        dst = html_escape(&f.destination),
        summary = html_escape(&f.summary),
        ev = ev_html,
        feat = feat_html,
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
