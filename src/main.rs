use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use packetsift::detect::{DetectorConfig, Severity, analyze_summary};
use packetsift::flow::TrafficSummary;
use packetsift::packet::decode_frame;
use packetsift::pcap::PcapReader;
use packetsift::report::{render_html, render_json, render_sarif, render_text};
use packetsift::synth::{Scenario, analyze_pcap_bytes, generate_pcap_file, run_evaluation};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("packetsift {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "analyze" => cmd_analyze(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "generate" => cmd_generate(&args[1..]),
        "eval" => cmd_eval(),
        "demo" => cmd_demo(&args[1..]),
        other => {
            eprintln!("error: unknown subcommand '{other}'\n");
            print_usage();
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    println!(
        "packetsift v{} — Zero-dependency offline PCAP threat & ML anomaly analyzer

USAGE:
  packetsift analyze <file.pcap> [OPTIONS]
  packetsift inspect <file.pcap> [--limit N]
  packetsift generate <output.pcap> [--scenario NAME]
  packetsift eval
  packetsift demo [--format text|json|sarif|html] [--output PATH]

ANALYZE OPTIONS:
  --format <text|json|sarif|html>   Output format (default: text)
  --output <path>                   Write report to a file instead of stdout
  --min-severity <level>            Filter findings (info|low|medium|high|critical)
  --fail-on <level>                 Exit with code 2 if any finding >= level

GENERATE SCENARIOS:
  mixed (default), benign, portscan, beacon, dns-tunnel, dga, secrets, exfil",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_analyze(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: missing <file.pcap> argument");
        return ExitCode::from(1);
    }

    let path = &args[0];
    let mut format = "text".to_string();
    let mut output_path: Option<String> = None;
    let mut min_sev: Option<Severity> = None;
    let mut fail_on: Option<Severity> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --format requires a value");
                    return ExitCode::from(1);
                };
                format = v.to_ascii_lowercase();
                i += 2;
            }
            "--output" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --output requires a path");
                    return ExitCode::from(1);
                };
                output_path = Some(v.clone());
                i += 2;
            }
            "--min-severity" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --min-severity requires a level");
                    return ExitCode::from(1);
                };
                match Severity::parse(v) {
                    Some(s) => min_sev = Some(s),
                    None => {
                        eprintln!("error: invalid severity '{v}'");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            "--fail-on" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --fail-on requires a level");
                    return ExitCode::from(1);
                };
                match Severity::parse(v) {
                    Some(s) => fail_on = Some(s),
                    None => {
                        eprintln!("error: invalid severity '{v}'");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            flag => {
                eprintln!("error: unknown option '{flag}'");
                return ExitCode::from(1);
            }
        }
    }

    let mut reader = match PcapReader::open(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed to open '{path}': {e}");
            return ExitCode::from(1);
        }
    };

    let link_type = reader.header().network;
    let mut summary = TrafficSummary::default();
    loop {
        match reader.next_packet() {
            Ok(Some(rec)) => {
                if let Some(pkt) =
                    decode_frame(link_type, rec.timestamp_sec, rec.orig_len, &rec.data)
                {
                    summary.ingest(&pkt);
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("error: failed while parsing '{path}': {e}");
                return ExitCode::from(1);
            }
        }
    }

    let source_label = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    let mut report = analyze_summary(source_label, &summary, &DetectorConfig::default());

    if let Some(min_s) = min_sev {
        report.findings.retain(|f| f.severity >= min_s);
    }

    let rendered = match format.as_str() {
        "text" => render_text(&report),
        "json" => render_json(&report),
        "sarif" => render_sarif(&report),
        "html" => render_html(&report),
        other => {
            eprintln!("error: unsupported format '{other}' (expected text|json|sarif|html)");
            return ExitCode::from(1);
        }
    };

    if let Some(out) = output_path {
        if let Err(e) = fs::write(&out, rendered) {
            eprintln!("error: failed writing '{out}': {e}");
            return ExitCode::from(1);
        }
        eprintln!(
            "Wrote {} report ({} findings) to {out}",
            format,
            report.findings.len()
        );
    } else {
        print!("{rendered}");
    }

    if let Some(threshold) = fail_on {
        if report.findings.iter().any(|f| f.severity >= threshold) {
            return ExitCode::from(2);
        }
    }

    ExitCode::SUCCESS
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: missing <file.pcap> argument");
        return ExitCode::from(1);
    }
    let path = &args[0];
    let mut limit = 25usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--limit" | "-n" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --limit requires an integer");
                    return ExitCode::from(1);
                };
                match v.parse::<usize>() {
                    Ok(n) => limit = n,
                    Err(_) => {
                        eprintln!("error: invalid integer '{v}'");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            flag => {
                eprintln!("error: unknown option '{flag}'");
                return ExitCode::from(1);
            }
        }
    }

    let mut reader = match PcapReader::open(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed to open '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    let hdr = reader.header();
    println!(
        "PCAP v{}.{} | endian={:?} | snaplen={} | linktype={}",
        hdr.version_major, hdr.version_minor, hdr.endianness, hdr.snaplen, hdr.network
    );

    let mut idx = 0usize;
    let mut base_ts: Option<f64> = None;
    loop {
        match reader.next_packet() {
            Ok(Some(rec)) => {
                idx += 1;
                let t0 = *base_ts.get_or_insert(rec.timestamp_sec);
                if idx <= limit {
                    if let Some(pkt) =
                        decode_frame(hdr.network, rec.timestamp_sec, rec.orig_len, &rec.data)
                    {
                        println!("#{idx:<4} +{:<8.3}s {pkt}", rec.timestamp_sec - t0);
                    } else {
                        println!(
                            "#{idx:<4} +{:<8.3}s [non-IPv4 / unparsed frame, {}B]",
                            rec.timestamp_sec - t0,
                            rec.data.len()
                        );
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("error: failed reading packet #{}: {e}", idx + 1);
                return ExitCode::from(1);
            }
        }
    }
    println!("Total packets: {idx}");
    ExitCode::SUCCESS
}

fn cmd_generate(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: missing <output.pcap> argument");
        return ExitCode::from(1);
    }
    let output = &args[0];
    let mut scenario = Scenario::Mixed;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" | "-s" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --scenario requires a name");
                    return ExitCode::from(1);
                };
                match Scenario::parse(v) {
                    Some(s) => scenario = s,
                    None => {
                        eprintln!("error: unknown scenario '{v}'");
                        return ExitCode::from(1);
                    }
                }
                i += 2;
            }
            flag => {
                eprintln!("error: unknown option '{flag}'");
                return ExitCode::from(1);
            }
        }
    }

    match generate_pcap_file(output, scenario) {
        Ok(bytes) => {
            println!(
                "Generated synthetic '{}' PCAP capture ({} bytes) at {}",
                scenario.name(),
                bytes,
                output
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: failed generating PCAP: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_eval() -> ExitCode {
    match run_evaluation(&DetectorConfig::default()) {
        Ok(res) => {
            println!("=== packetsift Offline Evaluation Suite ===");
            for (name, expected, actual, ok) in &res.per_scenario {
                let status = if *ok { "PASS" } else { "FAIL" };
                println!(
                    "[{status}] scenario={name:<11} expected={expected:?} actual={actual:?}"
                );
            }
            println!();
            println!(
                "TP={} FP={} FN={} | Precision={:.1}% Recall={:.1}% F1={:.1}%",
                res.true_positives,
                res.false_positives,
                res.false_negatives,
                res.precision * 100.0,
                res.recall * 100.0,
                res.f1 * 100.0
            );
            println!(
                "Throughput: {} packets in {:.2} ms ({:.0} pkt/s)",
                res.total_packets_processed, res.elapsed_ms, res.packets_per_sec
            );
            if res.false_positives == 0 && res.false_negatives == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(e) => {
            eprintln!("error: evaluation failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_demo(args: &[String]) -> ExitCode {
    let mut format = "text".to_string();
    let mut output_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --format requires a value");
                    return ExitCode::from(1);
                };
                format = v.to_ascii_lowercase();
                i += 2;
            }
            "--output" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --output requires a path");
                    return ExitCode::from(1);
                };
                output_path = Some(v.clone());
                i += 2;
            }
            flag => {
                eprintln!("error: unknown option '{flag}'");
                return ExitCode::from(1);
            }
        }
    }

    let bytes = match packetsift::synth::generate_pcap_bytes(Scenario::Mixed) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: failed generating demo PCAP: {e}");
            return ExitCode::from(1);
        }
    };
    let report = match analyze_pcap_bytes("synthetic-mixed-demo.pcap", &bytes, &DetectorConfig::default()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed analyzing demo PCAP: {e}");
            return ExitCode::from(1);
        }
    };

    let rendered = match format.as_str() {
        "text" => render_text(&report),
        "json" => render_json(&report),
        "sarif" => render_sarif(&report),
        "html" => render_html(&report),
        other => {
            eprintln!("error: unsupported format '{other}'");
            return ExitCode::from(1);
        }
    };

    if let Some(out) = output_path {
        if let Err(e) = fs::write(&out, rendered) {
            eprintln!("error: failed writing '{out}': {e}");
            return ExitCode::from(1);
        }
        println!(
            "Wrote demo {} report ({} findings) to {out}",
            format,
            report.findings.len()
        );
    } else {
        print!("{rendered}");
    }
    ExitCode::SUCCESS
}
