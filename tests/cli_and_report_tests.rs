use std::process::Command;

use packetsift::detect::DetectorConfig;
use packetsift::report::{render_html, render_json, render_sarif, render_text};
use packetsift::synth::{Scenario, analyze_pcap_bytes, generate_pcap_bytes, run_evaluation};

#[test]
fn offline_evaluation_achieves_perfect_precision_and_recall() {
    let summary = run_evaluation(&DetectorConfig::default()).expect("eval should succeed");
    assert_eq!(summary.false_positives, 0);
    assert_eq!(summary.false_negatives, 0);
    assert_eq!(summary.true_positives, 12);
    assert!((summary.f1 - 1.0).abs() < 1e-9);
}

#[test]
fn all_report_formats_render_valid_structures() {
    let bytes = generate_pcap_bytes(Scenario::Mixed).unwrap();
    let report = analyze_pcap_bytes("sample.pcap", &bytes, &DetectorConfig::default()).unwrap();
    assert_eq!(report.findings.len(), 6);

    let text = render_text(&report);
    assert!(text.contains("PS-001"));
    assert!(text.contains("PS-002"));
    assert!(text.contains("PS-003"));
    assert!(text.contains("PS-004"));
    assert!(text.contains("PS-005"));
    assert!(text.contains("PS-006"));

    let json = render_json(&report);
    assert!(json.starts_with('{'));
    assert!(json.contains("\"tool\": \"packetsift\""));
    assert!(json.contains("\"mitre_technique\": \"T1071.004\""));

    let sarif = render_sarif(&report);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("\"ruleId\": \"PS-002\""));

    let html = render_html(&report);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("packetsift Network Threat Report"));
    assert!(html.contains("<svg"));
}

#[test]
fn cli_generate_inspect_and_analyze_fail_on_exit_code() {
    let bin = env!("CARGO_BIN_EXE_packetsift");
    let tmp_dir = std::env::temp_dir().join(format!("packetsift_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let pcap_path = tmp_dir.join("mixed.pcap");
    let sarif_path = tmp_dir.join("out.sarif");

    // 1. Generate synthetic PCAP
    let gen_out = Command::new(bin)
        .args([
            "generate",
            pcap_path.to_str().unwrap(),
            "--scenario",
            "mixed",
        ])
        .output()
        .expect("failed running generate");
    assert!(gen_out.status.success(), "generate failed: {:?}", gen_out);

    // 2. Inspect packets
    let insp = Command::new(bin)
        .args(["inspect", pcap_path.to_str().unwrap(), "--limit", "5"])
        .output()
        .expect("failed running inspect");
    assert!(insp.status.success());
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("Total packets:"));

    // 3. Analyze with SARIF output + --fail-on high (should return exit code 2)
    let analyze = Command::new(bin)
        .args([
            "analyze",
            pcap_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            sarif_path.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .expect("failed running analyze");
    assert_eq!(analyze.status.code(), Some(2));
    let sarif_contents = std::fs::read_to_string(&sarif_path).unwrap();
    assert!(sarif_contents.contains("\"version\": \"2.1.0\""));

    // 4. Clean up temp dir
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn report_escapers_handle_control_chars_and_html_entities() {
    use packetsift::report::{html_escape, json_escape};

    let raw_json = "bad\x00path\x07\"\\end\n";
    let escaped_json = json_escape(raw_json);
    assert_eq!(escaped_json, "bad\\u0000path\\u0007\\\"\\\\end\\n");

    let raw_html = "<script>alert('xss' & \"1\")</script>";
    let escaped_html = html_escape(raw_html);
    assert_eq!(
        escaped_html,
        "&lt;script&gt;alert(&#39;xss&#39; &amp; &quot;1&quot;)&lt;/script&gt;"
    );
}
