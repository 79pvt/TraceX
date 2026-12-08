use std::fs;
use std::path::Path;

use chrono::Local;
use serde::Serialize;

use crate::colors::{
    read_prompt, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::{SourceClassification, OSINT_REPORTS_DIR};
use crate::core::executor::snapshot_tools;
use crate::core::results::{
    redact_sensitive, Confidence, OsintResult, OsintSession, ToolAvailabilitySnapshot,
};
use crate::osint::{print_kv, print_module_footer, print_module_header};

#[derive(Serialize)]
struct FullOsintReport {
    investigation_target: String,
    generated_at: String,
    modules_executed: Vec<String>,
    total_findings: usize,
    failed_checks_count: usize,
    findings: Vec<OsintResult>,
    failed_checks: Vec<OsintResult>,
    tool_availability: Vec<ToolAvailabilitySnapshot>,
    limitations: Vec<String>,
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn sanitize_filename(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if cleaned.is_empty() {
        "session".to_string()
    } else {
        cleaned.chars().take(40).collect()
    }
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "OSINT REPORT GENERATOR (REPORT)",
        SourceClassification::Offline,
        "Generates unified JSON, TXT & HTML investigation reports (secrets redacted)",
    );

    let default_target = session
        .results
        .first()
        .map(|r| r.target.clone())
        .unwrap_or_else(|| "tracex_investigation".to_string());

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Report Target Label{RESET} {MUTED}(blank = '{default_target}'){RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw_target = match read_prompt(&prompt) {
        Ok(Some(v)) if !v.is_empty() => v,
        Ok(Some(_)) => default_target,
        _ => return,
    };

    let target = redact_sensitive(&raw_target);
    let now = Local::now();
    let generated_at = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let ts_file = now.format("%Y%m%d_%H%M%S").to_string();

    let tools = snapshot_tools();
    let failed_checks: Vec<OsintResult> = session
        .results
        .iter()
        .filter(|r| r.confidence == Confidence::Error || r.error_details.is_some())
        .cloned()
        .collect();

    let report = FullOsintReport {
        investigation_target: target.clone(),
        generated_at: generated_at.clone(),
        modules_executed: session.executed_modules.clone(),
        total_findings: session.results.len(),
        failed_checks_count: failed_checks.len(),
        findings: session.results.clone(),
        failed_checks: failed_checks.clone(),
        tool_availability: tools.clone(),
        limitations: session.limitations.clone(),
    };

    if let Err(e) = fs::create_dir_all(OSINT_REPORTS_DIR) {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Failed to create report dir: {e}{RESET}");
        print_module_footer();
        return;
    }

    let safe_name = sanitize_filename(&target);
    let base = format!("osint_report_{safe_name}_{ts_file}");
    let json_path = Path::new(OSINT_REPORTS_DIR).join(format!("{base}.json"));
    let txt_path = Path::new(OSINT_REPORTS_DIR).join(format!("{base}.txt"));
    let html_path = Path::new(OSINT_REPORTS_DIR).join(format!("{base}.html"));

    // 1. JSON
    let json_str = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
    let _ = fs::write(&json_path, &json_str);

    // 2. TXT
    let mut txt = String::new();
    txt.push_str("============================================================\n");
    txt.push_str("TRACEX OSINT INTELLIGENCE REPORT\n");
    txt.push_str("============================================================\n");
    txt.push_str(&format!("Target          : {target}\n"));
    txt.push_str(&format!("Generated At    : {generated_at}\n"));
    txt.push_str(&format!(
        "Modules Executed: {}\n",
        if report.modules_executed.is_empty() {
            "None (empty session)".to_string()
        } else {
            report.modules_executed.join(", ")
        }
    ));
    txt.push_str(&format!("Total Findings  : {}\n", report.total_findings));
    txt.push_str(&format!("Failed Checks   : {}\n\n", report.failed_checks_count));

    txt.push_str("--- FINDINGS & EVIDENCE ---\n");
    if report.findings.is_empty() {
        txt.push_str("No findings recorded in this session yet. Run OSINT modules 01-19 first.\n");
    } else {
        for (idx, f) in report.findings.iter().enumerate() {
            txt.push_str(&format!(
                "[#{:02}] [{}] {} ({}) | Status: {} | Confidence: {}\n      Target: {}\n      Finding: {}\n      Source: {}\n      Time: {} ({}ms)\n",
                idx + 1,
                f.module_name,
                f.tool_name,
                f.classification,
                f.status,
                f.confidence,
                f.target,
                f.finding,
                f.source_url,
                f.timestamp,
                f.duration_ms
            ));
            if let Some(ref ev) = f.evidence {
                txt.push_str(&format!("      Evidence: {ev}\n"));
            }
            if let Some(ref err) = f.error_details {
                txt.push_str(&format!("      Error: {err}\n"));
            }
        }
    }

    txt.push_str("\n--- EXTERNAL TOOL AVAILABILITY ---\n");
    for t in &tools {
        let state = if t.installed { "INSTALLED" } else { "NOT INSTALLED" };
        txt.push_str(&format!("- {:<14} [{state:<13}] [{}] {}\n", t.id, t.classification, t.purpose));
    }

    txt.push_str("\n--- LIMITATIONS ---\n");
    for l in &report.limitations {
        txt.push_str(&format!("- {l}\n"));
    }
    let _ = fs::write(&txt_path, &txt);

    // 3. HTML
    let mut rows_html = String::new();
    for f in &report.findings {
        rows_html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"{}\">{}</a></td></tr>\n",
            html_escape(&f.module_name),
            html_escape(&f.tool_name),
            html_escape(&f.status),
            html_escape(&f.confidence.to_string()),
            html_escape(&f.target),
            html_escape(&f.finding),
            html_escape(&f.source_url),
            html_escape(&f.source_url),
        ));
    }
    let mut tools_html = String::new();
    for t in &tools {
        let badge = if t.installed { "INSTALLED" } else { "MISSING (OPTIONAL)" };
        tools_html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&t.id),
            badge,
            html_escape(&t.classification.to_string()),
            html_escape(&t.purpose)
        ));
    }
    let lim_html: String = report
        .limitations
        .iter()
        .map(|l| format!("<li>{}</li>", html_escape(l)))
        .collect();

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TraceX OSINT Report - {target_esc}</title>
<style>
  body {{ background: #0e0e10; color: #e6e6e6; font-family: ui-monospace, Consolas, monospace; margin: 2rem; }}
  h1, h2 {{ color: #ffffff; border-bottom: 1px solid #333; padding-bottom: 0.4rem; }}
  .meta {{ background: #16161a; padding: 1rem; border: 1px solid #333; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 2rem; font-size: 0.9rem; }}
  th, td {{ border: 1px solid #2c2c30; padding: 0.5rem 0.7rem; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #1c1c21; color: #ffffff; }}
  a {{ color: #9ecbff; }}
</style>
</head>
<body>
<h1>TRACEX OSINT INTELLIGENCE REPORT</h1>
<div class="meta">
  <div><strong>Target:</strong> {target_esc}</div>
  <div><strong>Generated:</strong> {gen_esc}</div>
  <div><strong>Modules Executed:</strong> {mods_esc}</div>
  <div><strong>Findings:</strong> {total} | <strong>Failed Checks:</strong> {failed}</div>
</div>
<h2>Findings &amp; Evidence</h2>
<table>
  <thead><tr><th>Module</th><th>Tool</th><th>Status</th><th>Confidence</th><th>Target</th><th>Finding</th><th>Source URL</th></tr></thead>
  <tbody>{rows_html}</tbody>
</table>
<h2>Tool Availability</h2>
<table>
  <thead><tr><th>Tool</th><th>Status</th><th>Classification</th><th>Purpose</th></tr></thead>
  <tbody>{tools_html}</tbody>
</table>
<h2>Methodology &amp; Limitations</h2>
<ul>{lim_html}</ul>
</body>
</html>"#,
        target_esc = html_escape(&target),
        gen_esc = html_escape(&generated_at),
        mods_esc = html_escape(&report.modules_executed.join(", ")),
        total = report.total_findings,
        failed = report.failed_checks_count,
    );
    let _ = fs::write(&html_path, html);

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("Session Findings", &report.total_findings.to_string());
    print_kv("Failed Checks", &report.failed_checks_count.to_string());
    println!(
        "  {BORDER_P}│{RESET}  {GREEN}✔ JSON Report:{RESET} {WHITE}{}{RESET}",
        json_path.display()
    );
    println!(
        "  {BORDER_P}│{RESET}  {GREEN}✔ TXT  Report:{RESET} {WHITE}{}{RESET}",
        txt_path.display()
    );
    println!(
        "  {BORDER_P}│{RESET}  {GREEN}✔ HTML Report:{RESET} {WHITE}{}{RESET}",
        html_path.display()
    );
    if report.total_findings == 0 {
        println!(
            "  {BORDER_P}│{RESET}  {GREY_MID}[!] Tip: Run OSINT modules (01-19) first to populate findings in the report.{RESET}"
        );
    }

    print_module_footer();
}
