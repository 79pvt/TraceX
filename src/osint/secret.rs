use std::fs;
use std::path::Path;
use std::time::Instant;

use regex::Regex;

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{mask_secret_value, Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_local_path;
use crate::osint::{print_kv, print_module_footer, print_module_header};

const SUSPICIOUS_FILENAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    ".npmrc",
    ".pypirc",
    "secrets.yml",
    "secrets.json",
];

pub fn scan_directory_for_secrets(root: &Path) -> Vec<String> {
    let patterns: Vec<(&str, Regex)> = vec![
        ("AWS Access Key", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("GitHub Token", Regex::new(r"(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})").unwrap()),
        ("Slack Token", Regex::new(r"xox[bpa]-[0-9A-Za-z-]{10,}").unwrap()),
        ("Stripe Key", Regex::new(r"sk_live_[0-9a-zA-Z]{16,}").unwrap()),
        ("Google API Key", Regex::new(r"AIza[0-9A-Za-z\-_]{30,}").unwrap()),
        ("Private Key Header", Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap()),
        ("Generic Assignment", Regex::new(r#"(?i)(api_key|secret_key|password|access_token)\s*[:=]\s*["']([^"'\s]{8,})["']"#).unwrap()),
    ];

    let mut findings = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut files_scanned = 0usize;

    while let Some(dir) = stack.pop() {
        if files_scanned > 2000 {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !matches!(name.as_str(), ".git" | "target" | "node_modules" | "__pycache__") {
                    stack.push(p);
                }
                continue;
            }
            if SUSPICIOUS_FILENAMES.iter().any(|&s| name.eq_ignore_ascii_case(s)) {
                findings.push(format!("[Suspicious File] {}", p.display()));
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size == 0 || size > 1_500_000 {
                continue;
            }
            files_scanned += 1;
            let bytes = match fs::read(&p) {
                Ok(b) => b,
                Err(_) => continue,
            };
            if bytes.contains(&0) {
                continue; // skip binary files
            }
            let text = String::from_utf8_lossy(&bytes);
            for (line_no, line) in text.lines().enumerate() {
                for (rule, re) in &patterns {
                    if let Some(m) = re.find(line) {
                        let masked = mask_secret_value(m.as_str());
                        findings.push(format!(
                            "[{rule}] {}:{} -> {masked}",
                            p.display(),
                            line_no + 1
                        ));
                        if findings.len() >= 100 {
                            return findings;
                        }
                    }
                }
            }
        }
    }
    findings
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "SECRET DETECTION (SECRET)",
        SourceClassification::Offline,
        "Local redacted pattern scanner + Gitleaks / TruffleHog / YARA",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Local Directory or File Path{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let path = match validate_local_path(&raw, true) {
        Ok(p) => p,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let t0 = Instant::now();
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let findings = if path.is_dir() {
        scan_directory_for_secrets(&path)
    } else if let Some(parent) = path.parent() {
        let target_name = path.display().to_string();
        scan_directory_for_secrets(parent)
            .into_iter()
            .filter(|f| f.contains(&target_name))
            .collect()
    } else {
        Vec::new()
    };

    print_kv("Target Path", &path.display().to_string());
    print_kv("Redacted Findings", &findings.len().to_string());

    for f in findings.iter().take(20) {
        println!("  {BORDER_P}│{RESET}    {GREY_MID}[!]{RESET} {WHITE}{f}{RESET}");
    }
    if findings.is_empty() {
        println!("  {BORDER_P}│{RESET}  {GREEN}✔ No matching secret patterns detected.{RESET}");
    }

    println!(
        "  {BORDER_P}│{RESET}  {ASH}Note: Findings are strictly redacted and never validated against third-party services.{RESET}"
    );

    session.push(OsintResult::new(
        path.display().to_string(),
        "SECRET",
        "Native/SecretScanner",
        SourceClassification::Offline,
        "SCANNED",
        format!("{} redacted findings", findings.len()),
        format!("file://{}", path.display()),
        t0.elapsed().as_millis() as u64,
        Confidence::UnverifiedObservation,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let p_str = path.to_string_lossy().into_owned();
    for (tool, args) in [
        ("gitleaks", vec!["detect", "--source", p_str.as_str(), "--no-git", "--redact"]),
        ("trufflehog", vec!["filesystem", p_str.as_str()]),
        ("yara", vec!["--version"]),
    ] {
        if is_tool_installed(tool).is_some() {
            if tool == "yara" {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} {WHITE}yara{RESET} {MUTED}installed (supply a .yar rule file via Forensics module 19){RESET}");
            } else {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool} (redacted)...{RESET}");
                if let Ok(out) = run_external_tool(tool, &args, 25).await {
                    println!(
                        "  {BORDER_P}│{RESET}      {MUTED}{tool} exit {:?} ({} lines){RESET}",
                        out.exit_code,
                        out.stdout.lines().count()
                    );
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
