use std::collections::BTreeSet;
use std::fs;
use std::time::Instant;

use chrono::{DateTime, Local};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_local_path;
use crate::osint::metadata::detect_magic_type;
use crate::osint::{print_kv, print_module_footer, print_module_header};

fn find_embedded_signatures(bytes: &[u8]) -> Vec<(&'static str, usize)> {
    let sigs: &[(&str, &[u8])] = &[
        ("ZIP/OOXML", b"PK\x03\x04"),
        ("PDF", b"%PDF-"),
        ("PNG", b"\x89PNG\r\n\x1a\n"),
        ("ELF", b"\x7fELF"),
        ("SQLite3", b"SQLite format 3\0"),
    ];
    let mut hits = Vec::new();
    for &(name, sig) in sigs {
        if bytes.len() > sig.len() {
            for (idx, win) in bytes.windows(sig.len()).enumerate().skip(1) {
                if win == sig {
                    hits.push((name, idx));
                    if hits.len() >= 10 {
                        return hits;
                    }
                }
            }
        }
    }
    hits
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(4_000_000) {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                out.push(String::from_utf8_lossy(&cur).into_owned());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push(String::from_utf8_lossy(&cur).into_owned());
    }
    out
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "DIGITAL FORENSICS (FORENSICS)",
        SourceClassification::Offline,
        "Read-only hashing, carving signatures, IOC strings + ExifTool/YARA/Volatility3/SleuthKit/Foremost/Hashdeep",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Local Evidence File Path{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let path = match validate_local_path(&raw, true) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Expected a file: '{}'{RESET}", p.display());
            print_module_footer();
            return;
        }
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let t0 = Instant::now();
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Stat failed: {e}{RESET}");
            print_module_footer();
            return;
        }
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Read failed: {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let magic = detect_magic_type(&bytes);
    let modified = meta
        .modified()
        .ok()
        .map(|st| DateTime::<Local>::from(st).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "N/A".to_string());

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("Evidence File", &path.display().to_string());
    print_kv("Read-Only Preserved", "YES (opened read-only, zero mutation)");
    print_kv("Size / Modified", &format!("{} bytes / {modified}", meta.len()));
    print_kv("Primary Signature", magic);
    print_kv("SHA-256", &sha256);

    let embedded = find_embedded_signatures(&bytes);
    print_kv("Embedded Signatures", &embedded.len().to_string());
    for (sig_name, offset) in &embedded {
        println!("  {BORDER_P}│{RESET}    {GREY_MID}[CARVE]{RESET} {WHITE}{sig_name}{RESET} at offset {MUTED}0x{offset:X}{RESET}");
    }

    let strings = extract_ascii_strings(&bytes, 7);
    let url_re = Regex::new(r"https?://[A-Za-z0-9._\-/:?=&%]{5,80}").unwrap();
    let ip_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let mut iocs = BTreeSet::new();
    for s in &strings {
        for m in url_re.find_iter(s) {
            iocs.insert(format!("URL: {}", m.as_str()));
        }
        for m in ip_re.find_iter(s) {
            iocs.insert(format!("IP: {}", m.as_str()));
        }
        if iocs.len() >= 15 {
            break;
        }
    }

    print_kv("Extracted Strings", &strings.len().to_string());
    if !iocs.is_empty() {
        println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Sample String IOCs:{RESET}");
        for ioc in iocs.iter().take(10) {
            println!("  {BORDER_P}│{RESET}    {ASH}›{RESET} {MUTED}{ioc}{RESET}");
        }
    }

    session.push(OsintResult::new(
        path.display().to_string(),
        "FORENSICS",
        "Native/EvidenceAnalysis",
        SourceClassification::Offline,
        "ANALYZED",
        format!(
            "{magic}; SHA256={sha256}; embedded_sigs={}; string_iocs={}",
            embedded.len(),
            iocs.len()
        ),
        format!("file://{}", path.display()),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let p_str = path.to_string_lossy().into_owned();
    for (tool, args) in [
        ("exiftool", vec![p_str.as_str()]),
        ("hashdeep", vec![p_str.as_str()]),
        ("yara", vec!["--version"]),
        ("vol3", vec!["-h"]),
        ("fls", vec!["-V"]),
        ("foremost", vec!["-V"]),
    ] {
        if is_tool_installed(tool).is_some() {
            if matches!(tool, "exiftool" | "hashdeep") {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
                if let Ok(out) = run_external_tool(tool, &args, 15).await {
                    for line in out.stdout.lines().take(6) {
                        println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
                    }
                }
            } else {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} {WHITE}{tool}{RESET} {MUTED}installed and ready{RESET}");
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}[!] Autopsy / PhotoRec{RESET} {MUTED}Optional GUI/TUI suites for full disk image cases.{RESET}"
    );

    print_module_footer();
}
