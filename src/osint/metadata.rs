use std::fs;
use std::io::Cursor;
use std::time::Instant;

use chrono::{DateTime, Local};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::colors::{
    read_prompt, BORDER_P, GREEN, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_local_path;
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub fn detect_magic_type(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG Image"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG Image"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "GIF Image"
    } else if bytes.starts_with(b"%PDF-") {
        "PDF Document"
    } else if bytes.starts_with(b"PK\x03\x04") {
        "ZIP / OOXML (DOCX/XLSX/PPTX/JAR)"
    } else if bytes.starts_with(b"\x7fELF") {
        "ELF Executable / Object"
    } else if bytes.starts_with(b"MZ") {
        "PE / DOS Executable (EXE/DLL)"
    } else if bytes.starts_with(b"SQLite format 3\0") {
        "SQLite 3 Database"
    } else if bytes.starts_with(b"\x1f\x8b") {
        "GZIP Archive"
    } else if bytes.starts_with(b"RIFF") && bytes.len() >= 12 && &bytes[8..12] == b"WEBP" {
        "WebP Image"
    } else if bytes.starts_with(b"BM") {
        "BMP Image"
    } else {
        "Unknown / Text / Binary"
    }
}

fn extract_pdf_meta(bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    for key in ["Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"] {
        let pattern = format!(r"/{key}\s*\(([^)]{{1,120}})\)");
        if let Ok(re) = Regex::new(&pattern) {
            if let Some(cap) = re.captures(&text) {
                if let Some(m) = cap.get(1) {
                    found.push((format!("PDF {key}"), m.as_str().to_string()));
                }
            }
        }
    }
    found
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "METADATA EXTRACTOR (META)",
        SourceClassification::Offline,
        "Offline SHA256, magic signatures, EXIF, PDF metadata + ExifTool/Binwalk",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Local File Path{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let path = match validate_local_path(&raw, true) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Not a regular file: '{}'{RESET}", p.display());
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
            println!("  {BORDER_P}│{RESET}  {RED}[!] Failed to read metadata: {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Failed to read file: {e}{RESET}");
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
    print_kv("File", &path.display().to_string());
    print_kv("Size (bytes)", &meta.len().to_string());
    print_kv("Detected Signature", magic);
    print_kv("Modified Time", &modified);
    print_kv("SHA-256", &sha256);

    let mut extracted_items = Vec::new();

    // EXIF extraction via kamadak-exif
    let exif_reader = exif::Reader::new();
    if let Ok(exif_data) = exif_reader.read_from_container(&mut Cursor::new(&bytes)) {
        println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
        println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Embedded EXIF Tags:{RESET}");
        for field in exif_data.fields().take(18) {
            let tag_name = field.tag.to_string();
            let val = field.display_value().with_unit(&exif_data).to_string();
            println!("  {BORDER_P}│{RESET}    {WHITE}{tag_name:<24}{RESET} {MUTED}{val}{RESET}");
            extracted_items.push(format!("{tag_name}={val}"));
        }
    }

    // PDF metadata extraction
    if magic == "PDF Document" {
        let pdf_meta = extract_pdf_meta(&bytes);
        if !pdf_meta.is_empty() {
            println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
            for (k, v) in pdf_meta {
                print_kv(&k, &v);
                extracted_items.push(format!("{k}={v}"));
            }
        }
    }

    session.push(OsintResult::new(
        path.display().to_string(),
        "METADATA",
        "Native/Metadata",
        SourceClassification::Offline,
        "EXTRACTED",
        format!(
            "{magic}; {} bytes; SHA256={sha256}; tags={}",
            meta.len(),
            extracted_items.len()
        ),
        format!("file://{}", path.display()),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let path_str = path.to_string_lossy().into_owned();
    for (tool, args) in [
        ("exiftool", vec![path_str.as_str()]),
        ("binwalk", vec![path_str.as_str()]),
    ] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            if let Ok(out) = run_external_tool(tool, &args, 15).await {
                for line in out.stdout.lines().take(12) {
                    println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
