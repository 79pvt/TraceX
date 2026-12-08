use std::fs;
use std::io::Cursor;
use std::time::Instant;

use exif::{In, Tag, Value as ExifValue};
use image::GenericImageView;
use sha2::{Digest, Sha256};

use crate::colors::{
    read_prompt, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_local_path;
use crate::osint::metadata::detect_magic_type;
use crate::osint::{print_kv, print_module_footer, print_module_header};

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn dms_to_decimal(field: &exif::Field, ref_str: Option<&str>) -> Option<f64> {
    if let ExifValue::Rational(ref vals) = field.value {
        if vals.len() >= 3 {
            let deg = vals[0].to_f64();
            let min = vals[1].to_f64();
            let sec = vals[2].to_f64();
            let mut dec = deg + min / 60.0 + sec / 3600.0;
            if let Some(r) = ref_str {
                if r.starts_with('S') || r.starts_with('W') {
                    dec = -dec;
                }
            }
            return Some(dec);
        }
    }
    None
}

fn check_trailing_payload(bytes: &[u8], magic: &str) -> Option<usize> {
    if magic == "JPEG Image" {
        if let Some(pos) = bytes.windows(2).rposition(|w| w == [0xFF, 0xD9]) {
            let trailing = bytes.len().saturating_sub(pos + 2);
            if trailing > 0 {
                return Some(trailing);
            }
        }
    } else if magic == "PNG Image" {
        if let Some(pos) = bytes.windows(4).rposition(|w| w == b"IEND") {
            let end_of_iend = pos + 8; // IEND + 4-byte CRC
            if bytes.len() > end_of_iend {
                return Some(bytes.len() - end_of_iend);
            }
        }
    }
    None
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "IMAGE ANALYSIS (IMAGE)",
        SourceClassification::Offline,
        "Dimensions, EXIF/GPS, entropy, trailing bytes & ExifTool/Tesseract/ImageMagick/zsteg",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Local Image Path{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let path = match validate_local_path(&raw, true) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Not a file: '{}'{RESET}", p.display());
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
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Read failed: {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let magic = detect_magic_type(&bytes);
    let entropy = shannon_entropy(&bytes);
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("File", &path.display().to_string());
    print_kv("File Type", magic);
    print_kv("Size", &format!("{} bytes", bytes.len()));
    print_kv("SHA-256", &sha256);
    print_kv("Shannon Entropy", &format!("{entropy:.4} bits/byte"));

    let mut summary_parts = vec![format!("{magic}"), format!("entropy={entropy:.3}")];

    if let Ok(img) = image::load_from_memory(&bytes) {
        let (w, h) = img.dimensions();
        let color = format!("{:?}", img.color());
        print_kv("Dimensions", &format!("{w} x {h} px"));
        print_kv("Color Type", &color);
        summary_parts.push(format!("{w}x{h} {color}"));

        // Basic LSB 1-bit ratio sampling on RGB channels
        let rgb = img.to_rgb8();
        let raw_px = rgb.as_raw();
        if !raw_px.is_empty() {
            let sample_len = raw_px.len().min(150_000);
            let ones = raw_px[..sample_len].iter().filter(|&&v| (v & 1) == 1).count();
            let ratio = ones as f64 / sample_len as f64;
            print_kv("LSB 1-Bit Ratio", &format!("{:.2}% (50% = uniform/noisy)", ratio * 100.0));
        }
    } else {
        print_kv("Image Decode", "Unsupported or corrupted pixel stream");
    }

    if let Some(trailing) = check_trailing_payload(&bytes, magic) {
        print_kv(
            "Steg / Trailing Data",
            &format!("WARNING: {trailing} bytes appended after image EOF marker"),
        );
        summary_parts.push(format!("trailing_bytes={trailing}"));
    } else {
        print_kv("Steg / Trailing Data", "None detected after EOF marker");
    }

    // EXIF & GPS
    let exif_reader = exif::Reader::new();
    if let Ok(exif_data) = exif_reader.read_from_container(&mut Cursor::new(&bytes)) {
        for (label, tag) in [
            ("Camera Make", Tag::Make),
            ("Camera Model", Tag::Model),
            ("Software", Tag::Software),
            ("DateTime Original", Tag::DateTimeOriginal),
        ] {
            if let Some(f) = exif_data.get_field(tag, In::PRIMARY) {
                let v = f.display_value().with_unit(&exif_data).to_string();
                print_kv(label, &v);
                summary_parts.push(format!("{label}={v}"));
            }
        }

        let lat_ref = exif_data
            .get_field(Tag::GPSLatitudeRef, In::PRIMARY)
            .map(|f| f.display_value().to_string());
        let lon_ref = exif_data
            .get_field(Tag::GPSLongitudeRef, In::PRIMARY)
            .map(|f| f.display_value().to_string());
        let lat = exif_data
            .get_field(Tag::GPSLatitude, In::PRIMARY)
            .and_then(|f| dms_to_decimal(f, lat_ref.as_deref()));
        let lon = exif_data
            .get_field(Tag::GPSLongitude, In::PRIMARY)
            .and_then(|f| dms_to_decimal(f, lon_ref.as_deref()));
        if let (Some(la), Some(lo)) = (lat, lon) {
            print_kv("EXIF GPS Coords", &format!("{la:.6}, {lo:.6}"));
            summary_parts.push(format!("GPS={la:.6},{lo:.6}"));
        }
    }

    session.push(OsintResult::new(
        path.display().to_string(),
        "IMAGE",
        "Native/ImageAnalysis",
        SourceClassification::Offline,
        "ANALYZED",
        summary_parts.join(" | "),
        format!("file://{}", path.display()),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}External Image & OCR Tools:{RESET}");
    let p_str = path.to_string_lossy().into_owned();
    let tools = [
        ("tesseract", vec![p_str.as_str(), "stdout"]),
        ("magick", vec!["identify", "-verbose", p_str.as_str()]),
        ("exiftool", vec![p_str.as_str()]),
        ("binwalk", vec![p_str.as_str()]),
        ("zsteg", vec![p_str.as_str()]),
        ("stegseek", vec!["--info", p_str.as_str()]),
    ];

    for (tool, args) in &tools {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            if let Ok(out) = run_external_tool(tool, args, 15).await {
                let lines: Vec<&str> = out.stdout.lines().take(8).collect();
                if lines.is_empty() && !out.stderr.trim().is_empty() {
                    println!("  {BORDER_P}│{RESET}      {GREY_MID}{}{RESET}", out.stderr.lines().next().unwrap_or(""));
                } else {
                    for line in lines {
                        println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
                    }
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
