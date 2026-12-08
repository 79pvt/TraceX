use std::time::Instant;

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_phone;
use crate::osint::{print_kv, print_module_footer, print_module_header};

struct CountryCodeInfo {
    code: &'static str,
    country: &'static str,
    region: &'static str,
    #[allow(dead_code)]
    expected_nsn_len: &'static str,
}

const CALLING_CODES: &[CountryCodeInfo] = &[
    CountryCodeInfo { code: "971", country: "United Arab Emirates", region: "Middle East", expected_nsn_len: "9" },
    CountryCodeInfo { code: "966", country: "Saudi Arabia", region: "Middle East", expected_nsn_len: "9" },
    CountryCodeInfo { code: "972", country: "Israel", region: "Middle East", expected_nsn_len: "9" },
    CountryCodeInfo { code: "974", country: "Qatar", region: "Middle East", expected_nsn_len: "8" },
    CountryCodeInfo { code: "880", country: "Bangladesh", region: "Asia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "886", country: "Taiwan", region: "Asia", expected_nsn_len: "9" },
    CountryCodeInfo { code: "852", country: "Hong Kong", region: "Asia", expected_nsn_len: "8" },
    CountryCodeInfo { code: "380", country: "Ukraine", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "353", country: "Ireland", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "351", country: "Portugal", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "358", country: "Finland", region: "Europe", expected_nsn_len: "9-10" },
    CountryCodeInfo { code: "420", country: "Czechia", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "234", country: "Nigeria", region: "Africa", expected_nsn_len: "10" },
    CountryCodeInfo { code: "254", country: "Kenya", region: "Africa", expected_nsn_len: "9" },
    CountryCodeInfo { code: "91", country: "India", region: "Asia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "92", country: "Pakistan", region: "Asia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "90", country: "Turkey", region: "Europe/Asia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "86", country: "China", region: "Asia", expected_nsn_len: "11" },
    CountryCodeInfo { code: "82", country: "South Korea", region: "Asia", expected_nsn_len: "9-10" },
    CountryCodeInfo { code: "81", country: "Japan", region: "Asia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "65", country: "Singapore", region: "Asia", expected_nsn_len: "8" },
    CountryCodeInfo { code: "62", country: "Indonesia", region: "Asia", expected_nsn_len: "9-12" },
    CountryCodeInfo { code: "61", country: "Australia", region: "Oceania", expected_nsn_len: "9" },
    CountryCodeInfo { code: "64", country: "New Zealand", region: "Oceania", expected_nsn_len: "8-9" },
    CountryCodeInfo { code: "55", country: "Brazil", region: "South America", expected_nsn_len: "10-11" },
    CountryCodeInfo { code: "54", country: "Argentina", region: "South America", expected_nsn_len: "10" },
    CountryCodeInfo { code: "52", country: "Mexico", region: "North America", expected_nsn_len: "10" },
    CountryCodeInfo { code: "49", country: "Germany", region: "Europe", expected_nsn_len: "10-11" },
    CountryCodeInfo { code: "48", country: "Poland", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "47", country: "Norway", region: "Europe", expected_nsn_len: "8" },
    CountryCodeInfo { code: "46", country: "Sweden", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "44", country: "United Kingdom", region: "Europe", expected_nsn_len: "10" },
    CountryCodeInfo { code: "41", country: "Switzerland", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "39", country: "Italy", region: "Europe", expected_nsn_len: "9-10" },
    CountryCodeInfo { code: "34", country: "Spain", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "33", country: "France", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "31", country: "Netherlands", region: "Europe", expected_nsn_len: "9" },
    CountryCodeInfo { code: "27", country: "South Africa", region: "Africa", expected_nsn_len: "9" },
    CountryCodeInfo { code: "20", country: "Egypt", region: "Africa", expected_nsn_len: "10" },
    CountryCodeInfo { code: "7", country: "Russia / Kazakhstan", region: "Eurasia", expected_nsn_len: "10" },
    CountryCodeInfo { code: "1", country: "USA / Canada / NANP", region: "North America", expected_nsn_len: "10" },
];

pub fn parse_phone_metadata(normalized: &str) -> (&'static str, &'static str, &'static str, String, &'static str) {
    let digits = normalized.trim_start_matches('+');
    if normalized.starts_with('+') {
        for entry in CALLING_CODES {
            if let Some(nsn) = digits.strip_prefix(entry.code) {
                let kind = infer_number_type(entry.code, nsn);
                return (entry.code, entry.country, entry.region, nsn.to_string(), kind);
            }
        }
        return ("Unknown", "Unmapped ITU Prefix", "Unknown", digits.to_string(), "Unknown");
    }

    ("None (National)", "Unspecified (provide +CC for international)", "Unknown", digits.to_string(), "National Format")
}

fn infer_number_type(cc: &str, nsn: &str) -> &'static str {
    match cc {
        "1" if nsn.len() == 10 => {
            if matches!(&nsn[..3], "800" | "888" | "877" | "866" | "855" | "844" | "833") {
                "Toll-Free (NANP)"
            } else if &nsn[..3] == "900" {
                "Premium Rate (NANP)"
            } else {
                "Fixed Line or Mobile (NANP shared range)"
            }
        }
        "44" => {
            if nsn.starts_with('7') {
                "Mobile (UK 07xxx)"
            } else if nsn.starts_with("80") {
                "Toll-Free (UK)"
            } else {
                "Geographic / Non-Geographic"
            }
        }
        "91" if nsn.len() == 10 && matches!(nsn.chars().next(), Some('6'..='9')) => "Mobile (India 6-9xxx)",
        "49" if nsn.starts_with("15") || nsn.starts_with("16") || nsn.starts_with("17") => "Mobile (Germany)",
        _ => "Standard Public Numbering Range",
    }
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "PHONE INTELLIGENCE (PHONE)",
        SourceClassification::Offline,
        "Offline E.164 / ITU-T numbering-plan parser + optional PhoneInfoga CLI",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Phone Number{RESET} {MUTED}(e.g. +14155552671){RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let t0 = Instant::now();
    let normalized = match validate_phone(&raw) {
        Ok(n) => n,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let (cc, country, region, nsn, num_type) = parse_phone_metadata(&normalized);
    let e164_valid = normalized.starts_with('+') && cc != "Unknown";

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("Normalized Input", &normalized);
    print_kv("E.164 International", if e164_valid { "YES" } else { "NO (missing or unmapped +CC)" });
    print_kv("Country Calling Code", &format!("+{cc}"));
    print_kv("Country / Territory", country);
    print_kv("Region", region);
    print_kv("National Number (NSN)", &format!("{nsn} ({} digits)", nsn.len()));
    print_kv("Number Type Hint", num_type);

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}[!] Privacy Note: Phone numbering metadata does NOT identify private individuals,{RESET}"
    );
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}    their physical location, or personal accounts.{RESET}"
    );

    session.push(OsintResult::new(
        normalized.clone(),
        "PHONE",
        "Native/ITU-NumberingPlan",
        SourceClassification::Offline,
        if e164_valid { "VALID_E164" } else { "PARSED" },
        format!("+{cc} | {country} ({region}) | NSN={nsn} | {num_type}"),
        "local://itu-e164",
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    if is_tool_installed("phoneinfoga").is_some() {
        println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running optional phoneinfoga...{RESET}");
        if let Ok(out) = run_external_tool("phoneinfoga", &["scan", "-n", &normalized], 20).await {
            for line in out.stdout.lines().take(10) {
                println!("  {BORDER_P}│{RESET}      {WHITE}{line}{RESET}");
            }
            session.push(OsintResult::new(
                normalized,
                "PHONE",
                "phoneinfoga",
                SourceClassification::OptionalAuthentication,
                format!("EXIT {:?}", out.exit_code),
                out.stdout.lines().take(8).collect::<Vec<_>>().join(" | "),
                "local-cli://phoneinfoga",
                out.duration_ms,
                Confidence::UnverifiedObservation,
            ));
        }
    } else {
        print_missing_tool_notice("phoneinfoga");
        println!(
            "  {BORDER_P}│{RESET}  {ASH}Native E.164 analysis completed offline without external APIs.{RESET}"
        );
    }

    print_module_footer();
}
