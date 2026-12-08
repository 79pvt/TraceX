use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use sha2::{Digest, Sha256};

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, ORANGE_HOT, ORANGE_MID, RED, RESET,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_email;
use crate::osint::{print_kv, print_module_footer, print_module_header};

const FREE_PROVIDERS: &[&str] = &[
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "zoho.com",
    "gmx.com",
    "yandex.com",
    "aol.com",
];

const DISPOSABLE_SAMPLE: &[&str] = &[
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "yopmail.com",
    "trashmail.com",
];

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "EMAIL INTELLIGENCE (EMAIL)",
        SourceClassification::ApiKeyFree,
        "Syntax, DNS MX/SPF/DMARC, public Gravatar check & Holehe/h8mail/Socialscan",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target Email{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let t0 = Instant::now();
    let (normalized, local, domain) = match validate_email(&raw) {
        Ok(parts) => parts,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Invalid Email: {e}{RESET}");
            session.push(
                OsintResult::new(
                    raw,
                    "EMAIL",
                    "Native/EmailSyntax",
                    SourceClassification::Offline,
                    "INVALID",
                    e.clone(),
                    "local://validation",
                    t0.elapsed().as_millis() as u64,
                    Confidence::Verified,
                )
                .with_error(e),
            );
            print_module_footer();
            return;
        }
    };

    let provider_type = if DISPOSABLE_SAMPLE.contains(&domain.as_str()) {
        "Disposable / Temporary Domain"
    } else if FREE_PROVIDERS.contains(&domain.as_str()) {
        "Public Free Webmail Provider"
    } else {
        "Custom / Organizational / Private Domain"
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("Normalized Email", &normalized);
    print_kv("Local Part", &local);
    print_kv("Domain", &domain);
    print_kv("Domain Category", provider_type);

    session.push(OsintResult::new(
        normalized.clone(),
        "EMAIL",
        "Native/EmailSyntax",
        SourceClassification::Offline,
        "VALID",
        format!("RFC syntax valid; category: {provider_type}"),
        "local://validation",
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    // DNS MX, SPF, DMARC
    let resolver =
        TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default());

    let t_dns = Instant::now();
    match resolver.mx_lookup(domain.as_str()).await {
        Ok(mx) => {
            let mut records: Vec<String> = mx
                .iter()
                .map(|r| format!("{} (pref {})", r.exchange().to_utf8().trim_end_matches('.'), r.preference()))
                .collect();
            records.sort();
            let joined = if records.is_empty() {
                "None".to_string()
            } else {
                records.join(", ")
            };
            print_kv("MX Records", &joined);
            session.push(OsintResult::new(
                normalized.clone(),
                "EMAIL",
                "Native/DNS-MX",
                SourceClassification::ApiKeyFree,
                "FOUND",
                joined,
                format!("dns://{domain}/MX"),
                t_dns.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
        Err(e) => {
            print_kv("MX Records", &format!("Lookup failed ({e})"));
        }
    }

    if let Ok(txt) = resolver.txt_lookup(domain.as_str()).await {
        let spf: Vec<String> = txt
            .iter()
            .map(|r| r.to_string())
            .filter(|s| s.to_lowercase().contains("v=spf1"))
            .collect();
        let spf_str = if spf.is_empty() {
            "Not present".to_string()
        } else {
            spf.join(" | ")
        };
        print_kv("SPF Policy", &spf_str);
        session.push(OsintResult::new(
            normalized.clone(),
            "EMAIL",
            "Native/DNS-SPF",
            SourceClassification::ApiKeyFree,
            if spf.is_empty() { "ABSENT" } else { "FOUND" },
            spf_str,
            format!("dns://{domain}/TXT"),
            t_dns.elapsed().as_millis() as u64,
            if spf.is_empty() {
                Confidence::AbsentNotProof
            } else {
                Confidence::Verified
            },
        ));
    }

    let dmarc_host = format!("_dmarc.{domain}");
    if let Ok(dmarc) = resolver.txt_lookup(dmarc_host.as_str()).await {
        let vals: Vec<String> = dmarc.iter().map(|r| r.to_string()).collect();
        let dmarc_str = vals.join(" | ");
        print_kv("DMARC Policy", &dmarc_str);
        session.push(OsintResult::new(
            normalized.clone(),
            "EMAIL",
            "Native/DNS-DMARC",
            SourceClassification::ApiKeyFree,
            "FOUND",
            dmarc_str,
            format!("dns://{dmarc_host}/TXT"),
            t_dns.elapsed().as_millis() as u64,
            Confidence::Verified,
        ));
    } else {
        print_kv("DMARC Policy", "Not found");
    }

    // Public Gravatar profile check via SHA-256 (no auth abuse)
    let mut hasher = Sha256::new();
    hasher.update(normalized.to_lowercase().as_bytes());
    let hash_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let gravatar_url = format!("https://gravatar.com/{hash_hex}.json");
    let t_grav = Instant::now();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    match client.get(&gravatar_url).send().await {
        Ok(r) if r.status().is_success() => {
            print_kv("Public Gravatar", &format!("FOUND ({gravatar_url})"));
            session.push(OsintResult::new(
                normalized.clone(),
                "EMAIL",
                "Native/Gravatar",
                SourceClassification::ApiKeyFree,
                "FOUND",
                "Public Gravatar JSON profile exists",
                gravatar_url,
                t_grav.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
        Ok(r) => {
            print_kv("Public Gravatar", &format!("Not publicly listed (HTTP {})", r.status().as_u16()));
        }
        Err(e) => {
            print_kv("Public Gravatar", &format!("Unavailable ({e})"));
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {ASH}Note: Checks only public mail DNS & public profiles; never attempts login/recovery abuse.{RESET}"
    );
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}External Tool Integrations:{RESET}");

    let tools = [
        ("holehe", vec![normalized.as_str(), "--only-used", "--no-color"]),
        ("socialscan", vec![normalized.as_str()]),
        ("h8mail", vec!["-t", normalized.as_str()]),
    ];

    for (tool, args) in &tools {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            match run_external_tool(tool, args, 25).await {
                Ok(out) => {
                    for line in out.stdout.lines().take(8) {
                        println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                    }
                    session.push(OsintResult::new(
                        normalized.clone(),
                        "EMAIL",
                        tool.to_string(),
                        SourceClassification::OptionalAuthentication,
                        format!("EXIT {:?}", out.exit_code),
                        out.stdout.lines().take(12).collect::<Vec<_>>().join(" | "),
                        format!("local-cli://{tool}"),
                        out.duration_ms,
                        Confidence::UnverifiedObservation,
                    ));
                }
                Err(e) => println!("  {BORDER_P}│{RESET}  {RED}[!] {tool}: {e}{RESET}"),
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
