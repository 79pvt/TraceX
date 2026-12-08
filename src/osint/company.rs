use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use serde_json::Value;

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::{has_shell_metachars, validate_domain};
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "COMPANY INTELLIGENCE (COMPANY)",
        SourceClassification::ApiKeyFree,
        "SEC EDGAR public filings, OpenCorporates public records, corporate DNS & theHarvester/dnstwist",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Company Name or Domain{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    if raw.is_empty() || has_shell_metachars(&raw) {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Invalid company/domain input.{RESET}");
        print_module_footer();
        return;
    }

    let query = raw.trim().to_string();
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("TraceX-OSINT/0.9.9 (Public Corporate Research)")
        .build()
        .expect("client");

    // 1. If domain-like, inspect organizational DNS/mail footprint
    if let Ok(domain) = validate_domain(&query) {
        let t_dom = Instant::now();
        let resolver =
            TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default());
        if let Ok(mx) = resolver.mx_lookup(domain.as_str()).await {
            let mxs: Vec<String> = mx
                .iter()
                .map(|m| m.exchange().to_utf8().trim_end_matches('.').to_string())
                .collect();
            print_kv("Mail Infrastructure", &mxs.join(", "));
            session.push(OsintResult::new(
                domain.clone(),
                "COMPANY",
                "Native/CorpDNS-MX",
                SourceClassification::ApiKeyFree,
                "FOUND",
                format!("Corporate MX: {}", mxs.join(", ")),
                format!("dns://{domain}/MX"),
                t_dom.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
        if let Ok(txt) = resolver.txt_lookup(domain.as_str()).await {
            let verifications: Vec<String> = txt
                .iter()
                .map(|t| t.to_string())
                .filter(|s| {
                    s.contains("verification") || s.contains("v=spf1") || s.contains("atlassian") || s.contains("MS=")
                })
                .take(5)
                .collect();
            if !verifications.is_empty() {
                print_kv("SaaS/SPF Signals", &verifications.join(" | "));
            }
        }
    }

    // 2. SEC EDGAR Public Company Tickers (API-KEY-FREE)
    let t_sec = Instant::now();
    let sec_url = "https://www.sec.gov/files/company_tickers.json";
    let search_lower = query
        .split('.')
        .next()
        .unwrap_or(&query)
        .to_lowercase();
    match client.get(sec_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(Value::Object(map)) = r.json::<Value>().await {
                let mut matches = Vec::new();
                for (_k, item) in map {
                    let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    let ticker = item.get("ticker").and_then(|v| v.as_str()).unwrap_or("");
                    if title.to_lowercase().contains(&search_lower)
                        || ticker.eq_ignore_ascii_case(&search_lower)
                    {
                        let cik = item.get("cik_str").and_then(|v| v.as_u64()).unwrap_or(0);
                        matches.push(format!("{title} [{ticker}] (CIK {cik:010})"));
                        if matches.len() >= 6 {
                            break;
                        }
                    }
                }
                if !matches.is_empty() {
                    print_kv("SEC EDGAR Matches", &matches.len().to_string());
                    for m in &matches {
                        println!("  {BORDER_P}│{RESET}    {GREEN}[SEC]{RESET} {WHITE}{m}{RESET}");
                    }
                    session.push(OsintResult::new(
                        query.clone(),
                        "COMPANY",
                        "Native/SEC-EDGAR",
                        SourceClassification::ApiKeyFree,
                        "FOUND",
                        matches.join(" | "),
                        sec_url.to_string(),
                        t_sec.elapsed().as_millis() as u64,
                        Confidence::Verified,
                    ));
                } else {
                    print_kv("SEC EDGAR", "No matching US public filer");
                }
            }
        }
        Ok(r) => print_kv("SEC EDGAR", &format!("HTTP {}", r.status().as_u16())),
        Err(e) => print_kv("SEC EDGAR", &format!("Unavailable ({e})")),
    }

    // 3. OpenCorporates public records API (note: unauthenticated requests may be rate-limited / require API token on v0.4)
    let t_oc = Instant::now();
    let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
    let oc_url = format!("https://api.opencorporates.com/v0.4/companies/search?q={encoded}");
    match client.get(&oc_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(json) = r.json::<Value>().await {
                let companies = json
                    .pointer("/results/companies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                print_kv("OpenCorporates", &format!("{} public records", companies.len()));
                for item in companies.iter().take(5) {
                    if let Some(c) = item.get("company") {
                        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                        let jur = c.get("jurisdiction_code").and_then(|v| v.as_str()).unwrap_or("?");
                        let num = c.get("company_number").and_then(|v| v.as_str()).unwrap_or("?");
                        println!("  {BORDER_P}│{RESET}    {WHITE}{name}{RESET} {MUTED}[{jur} #{num}]{RESET}");
                    }
                }
                session.push(OsintResult::new(
                    query.clone(),
                    "COMPANY",
                    "Native/OpenCorporates",
                    SourceClassification::OptionalAuthentication,
                    "FOUND",
                    format!("{} OpenCorporates matches", companies.len()),
                    oc_url,
                    t_oc.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
        Ok(r) => {
            print_kv(
                "OpenCorporates API",
                &format!("HTTP {} (API token may be required; public web: https://opencorporates.com/companies?q={encoded})", r.status().as_u16()),
            );
        }
        Err(e) => print_kv("OpenCorporates", &format!("Unavailable ({e})")),
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {ASH}Note: Collects public organization infrastructure only; never gathers private PII.{RESET}"
    );
    if let Ok(domain) = validate_domain(&query) {
        for (tool, args) in [
            ("theharvester", vec!["-d", domain.as_str(), "-b", "crtsh,duckduckgo"]),
            ("dnstwist", vec![domain.as_str()]),
        ] {
            if is_tool_installed(tool).is_some() {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
                if let Ok(out) = run_external_tool(tool, &args, 25).await {
                    for line in out.stdout.lines().take(6) {
                        println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                    }
                }
            } else {
                print_missing_tool_notice(tool);
            }
        }
    } else {
        print_missing_tool_notice("theharvester");
        print_missing_tool_notice("dnstwist");
    }

    print_module_footer();
}
