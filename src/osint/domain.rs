use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use serde_json::Value;

use crate::colors::{
    read_prompt, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_domain;
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "DOMAIN INTELLIGENCE (DOMAIN)",
        SourceClassification::ApiKeyFree,
        "RDAP, DNS, crt.sh CT, Wayback & Subfinder/Amass/Findomain/dnstwist/Gau",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target Domain{RESET} {MUTED}(e.g. example.com){RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let domain = match validate_domain(&raw) {
        Ok(d) => d,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    // 1. RDAP Registration
    let t_rdap = Instant::now();
    let rdap_url = format!("https://rdap.org/domain/{domain}");
    match client.get(&rdap_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(json) = r.json::<Value>().await {
                let handle = json.get("handle").and_then(|v| v.as_str()).unwrap_or("N/A");
                let status = json
                    .get("status")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_else(|| "N/A".to_string());
                let ns: Vec<String> = json
                    .get("nameservers")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.get("ldhName").and_then(|n| n.as_str()))
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();

                print_kv("RDAP Handle", handle);
                print_kv("RDAP Status", &status);
                if !ns.is_empty() {
                    print_kv("RDAP Nameservers", &ns.join(", "));
                }
                session.push(OsintResult::new(
                    domain.clone(),
                    "DOMAIN",
                    "Native/RDAP",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("Handle: {handle}; Status: {status}; NS: {}", ns.join(", ")),
                    rdap_url,
                    t_rdap.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
        Ok(r) => print_kv("RDAP", &format!("HTTP {}", r.status().as_u16())),
        Err(e) => print_kv("RDAP", &format!("Unavailable ({e})")),
    }

    // 2. Native DNS Infrastructure Overview
    let t_dns = Instant::now();
    let resolver =
        TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default());

    if let Ok(a) = resolver.ipv4_lookup(domain.as_str()).await {
        let ips: Vec<String> = a.iter().map(|ip| ip.to_string()).collect();
        print_kv("A Records", &ips.join(", "));
        session.push(OsintResult::new(
            domain.clone(),
            "DOMAIN",
            "Native/DNS-A",
            SourceClassification::ApiKeyFree,
            "FOUND",
            ips.join(", "),
            format!("dns://{domain}/A"),
            t_dns.elapsed().as_millis() as u64,
            Confidence::Verified,
        ));
    }

    if let Ok(ns) = resolver.ns_lookup(domain.as_str()).await {
        let servers: Vec<String> = ns
            .iter()
            .map(|n| n.to_utf8().trim_end_matches('.').to_string())
            .collect();
        print_kv("DNS Nameservers", &servers.join(", "));
    }

    if let Ok(mx) = resolver.mx_lookup(domain.as_str()).await {
        let mxs: Vec<String> = mx
            .iter()
            .map(|m| format!("{}({})", m.exchange().to_utf8().trim_end_matches('.'), m.preference()))
            .collect();
        print_kv("DNS MX Records", &mxs.join(", "));
    }

    if let Ok(txt) = resolver.txt_lookup(domain.as_str()).await {
        let txts: Vec<String> = txt.iter().take(4).map(|t| t.to_string()).collect();
        if !txts.is_empty() {
            print_kv("TXT Sample", &txts.join(" | "));
        }
    }

    // 3. Certificate Transparency (crt.sh)
    let t_ct = Instant::now();
    let crt_url = format!("https://crt.sh/?q=%.{domain}&output=json");
    match client.get(&crt_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(entries) = r.json::<Vec<Value>>().await {
                let mut subs = BTreeSet::new();
                for entry in &entries {
                    if let Some(nv) = entry.get("name_value").and_then(|v| v.as_str()) {
                        for line in nv.lines() {
                            let clean = line.trim().trim_start_matches("*.").to_lowercase();
                            if clean.ends_with(&domain) {
                                subs.insert(clean);
                            }
                        }
                    }
                }
                let sample: Vec<String> = subs.iter().take(8).cloned().collect();
                print_kv("CT Cert Entries", &entries.len().to_string());
                print_kv("CT Subdomains", &format!("{} unique ({})", subs.len(), sample.join(", ")));
                session.push(OsintResult::new(
                    domain.clone(),
                    "DOMAIN",
                    "Native/crt.sh",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("{} cert logs; {} unique subdomains", entries.len(), subs.len()),
                    crt_url,
                    t_ct.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
        Ok(r) => print_kv("crt.sh", &format!("HTTP {} (rate-limited/busy)", r.status().as_u16())),
        Err(e) => print_kv("crt.sh", &format!("Unavailable ({e})")),
    }

    // 4. Wayback CDX historical URL sample
    let t_wb = Instant::now();
    let wb_url = format!(
        "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&limit=10&collapse=urlkey"
    );
    if let Ok(r) = client.get(&wb_url).send().await {
        if r.status().is_success() {
            if let Ok(rows) = r.json::<Vec<Vec<String>>>().await {
                let count = rows.len().saturating_sub(1);
                print_kv("Wayback Sample", &format!("{count} archived URLs retrieved"));
                session.push(OsintResult::new(
                    domain.clone(),
                    "DOMAIN",
                    "Native/WaybackCDX",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("{count} sample archived URLs"),
                    wb_url,
                    t_wb.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Optional External Domain Tools:{RESET}");

    let tools = [
        ("subfinder", vec!["-d", domain.as_str(), "-silent"]),
        ("assetfinder", vec!["--subs-only", domain.as_str()]),
        ("findomain", vec!["-t", domain.as_str(), "-q"]),
        ("dnsrecon", vec!["-d", domain.as_str()]),
        ("dnstwist", vec![domain.as_str()]),
        ("waybackurls", vec![domain.as_str()]),
        ("gau", vec![domain.as_str()]),
        ("amass", vec!["enum", "-passive", "-d", domain.as_str()]),
    ];

    for (tool, args) in &tools {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] {tool} detected — running...{RESET}");
            if let Ok(out) = run_external_tool(tool, args, 25).await {
                let count = out.stdout.lines().count();
                println!("  {BORDER_P}│{RESET}      {WHITE}{tool}: {count} lines output ({}ms){RESET}", out.duration_ms);
                for line in out.stdout.lines().take(5) {
                    println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                }
                session.push(OsintResult::new(
                    domain.clone(),
                    "DOMAIN",
                    tool.to_string(),
                    SourceClassification::OptionalAuthentication,
                    format!("EXIT {:?}", out.exit_code),
                    format!("{count} lines returned"),
                    format!("local-cli://{tool}"),
                    out.duration_ms,
                    Confidence::UnverifiedObservation,
                ));
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
