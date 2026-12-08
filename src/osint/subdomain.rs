use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use serde_json::Value;

use crate::colors::{
    read_prompt, ASH, BOLD, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET,
    WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_domain;
use crate::osint::{print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "SUBDOMAIN DISCOVERY (SUB)",
        SourceClassification::ApiKeyFree,
        "crt.sh CT logs + HackerTarget/AnubisDB + DNS verification + Subfinder/Amass",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Base Domain{RESET} {ORANGE_MID}❯{RESET} "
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
        .timeout(Duration::from_secs(12))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    let mut discovered = BTreeSet::new();

    // 1. crt.sh
    let t0 = Instant::now();
    let crt_url = format!("https://crt.sh/?q=%.{domain}&output=json");
    match client.get(&crt_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(entries) = r.json::<Vec<Value>>().await {
                let mut count = 0usize;
                for item in entries {
                    if let Some(nv) = item.get("name_value").and_then(|v| v.as_str()) {
                        for line in nv.lines() {
                            let host = line.trim().trim_start_matches("*.").to_lowercase();
                            if (host == domain || host.ends_with(&format!(".{domain}")))
                                && discovered.insert(host)
                            {
                                count += 1;
                            }
                        }
                    }
                }
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} crt.sh        : {WHITE}{count} unique subdomains{RESET}");
            }
        }
        Ok(r) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} crt.sh        : {MUTED}HTTP {}{RESET}", r.status().as_u16()),
        Err(e) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} crt.sh        : {MUTED}{e}{RESET}"),
    }

    // 2. HackerTarget free hostsearch
    let ht_url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
    if let Ok(r) = client.get(&ht_url).send().await {
        if r.status().is_success() {
            let body = r.text().await.unwrap_or_default();
            if !body.contains("error") && !body.contains("API count exceeded") {
                let mut count = 0usize;
                for line in body.lines() {
                    if let Some((host, _ip)) = line.split_once(',') {
                        let h = host.trim().to_lowercase();
                        if h.ends_with(&domain) && discovered.insert(h) {
                            count += 1;
                        }
                    }
                }
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} HackerTarget  : {WHITE}+{count} subdomains{RESET}");
            } else {
                println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} HackerTarget  : {MUTED}Rate-limited / unavailable{RESET}");
            }
        }
    }

    // 3. AnubisDB public API
    let anubis_url = format!("https://jldc.me/anubis/subdomains/{domain}");
    if let Ok(r) = client.get(&anubis_url).send().await {
        if r.status().is_success() {
            if let Ok(list) = r.json::<Vec<String>>().await {
                let mut count = 0usize;
                for item in list {
                    let h = item.trim().to_lowercase();
                    if h.ends_with(&domain) && discovered.insert(h) {
                        count += 1;
                    }
                }
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} AnubisDB      : {WHITE}+{count} subdomains{RESET}");
            }
        }
    }

    // 4. Optional external tools
    for (tool, args) in [
        ("subfinder", vec!["-d", domain.as_str(), "-silent"]),
        ("assetfinder", vec!["--subs-only", domain.as_str()]),
        ("findomain", vec!["-t", domain.as_str(), "-q"]),
        ("amass", vec!["enum", "-passive", "-d", domain.as_str()]),
    ] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} Running {tool}...");
            if let Ok(out) = run_external_tool(tool, &args, 25).await {
                let mut added = 0usize;
                for line in out.stdout.lines() {
                    let h = line.trim().to_lowercase();
                    if h.ends_with(&domain) && !h.contains(' ') && discovered.insert(h) {
                        added += 1;
                    }
                }
                println!("  {BORDER_P}│{RESET}      {WHITE}{tool}: +{added} unique subdomains{RESET}");
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    // 5. Verify a bounded set via native DNS
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let resolver =
        TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default());
    let sample: Vec<String> = discovered.iter().take(40).cloned().collect();
    println!(
        "  {BORDER_P}│{RESET}  {WHITE}{BOLD}Discovered {} unique subdomains{RESET} {MUTED}(DNS-verifying up to {}):{RESET}",
        discovered.len(),
        sample.len()
    );

    let verified_list: Vec<(String, Vec<String>)> = stream::iter(sample.into_iter().map(|sub| {
        let res = resolver.clone();
        async move {
            let ips = match res.ipv4_lookup(sub.as_str()).await {
                Ok(ans) => ans.iter().map(|ip| ip.to_string()).collect(),
                Err(_) => Vec::new(),
            };
            (sub, ips)
        }
    }))
    .buffer_unordered(16)
    .collect()
    .await;

    let mut live_count = 0usize;
    for (sub, ips) in &verified_list {
        if !ips.is_empty() {
            live_count += 1;
            println!(
                "  {BORDER_P}│{RESET}    {GREEN}[DNS]{RESET} {WHITE}{sub:<36}{RESET} {MUTED}{}{RESET}",
                ips.join(", ")
            );
        } else {
            println!(
                "  {BORDER_P}│{RESET}    {ASH}[CT ]{RESET} {MUTED}{sub}{RESET}"
            );
        }
    }

    session.push(OsintResult::new(
        domain.clone(),
        "SUBDOMAIN",
        "Native/CT+DNS",
        SourceClassification::ApiKeyFree,
        "FOUND",
        format!(
            "{} total passive subdomains; {live_count} DNS-resolved in sample",
            discovered.len()
        ),
        crt_url,
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    print_module_footer();
}
