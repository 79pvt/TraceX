use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::colors::{
    read_prompt, BORDER_P, GREEN, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_host_or_ip;
use crate::osint::{print_kv, print_module_footer, print_module_header};

async fn tcp_whois_query(server: &str, query: &str) -> Result<String, String> {
    let fut = async {
        let mut stream = TcpStream::connect((server, 43))
            .await
            .map_err(|e| format!("Connect {server}:43 failed: {e}"))?;
        let req = format!("{query}\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Write error: {e}"))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("Read error: {e}"))?;
        Ok::<String, String>(String::from_utf8_lossy(&buf).into_owned())
    };

    tokio::time::timeout(Duration::from_secs(8), fut)
        .await
        .map_err(|_| format!("WHOIS query to {server} timed out"))?
}

fn extract_referral(iana_body: &str) -> Option<String> {
    for line in iana_body.lines() {
        let lower = line.to_lowercase();
        if lower.starts_with("refer:") {
            let target = line.split_once(':')?.1.trim();
            if !target.is_empty() {
                return Some(target.to_string());
            }
        }
    }
    None
}

fn summarize_whois_lines(raw: &str) -> Vec<String> {
    let interesting_prefixes = [
        "domain name:",
        "registrar:",
        "creation date:",
        "updated date:",
        "registry expiry date:",
        "expiry date:",
        "name server:",
        "netname:",
        "netrange:",
        "organization:",
        "orgname:",
        "country:",
        "cidr:",
    ];

    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('%') || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if interesting_prefixes.iter().any(|p| lower.starts_with(p)) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "WHOIS / RDAP LOOKUP (WHOIS)",
        SourceClassification::ApiKeyFree,
        "Native TCP-43 WHOIS with IANA referral + RDAP HTTPS JSON",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Domain or IP{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let target = match validate_host_or_ip(&raw) {
        Ok(t) => t,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    // 1. Native TCP-43 WHOIS
    let t_whois = Instant::now();
    match tcp_whois_query("whois.iana.org", &target).await {
        Ok(iana_resp) => {
            let referral = extract_referral(&iana_resp);
            let final_server = referral.clone().unwrap_or_else(|| "whois.iana.org".to_string());
            let body = if let Some(ref srv) = referral {
                tcp_whois_query(srv, &target).await.unwrap_or(iana_resp)
            } else {
                iana_resp
            };

            let summary = summarize_whois_lines(&body);
            print_kv("WHOIS Server", &final_server);
            for line in summary.iter().take(12) {
                println!("  {BORDER_P}│{RESET}    {WHITE}{line}{RESET}");
            }
            if summary.is_empty() {
                for line in body.lines().filter(|l| !l.trim().is_empty()).take(8) {
                    println!("  {BORDER_P}│{RESET}    {MUTED}{line}{RESET}");
                }
            }

            session.push(OsintResult::new(
                target.clone(),
                "WHOIS",
                format!("Native/TCP43-{final_server}"),
                SourceClassification::ApiKeyFree,
                "FOUND",
                if summary.is_empty() {
                    format!("{} lines returned", body.lines().count())
                } else {
                    summary.join(" | ")
                },
                format!("whois://{final_server}/{target}"),
                t_whois.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] TCP-43 WHOIS failed: {e}{RESET}");
        }
    }

    // 2. RDAP JSON
    let t_rdap = Instant::now();
    let rdap_kind = if target.parse::<std::net::IpAddr>().is_ok() {
        "ip"
    } else {
        "domain"
    };
    let rdap_url = format!("https://rdap.org/{rdap_kind}/{target}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    match client.get(&rdap_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(json) = r.json::<Value>().await {
                let handle = json.get("handle").and_then(|v| v.as_str()).unwrap_or("N/A");
                let ldh = json
                    .get("ldhName")
                    .or_else(|| json.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("N/A");
                let events: Vec<String> = json
                    .get("events")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|e| {
                                let act = e.get("eventAction")?.as_str()?;
                                let dt = e.get("eventDate")?.as_str()?;
                                Some(format!("{act}: {dt}"))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
                print_kv("RDAP Name/Handle", &format!("{ldh} ({handle})"));
                if !events.is_empty() {
                    print_kv("RDAP Events", &events.join(" | "));
                }

                session.push(OsintResult::new(
                    target.clone(),
                    "WHOIS",
                    "Native/RDAP",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("{ldh} ({handle}); {}", events.join("; ")),
                    rdap_url,
                    t_rdap.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
        Ok(r) => print_kv("RDAP", &format!("HTTP {}", r.status().as_u16())),
        Err(e) => print_kv("RDAP", &format!("Unavailable ({e})")),
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    if is_tool_installed("whois").is_some() {
        println!("  {BORDER_P}│{RESET}  {GREEN}[+] System whois CLI available{RESET}");
        if let Ok(out) = run_external_tool("whois", &[target.as_str()], 12).await {
            println!(
                "  {BORDER_P}│{RESET}      {MUTED}whois CLI returned {} lines ({}ms){RESET}",
                out.stdout.lines().count(),
                out.duration_ms
            );
        }
    } else {
        print_missing_tool_notice("whois");
    }

    print_module_footer();
}
