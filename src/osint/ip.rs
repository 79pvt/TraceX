use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use serde_json::Value;

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{
    find_binary, is_tool_installed, print_missing_tool_notice, run_external_tool,
};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_ip;
use crate::osint::{print_kv, print_module_footer, print_module_header};

fn reverse_ipv4(ip: std::net::Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "IP INTELLIGENCE (IP)",
        SourceClassification::ApiKeyFree,
        "RDAP registration, Team Cymru ASN, approximate GeoIP & Traceroute/MTR",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target IPv4/IPv6{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let ip = match validate_ip(&raw) {
        Ok(addr) => addr,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let ip_str = ip.to_string();
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}[!] Notice: IP geolocation is approximate and does not establish a person's physical location.{RESET}"
    );
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    // 1. RDAP IP Registration
    let t0 = Instant::now();
    let rdap_url = format!("https://rdap.org/ip/{ip_str}");
    if let Ok(r) = client.get(&rdap_url).send().await {
        if r.status().is_success() {
            if let Ok(json) = r.json::<Value>().await {
                let name = json.get("name").and_then(|v| v.as_str()).unwrap_or("N/A");
                let handle = json.get("handle").and_then(|v| v.as_str()).unwrap_or("N/A");
                let country = json.get("country").and_then(|v| v.as_str()).unwrap_or("N/A");
                let ip_type = json.get("type").and_then(|v| v.as_str()).unwrap_or("N/A");
                let start_addr = json
                    .get("startAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                let end_addr = json
                    .get("endAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");

                print_kv("RDAP Net Name", name);
                print_kv("RDAP Handle", handle);
                print_kv("IP Range", &format!("{start_addr} - {end_addr}"));
                print_kv("Allocation Type", ip_type);
                print_kv("Registry Country", country);

                session.push(OsintResult::new(
                    ip_str.clone(),
                    "IP",
                    "Native/RDAP-IP",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("Net: {name} ({handle}) {start_addr}-{end_addr} [{country}]"),
                    rdap_url,
                    t0.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
    }

    // 2. Team Cymru DNS ASN Lookup (API-key-free)
    let resolver =
        TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default());
    if let IpAddr::V4(v4) = ip {
        let t_asn = Instant::now();
        let query = format!("{}.origin.asn.cymru.com", reverse_ipv4(v4));
        if let Ok(txt) = resolver.txt_lookup(query.as_str()).await {
            if let Some(first) = txt.iter().next() {
                let val = first.to_string();
                print_kv("Cymru ASN Record", &val);
                session.push(OsintResult::new(
                    ip_str.clone(),
                    "IP",
                    "Native/Cymru-ASN",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    val,
                    format!("dns://{query}/TXT"),
                    t_asn.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
    }

    // 3. PTR Reverse DNS
    if let Ok(ptr) = resolver.reverse_lookup(ip).await {
        let ptrs: Vec<String> = ptr
            .iter()
            .map(|p| p.to_utf8().trim_end_matches('.').to_string())
            .collect();
        if !ptrs.is_empty() {
            print_kv("Reverse DNS (PTR)", &ptrs.join(", "));
        }
    }

    // 4. Approximate GeoIP (ip-api.com)
    let t_geo = Instant::now();
    let geo_url = format!("http://ip-api.com/json/{ip_str}?fields=66846719");
    if let Ok(r) = client.get(&geo_url).send().await {
        if let Ok(json) = r.json::<Value>().await {
            if json.get("status").and_then(|v| v.as_str()) == Some("success") {
                let country = json.get("country").and_then(|v| v.as_str()).unwrap_or("N/A");
                let region = json.get("regionName").and_then(|v| v.as_str()).unwrap_or("N/A");
                let city = json.get("city").and_then(|v| v.as_str()).unwrap_or("N/A");
                let isp = json.get("isp").and_then(|v| v.as_str()).unwrap_or("N/A");
                let org = json.get("org").and_then(|v| v.as_str()).unwrap_or("N/A");
                let asn = json.get("as").and_then(|v| v.as_str()).unwrap_or("N/A");

                print_kv("Approx Location", &format!("{city}, {region}, {country} (approx only)"));
                print_kv("ISP / Org", &format!("{isp} / {org}"));
                print_kv("ASN", asn);

                session.push(OsintResult::new(
                    ip_str.clone(),
                    "IP",
                    "Native/GeoIP-Approx",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("Approx: {city}, {region}, {country}; ISP: {isp}; {asn}"),
                    geo_url,
                    t_geo.elapsed().as_millis() as u64,
                    Confidence::UnverifiedObservation,
                ));
            }
        }
    }

    // 5. Route diagnostics (traceroute / tracert / mtr)
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Route Diagnostics:{RESET}");
    if is_tool_installed("mtr").is_some() {
        println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running mtr (3 cycles)...{RESET}");
        if let Ok(out) = run_external_tool("mtr", &["-r", "-c", "3", "-n", &ip_str], 20).await {
            for line in out.stdout.lines().take(12) {
                println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
            }
        }
    } else {
        print_missing_tool_notice("mtr");
        #[cfg(windows)]
        let trace_bin = ("tracert", vec!["-d", "-h", "8", "-w", "800", ip_str.as_str()]);
        #[cfg(not(windows))]
        let trace_bin = ("traceroute", vec!["-n", "-m", "8", "-w", "1", ip_str.as_str()]);

        if find_binary(&[trace_bin.0]).is_some() {
            println!("  {BORDER_P}│{RESET}  {ASH}Running system {} (max 8 hops)...{RESET}", trace_bin.0);
            let t_tr = Instant::now();
            if let Ok(out) = tokio::time::timeout(
                Duration::from_secs(12),
                tokio::process::Command::new(trace_bin.0)
                    .args(&trace_bin.1)
                    .output(),
            )
            .await
            {
                if let Ok(o) = out {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    for line in stdout.lines().take(12) {
                        println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
                    }
                    session.push(OsintResult::new(
                        ip_str.clone(),
                        "IP",
                        trace_bin.0,
                        SourceClassification::ApiKeyFree,
                        "OK",
                        format!("{} hops output", stdout.lines().count()),
                        format!("local-cli://{}", trace_bin.0),
                        t_tr.elapsed().as_millis() as u64,
                        Confidence::Verified,
                    ));
                }
            } else {
                println!("  {BORDER_P}│{RESET}  {MUTED}Traceroute timed out at 12s.{RESET}");
            }
        }
    }

    print_module_footer();
}
