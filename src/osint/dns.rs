use std::net::IpAddr;
use std::time::Instant;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;

use crate::colors::{
    read_prompt, BORDER_P, GREEN, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::{has_shell_metachars, validate_domain};
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "DNS INTELLIGENCE (DNS)",
        SourceClassification::ApiKeyFree,
        "Rust-native hickory-resolver: A/AAAA/MX/NS/TXT/CNAME/SOA/PTR/DNSSEC/SPF/DMARC/DKIM",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Domain{RESET} {ORANGE_MID}❯{RESET} "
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

    let dkim_prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Optional DKIM Selector{RESET} {MUTED}(blank to skip, e.g. google){RESET} {ORANGE_MID}❯{RESET} "
    );
    let dkim_sel = read_prompt(&dkim_prompt).ok().flatten().unwrap_or_default();

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    let mut opts = ResolverOpts::default();
    opts.edns0 = true;
    let resolver = TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), opts);

    let t0 = Instant::now();
    let mut first_ipv4: Option<IpAddr> = None;

    // A
    match resolver.ipv4_lookup(domain.as_str()).await {
        Ok(res) => {
            let vals: Vec<String> = res.iter().map(|ip| ip.to_string()).collect();
            if let Some(ip) = res.iter().next() {
                first_ipv4 = Some(IpAddr::V4(ip.0));
            }
            print_kv("A", &vals.join(", "));
            session.push(OsintResult::new(
                domain.clone(),
                "DNS",
                "hickory-resolver/A",
                SourceClassification::ApiKeyFree,
                "FOUND",
                vals.join(", "),
                format!("dns://{domain}/A"),
                t0.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
        Err(_) => print_kv("A", "None / NXDOMAIN"),
    }

    // AAAA
    if let Ok(res) = resolver.ipv6_lookup(domain.as_str()).await {
        let vals: Vec<String> = res.iter().map(|ip| ip.to_string()).collect();
        print_kv("AAAA", &vals.join(", "));
        session.push(OsintResult::new(
            domain.clone(),
            "DNS",
            "hickory-resolver/AAAA",
            SourceClassification::ApiKeyFree,
            "FOUND",
            vals.join(", "),
            format!("dns://{domain}/AAAA"),
            t0.elapsed().as_millis() as u64,
            Confidence::Verified,
        ));
    } else {
        print_kv("AAAA", "None");
    }

    // MX
    if let Ok(res) = resolver.mx_lookup(domain.as_str()).await {
        let vals: Vec<String> = res
            .iter()
            .map(|m| format!("{} ({})", m.exchange().to_utf8().trim_end_matches('.'), m.preference()))
            .collect();
        print_kv("MX", &vals.join(", "));
        session.push(OsintResult::new(
            domain.clone(),
            "DNS",
            "hickory-resolver/MX",
            SourceClassification::ApiKeyFree,
            "FOUND",
            vals.join(", "),
            format!("dns://{domain}/MX"),
            t0.elapsed().as_millis() as u64,
            Confidence::Verified,
        ));
    } else {
        print_kv("MX", "None");
    }

    // NS
    if let Ok(res) = resolver.ns_lookup(domain.as_str()).await {
        let vals: Vec<String> = res
            .iter()
            .map(|n| n.to_utf8().trim_end_matches('.').to_string())
            .collect();
        print_kv("NS", &vals.join(", "));
        session.push(OsintResult::new(
            domain.clone(),
            "DNS",
            "hickory-resolver/NS",
            SourceClassification::ApiKeyFree,
            "FOUND",
            vals.join(", "),
            format!("dns://{domain}/NS"),
            t0.elapsed().as_millis() as u64,
            Confidence::Verified,
        ));
    } else {
        print_kv("NS", "None");
    }

    // CNAME
    if let Ok(res) = resolver.lookup(domain.as_str(), RecordType::CNAME).await {
        let vals: Vec<String> = res.iter().map(|r| r.to_string()).collect();
        print_kv("CNAME", &vals.join(", "));
    } else {
        print_kv("CNAME", "None");
    }

    // SOA
    if let Ok(res) = resolver.soa_lookup(domain.as_str()).await {
        if let Some(soa) = res.iter().next() {
            let s = format!(
                "mname={} rname={} serial={}",
                soa.mname().to_utf8().trim_end_matches('.'),
                soa.rname().to_utf8().trim_end_matches('.'),
                soa.serial()
            );
            print_kv("SOA", &s);
            session.push(OsintResult::new(
                domain.clone(),
                "DNS",
                "hickory-resolver/SOA",
                SourceClassification::ApiKeyFree,
                "FOUND",
                s,
                format!("dns://{domain}/SOA"),
                t0.elapsed().as_millis() as u64,
                Confidence::Verified,
            ));
        }
    }

    // PTR for primary IPv4
    if let Some(ip) = first_ipv4 {
        if let Ok(ptr) = resolver.reverse_lookup(ip).await {
            let vals: Vec<String> = ptr
                .iter()
                .map(|p| p.to_utf8().trim_end_matches('.').to_string())
                .collect();
            print_kv("PTR (primary IP)", &vals.join(", "));
        }
    }

    // TXT + SPF
    if let Ok(res) = resolver.txt_lookup(domain.as_str()).await {
        let txts: Vec<String> = res.iter().map(|t| t.to_string()).collect();
        let spfs: Vec<String> = txts
            .iter()
            .filter(|s| s.to_lowercase().contains("v=spf1"))
            .cloned()
            .collect();
        print_kv("TXT Count", &txts.len().to_string());
        for t in txts.iter().take(6) {
            println!("  {BORDER_P}│{RESET}    {MUTED}TXT › {t}{RESET}");
        }
        print_kv(
            "SPF",
            &if spfs.is_empty() {
                "Not found".to_string()
            } else {
                spfs.join(" | ")
            },
        );
    }

    // DMARC
    let dmarc_name = format!("_dmarc.{domain}");
    if let Ok(res) = resolver.txt_lookup(dmarc_name.as_str()).await {
        let vals: Vec<String> = res.iter().map(|t| t.to_string()).collect();
        print_kv("DMARC", &vals.join(" | "));
    } else {
        print_kv("DMARC", "Not found");
    }

    // DKIM selector if provided
    if !dkim_sel.is_empty() {
        if has_shell_metachars(&dkim_sel) || !dkim_sel.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            print_kv("DKIM", "Invalid selector syntax");
        } else {
            let dkim_host = format!("{dkim_sel}._domainkey.{domain}");
            if let Ok(res) = resolver.txt_lookup(dkim_host.as_str()).await {
                let vals: Vec<String> = res.iter().map(|t| t.to_string()).collect();
                print_kv(&format!("DKIM ({dkim_sel})"), &vals.join(" | "));
                session.push(OsintResult::new(
                    domain.clone(),
                    "DNS",
                    "hickory-resolver/DKIM",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    vals.join(" | "),
                    format!("dns://{dkim_host}/TXT"),
                    t0.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            } else {
                print_kv(&format!("DKIM ({dkim_sel})"), "Not found");
            }
        }
    }

    // DNSSEC DS / DNSKEY check
    let has_ds = resolver
        .lookup(domain.as_str(), RecordType::DS)
        .await
        .map(|r| r.iter().count() > 0)
        .unwrap_or(false);
    let has_dnskey = resolver
        .lookup(domain.as_str(), RecordType::DNSKEY)
        .await
        .map(|r| r.iter().count() > 0)
        .unwrap_or(false);
    let dnssec_status = if has_ds || has_dnskey {
        format!("Configured (DS={has_ds}, DNSKEY={has_dnskey})")
    } else {
        "Unsigned / No DS or DNSKEY observed".to_string()
    };
    print_kv("DNSSEC", &dnssec_status);
    session.push(OsintResult::new(
        domain.clone(),
        "DNS",
        "hickory-resolver/DNSSEC",
        SourceClassification::ApiKeyFree,
        if has_ds || has_dnskey { "ENABLED" } else { "ABSENT" },
        dnssec_status,
        format!("dns://{domain}/DNSKEY"),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    if is_tool_installed("dnsrecon").is_some() {
        println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running optional dnsrecon...{RESET}");
        if let Ok(out) = run_external_tool("dnsrecon", &["-d", domain.as_str()], 20).await {
            for line in out.stdout.lines().take(8) {
                println!("  {BORDER_P}│{RESET}      {WHITE}{line}{RESET}");
            }
        }
    } else {
        print_missing_tool_notice("dnsrecon");
    }

    print_module_footer();
}
