use std::time::{Duration, Instant};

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
        "WEBSITE ARCHIVE SEARCH (WAYBACK)",
        SourceClassification::ApiKeyFree,
        "Wayback Machine CDX + Common Crawl public index + waybackurls/gau",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target Domain{RESET} {ORANGE_MID}❯{RESET} "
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

    // 1. Wayback CDX API
    let t0 = Instant::now();
    let cdx_url = format!(
        "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=timestamp,original,statuscode,mimetype&limit=25&collapse=urlkey"
    );

    match client.get(&cdx_url).send().await {
        Ok(r) if r.status().is_success() => {
            if let Ok(rows) = r.json::<Vec<Vec<String>>>().await {
                let snapshots = rows.iter().skip(1).collect::<Vec<_>>();
                print_kv("Wayback Snapshots", &format!("{} sample rows retrieved", snapshots.len()));
                for row in snapshots.iter().take(15) {
                    let ts = row.first().map(String::as_str).unwrap_or("?");
                    let orig = row.get(1).map(String::as_str).unwrap_or("?");
                    let code = row.get(2).map(String::as_str).unwrap_or("?");
                    let arch = format!("https://web.archive.org/web/{ts}/{orig}");
                    println!(
                        "  {BORDER_P}│{RESET}    {GREEN}[{code}]{RESET} {MUTED}{ts}{RESET} {WHITE}{orig}{RESET}"
                    );
                    println!("  {BORDER_P}│{RESET}          {MUTED}{arch}{RESET}");
                }
                session.push(OsintResult::new(
                    domain.clone(),
                    "WAYBACK",
                    "Native/WaybackCDX",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("{} historical snapshot entries returned", snapshots.len()),
                    cdx_url,
                    t0.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
        Ok(r) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} Wayback CDX returned HTTP {}", r.status().as_u16()),
        Err(e) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} Wayback CDX unavailable: {e}"),
    }

    // 2. Common Crawl public index
    let t_cc = Instant::now();
    let coll_url = "https://index.commoncrawl.org/collinfo.json";
    if let Ok(r) = client.get(coll_url).send().await {
        if r.status().is_success() {
            if let Ok(colls) = r.json::<Vec<Value>>().await {
                if let Some(cdx_api) = colls.first().and_then(|c| c.get("cdx-api")).and_then(|v| v.as_str()) {
                    let cc_query = format!("{cdx_api}?url=*.{domain}/*&output=json&limit=10");
                    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
                    print_kv("Common Crawl Index", cdx_api);
                    if let Ok(cr) = client.get(&cc_query).send().await {
                        if cr.status().is_success() {
                            let text = cr.text().await.unwrap_or_default();
                            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                            print_kv("Common Crawl Hits", &format!("{} records", lines.len()));
                            for line in lines.iter().take(6) {
                                if let Ok(v) = serde_json::from_str::<Value>(line) {
                                    let u = v.get("url").and_then(|x| x.as_str()).unwrap_or("?");
                                    let ts = v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("?");
                                    println!("  {BORDER_P}│{RESET}    {MUTED}{ts}{RESET} {WHITE}{u}{RESET}");
                                }
                            }
                            session.push(OsintResult::new(
                                domain.clone(),
                                "WAYBACK",
                                "Native/CommonCrawl",
                                SourceClassification::ApiKeyFree,
                                "FOUND",
                                format!("{} Common Crawl index hits", lines.len()),
                                cc_query,
                                t_cc.elapsed().as_millis() as u64,
                                Confidence::Verified,
                            ));
                        }
                    }
                }
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    for (tool, args) in [
        ("waybackurls", vec![domain.as_str()]),
        ("gau", vec![domain.as_str()]),
    ] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            if let Ok(out) = run_external_tool(tool, &args, 25).await {
                println!(
                    "  {BORDER_P}│{RESET}      {WHITE}{tool}: {} archived URLs found{RESET}",
                    out.stdout.lines().count()
                );
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
