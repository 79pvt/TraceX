use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use scraper::{Html, Selector};

use crate::colors::{
    read_prompt, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_url;
use crate::osint::{print_kv, print_module_footer, print_module_header};

fn detect_technologies(headers: &reqwest::header::HeaderMap, html_lower: &str) -> Vec<&'static str> {
    let mut tech = BTreeSet::new();
    let server = headers
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let powered = headers
        .get("x-powered-by")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    if server.contains("cloudflare") || headers.contains_key("cf-ray") {
        tech.insert("Cloudflare");
    }
    if server.contains("nginx") {
        tech.insert("Nginx");
    }
    if server.contains("apache") {
        tech.insert("Apache");
    }
    if powered.contains("php") {
        tech.insert("PHP");
    }
    if powered.contains("express") {
        tech.insert("Express.js");
    }
    if powered.contains("next.js") || html_lower.contains("_next/static") {
        tech.insert("Next.js");
    }
    if html_lower.contains("wp-content") || html_lower.contains("wp-includes") {
        tech.insert("WordPress");
    }
    if html_lower.contains("react") || html_lower.contains("data-reactroot") {
        tech.insert("React");
    }
    if html_lower.contains("vue") || html_lower.contains("__vue__") {
        tech.insert("Vue.js");
    }
    if html_lower.contains("tailwind") {
        tech.insert("Tailwind CSS");
    }
    if html_lower.contains("bootstrap") {
        tech.insert("Bootstrap");
    }
    if html_lower.contains("jquery") {
        tech.insert("jQuery");
    }
    if html_lower.contains("googletagmanager") || html_lower.contains("gtag(") {
        tech.insert("Google Tag Manager / Analytics");
    }

    tech.into_iter().collect()
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "WEBSITE INTELLIGENCE (WEB)",
        SourceClassification::ApiKeyFree,
        "HTTP headers, tech stack, metadata, robots/sitemap + WhatWeb/HTTPx/Katana/LinkFinder",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target URL or Domain{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let url = match validate_url(&raw) {
        Ok(u) => u,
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

    let t0 = Instant::now();
    let resp = match client.get(url.as_str()).send().await {
        Ok(r) => r,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] HTTP request failed: {e}{RESET}");
            session.push(
                OsintResult::new(
                    url.to_string(),
                    "WEBSITE",
                    "Native/HTTP",
                    SourceClassification::InternetRequired,
                    "FAILED",
                    "Failed to fetch website",
                    url.to_string(),
                    t0.elapsed().as_millis() as u64,
                    Confidence::Error,
                )
                .with_error(e.to_string()),
            );
            print_module_footer();
            return;
        }
    };

    let status = resp.status();
    let final_url = resp.url().to_string();
    let headers = resp.headers().clone();
    let body = resp.text().await.unwrap_or_default();
    let dur = t0.elapsed().as_millis() as u64;

    print_kv("Final URL", &final_url);
    print_kv("HTTP Status", &status.to_string());

    for hname in ["server", "x-powered-by", "content-type"] {
        if let Some(v) = headers.get(hname).and_then(|x| x.to_str().ok()) {
            print_kv(hname, v);
        }
    }

    let sec_headers = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ];
    let present_sec: Vec<&str> = sec_headers
        .iter()
        .copied()
        .filter(|h| headers.contains_key(*h))
        .collect();
    print_kv(
        "Security Headers",
        &format!("{}/{} ({})", present_sec.len(), sec_headers.len(), present_sec.join(", ")),
    );

    let html_lower = body.to_lowercase();
    let techs = detect_technologies(&headers, &html_lower);
    let tech_str = if techs.is_empty() {
        "None fingerprinted".to_string()
    } else {
        techs.join(", ")
    };
    print_kv("Technologies", &tech_str);

    let (title, meta_desc, link_count, script_count) = {
        let doc = Html::parse_document(&body);
        let title_sel = Selector::parse("title").unwrap();
        let meta_sel = Selector::parse("meta").unwrap();
        let a_sel = Selector::parse("a[href]").unwrap();
        let script_sel = Selector::parse("script[src]").unwrap();

        let title = doc
            .select(&title_sel)
            .next()
            .map(|el| el.text().collect::<String>().trim().to_string())
            .unwrap_or_else(|| "N/A".to_string());

        let mut desc = String::new();
        for m in doc.select(&meta_sel) {
            if let Some(name) = m.value().attr("name") {
                if name.eq_ignore_ascii_case("description") {
                    desc = m.value().attr("content").unwrap_or("").trim().to_string();
                }
            }
        }
        (
            title,
            desc,
            doc.select(&a_sel).count(),
            doc.select(&script_sel).count(),
        )
    };

    print_kv("Page Title", &title);
    if !meta_desc.is_empty() {
        let short_desc: String = meta_desc.chars().take(65).collect();
        print_kv("Meta Description", &short_desc);
    }
    print_kv("Links / Scripts", &format!("{link_count} <a> links, {script_count} <script> tags"));

    // robots.txt & sitemap.xml check
    if let Ok(robots_url) = url.join("/robots.txt") {
        if let Ok(rr) = client.get(robots_url).send().await {
            print_kv("robots.txt", &format!("HTTP {}", rr.status().as_u16()));
        }
    }
    if let Ok(sitemap_url) = url.join("/sitemap.xml") {
        if let Ok(sr) = client.get(sitemap_url).send().await {
            print_kv("sitemap.xml", &format!("HTTP {}", sr.status().as_u16()));
        }
    }

    session.push(OsintResult::new(
        url.to_string(),
        "WEBSITE",
        "Native/WebFingerprint",
        SourceClassification::ApiKeyFree,
        format!("HTTP {}", status.as_u16()),
        format!("Title: {title}; Tech: {tech_str}; Security headers: {}/{}", present_sec.len(), sec_headers.len()),
        final_url.clone(),
        dur,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}External Web Tools:{RESET}");
    let url_s = url.to_string();
    for (tool, args) in [
        ("httpx", vec!["-u", url_s.as_str(), "-title", "-tech-detect", "-status-code", "-silent"]),
        ("whatweb", vec![url_s.as_str()]),
        ("katana", vec!["-u", url_s.as_str(), "-d", "1", "-silent"]),
        ("hakrawler", vec![]),
        ("linkfinder", vec![]),
        ("gau", vec![url.host_str().unwrap_or("")]),
        ("waybackurls", vec![url.host_str().unwrap_or("")]),
    ] {
        if is_tool_installed(tool).is_some() {
            if args.is_empty() {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} {WHITE}{tool}{RESET} {MUTED}installed (use Crawler module 17 for interactive runs){RESET}");
            } else {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
                if let Ok(out) = run_external_tool(tool, &args, 20).await {
                    for line in out.stdout.lines().take(6) {
                        println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                    }
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
