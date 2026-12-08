use std::collections::{BTreeSet, HashSet, VecDeque};
use std::time::{Duration, Instant};

use regex::Regex;
use scraper::{Html, Selector};

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_url;
use crate::osint::{print_kv, print_module_footer, print_module_header};

fn parse_robots_disallow(robots_txt: &str) -> Vec<String> {
    let mut active = false;
    let mut disallows = Vec::new();
    for line in robots_txt.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let lower = clean.to_lowercase();
        if let Some(agent) = lower.strip_prefix("user-agent:") {
            active = agent.trim() == "*";
        } else if active {
            if let Some(path) = clean.split_once(':').map(|x| x.1.trim()) {
                if lower.starts_with("disallow:") && !path.is_empty() {
                    disallows.push(path.to_string());
                }
            }
        }
    }
    disallows
}

fn is_disallowed(path: &str, disallows: &[String]) -> bool {
    disallows.iter().any(|rule| {
        if rule == "/" {
            true
        } else {
            path.starts_with(rule)
        }
    })
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "WEB CRAWLER (CRAWL)",
        SourceClassification::ApiKeyFree,
        "Polite Rust BFS crawler (robots.txt aware, depth/rate limited) + Katana/Hakrawler/LinkFinder",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Start URL{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let start_url = match validate_url(&raw) {
        Ok(u) => u,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let depth_prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Max Depth{RESET} {MUTED}(1-3, default 1){RESET} {ORANGE_MID}❯{RESET} "
    );
    let max_depth: usize = read_prompt(&depth_prompt)
        .ok()
        .flatten()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 3);

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT-Crawler/0.9.9 (+respects-robots)")
        .build()
        .expect("client");

    let disallows = if let Ok(robots_url) = start_url.join("/robots.txt") {
        if let Ok(r) = client.get(robots_url).send().await {
            if r.status().is_success() {
                parse_robots_disallow(&r.text().await.unwrap_or_default())
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    print_kv("robots.txt Disallows", &disallows.len().to_string());
    print_kv("Max Depth / Max Pages", &format!("{max_depth} / 20 (250ms rate limit)"));

    let t0 = Instant::now();
    let base_host = start_url.host_str().unwrap_or("").to_string();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut found_urls = BTreeSet::new();
    let mut js_endpoints = BTreeSet::new();
    let ep_re = Regex::new(r#"["'](/[a-zA-Z0-9_\-/\.]{3,60})["']"#).unwrap();

    queue.push_back((start_url.clone(), 0usize));
    visited.insert(start_url.to_string());

    let mut pages_crawled = 0usize;
    while let Some((current, depth)) = queue.pop_front() {
        if pages_crawled >= 20 {
            break;
        }
        if is_disallowed(current.path(), &disallows) {
            println!("  {BORDER_P}│{RESET}  {MUTED}[robots] Skipped {}{RESET}", current.path());
            continue;
        }
        if pages_crawled > 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let resp = match client.get(current.as_str()).send().await {
            Ok(r) => r,
            Err(_) => continue,
        };
        pages_crawled += 1;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();

        let (title, links, scripts) = {
            let doc = Html::parse_document(&body);
            let title_sel = Selector::parse("title").unwrap();
            let a_sel = Selector::parse("a[href]").unwrap();
            let s_sel = Selector::parse("script[src]").unwrap();

            let title = doc
                .select(&title_sel)
                .next()
                .map(|el| el.text().collect::<String>().trim().to_string())
                .unwrap_or_else(|| "No Title".to_string());

            let links: Vec<String> = doc
                .select(&a_sel)
                .filter_map(|el| el.value().attr("href").map(ToOwned::to_owned))
                .collect();
            let scripts: Vec<String> = doc
                .select(&s_sel)
                .filter_map(|el| el.value().attr("src").map(ToOwned::to_owned))
                .collect();
            (title, links, scripts)
        };

        println!(
            "  {BORDER_P}│{RESET}  {GREEN}[{status}]{RESET} {WHITE}{current}{RESET} {MUTED}— {title}{RESET}"
        );

        for cap in ep_re.captures_iter(&body) {
            if let Some(m) = cap.get(1) {
                js_endpoints.insert(m.as_str().to_string());
            }
        }

        for href in links {
            if let Ok(joined) = current.join(&href) {
                if matches!(joined.scheme(), "http" | "https") {
                    let clean = joined.to_string();
                    found_urls.insert(clean.clone());
                    if depth < max_depth
                        && joined.host_str() == Some(base_host.as_str())
                        && visited.insert(clean)
                    {
                        queue.push_back((joined, depth + 1));
                    }
                }
            }
        }
        for src in scripts {
            if let Ok(joined) = current.join(&src) {
                found_urls.insert(joined.to_string());
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    print_kv("Pages Crawled", &pages_crawled.to_string());
    print_kv("Extracted URLs", &found_urls.len().to_string());
    print_kv("Inline Path Tokens", &js_endpoints.len().to_string());
    for ep in js_endpoints.iter().take(8) {
        println!("  {BORDER_P}│{RESET}    {ASH}›{RESET} {MUTED}{ep}{RESET}");
    }

    session.push(OsintResult::new(
        start_url.to_string(),
        "CRAWLER",
        "Native/ScraperCrawler",
        SourceClassification::ApiKeyFree,
        "CRAWLED",
        format!(
            "{pages_crawled} pages crawled; {} URLs extracted; {} path tokens",
            found_urls.len(),
            js_endpoints.len()
        ),
        start_url.to_string(),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let u_str = start_url.to_string();
    let d_str = max_depth.to_string();
    for (tool, args) in [
        ("katana", vec!["-u", u_str.as_str(), "-d", d_str.as_str(), "-silent"]),
        ("hakrawler", vec!["-d", d_str.as_str()]),
        ("linkfinder", vec!["-i", u_str.as_str(), "-o", "cli"]),
    ] {
        if is_tool_installed(tool).is_some() {
            if tool == "hakrawler" {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} {tool} installed (accepts URL via stdin)");
            } else if let Ok(out) = run_external_tool(tool, &args, 25).await {
                for line in out.stdout.lines().take(6) {
                    println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
