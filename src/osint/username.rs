use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Local;
use futures::stream::{self, StreamExt};

use crate::colors::{
    read_prompt, ASH, BOLD, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET,
    WHITE,
};
use crate::core::config::{SourceClassification, DEFAULT_HTTP_TIMEOUT_SECS};
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_username;
use crate::osint::{print_module_footer, print_module_header};

struct PlatformCheck {
    name: &'static str,
    url_template: &'static str,
    not_found_markers: &'static [&'static str],
}

const PLATFORMS: &[PlatformCheck] = &[
    PlatformCheck {
        name: "GitHub",
        url_template: "https://github.com/{u}",
        not_found_markers: &["Not Found"],
    },
    PlatformCheck {
        name: "GitLab",
        url_template: "https://gitlab.com/api/v4/users?username={u}",
        not_found_markers: &["[]"],
    },
    PlatformCheck {
        name: "Reddit",
        url_template: "https://www.reddit.com/user/{u}/about.json",
        not_found_markers: &["\"error\": 404", "Not Found"],
    },
    PlatformCheck {
        name: "HackerNews",
        url_template: "https://hacker-news.firebaseio.com/v0/user/{u}.json",
        not_found_markers: &["null"],
    },
    PlatformCheck {
        name: "Dev.to",
        url_template: "https://dev.to/api/users/by_username?url={u}",
        not_found_markers: &["\"status\":404"],
    },
    PlatformCheck {
        name: "PyPI",
        url_template: "https://pypi.org/user/{u}/",
        not_found_markers: &["Page Not Found"],
    },
    PlatformCheck {
        name: "npm",
        url_template: "https://www.npmjs.com/~{u}",
        not_found_markers: &["Not Found"],
    },
    PlatformCheck {
        name: "Crates.io",
        url_template: "https://crates.io/api/v1/users/{u}",
        not_found_markers: &["Not Found"],
    },
    PlatformCheck {
        name: "Keybase",
        url_template: "https://keybase.io/{u}",
        not_found_markers: &["Not Found"],
    },
    PlatformCheck {
        name: "Codeberg",
        url_template: "https://codeberg.org/api/v1/users/{u}",
        not_found_markers: &["GetUserByName"],
    },
    PlatformCheck {
        name: "Bitbucket",
        url_template: "https://bitbucket.org/{u}/",
        not_found_markers: &["Repository not found", "404"],
    },
    PlatformCheck {
        name: "DockerHub",
        url_template: "https://hub.docker.com/v2/users/{u}/",
        not_found_markers: &["not found"],
    },
    PlatformCheck {
        name: "Chess.com",
        url_template: "https://api.chess.com/pub/player/{u}",
        not_found_markers: &["User not found"],
    },
    PlatformCheck {
        name: "Lichess",
        url_template: "https://lichess.org/api/user/{u}",
        not_found_markers: &["Not Found"],
    },
    PlatformCheck {
        name: "HuggingFace",
        url_template: "https://huggingface.co/{u}",
        not_found_markers: &["Sorry, we can't find"],
    },
    PlatformCheck {
        name: "Mastodon.social",
        url_template: "https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        not_found_markers: &["Record not found"],
    },
    PlatformCheck {
        name: "Medium",
        url_template: "https://medium.com/@{u}",
        not_found_markers: &["PAGE_NOT_FOUND", "Out of nothing, something."],
    },
    PlatformCheck {
        name: "Replit",
        url_template: "https://replit.com/@{u}",
        not_found_markers: &["404", "not found"],
    },
    PlatformCheck {
        name: "Gravatar",
        url_template: "https://en.gravatar.com/{u}.json",
        not_found_markers: &["User not found"],
    },
    PlatformCheck {
        name: "Pastebin",
        url_template: "https://pastebin.com/u/{u}",
        not_found_markers: &["Not Found (#404)"],
    },
    PlatformCheck {
        name: "Linktree",
        url_template: "https://linktr.ee/{u}",
        not_found_markers: &["The page you’re looking for doesn’t exist", "page doesn't exist"],
    },
    PlatformCheck {
        name: "Wikipedia",
        url_template: "https://en.wikipedia.org/wiki/User:{u}",
        not_found_markers: &["Wikipedia does not have a user page with this exact name"],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeState {
    Found,
    NotFound,
    Unknown,
}

async fn probe_platform(
    client: reqwest::Client,
    platform: &'static PlatformCheck,
    username: String,
) -> OsintResult {
    let t0 = Instant::now();
    let url = platform.url_template.replace("{u}", &username);
    let resp = client.get(&url).send().await;
    let dur = t0.elapsed().as_millis() as u64;

    let (state, status_str, detail, conf) = match resp {
        Ok(r) => {
            let code = r.status().as_u16();
            if code == 404 || code == 410 {
                (
                    ProbeState::NotFound,
                    format!("NOT FOUND ({code})"),
                    "Public profile URL returned 404/410 (absence is not proof)".to_string(),
                    Confidence::AbsentNotProof,
                )
            } else if code == 403 || code == 429 || code >= 500 {
                (
                    ProbeState::Unknown,
                    format!("UNKNOWN ({code})"),
                    format!("Rate-limited, blocked, or service unavailable (HTTP {code})"),
                    Confidence::UnverifiedObservation,
                )
            } else if code == 200 {
                let body = r.text().await.unwrap_or_default();
                let trimmed = body.trim();
                let is_missing_body = trimmed.is_empty()
                    || platform
                        .not_found_markers
                        .iter()
                        .any(|m| body.contains(m));
                if is_missing_body {
                    (
                        ProbeState::NotFound,
                        "NOT FOUND (body)".to_string(),
                        "Response matched missing-account marker".to_string(),
                        Confidence::AbsentNotProof,
                    )
                } else if body.contains("cf-challenge")
                    || body.contains("captcha")
                    || body.contains("Just a moment...")
                {
                    (
                        ProbeState::Unknown,
                        "UNKNOWN (CAPTCHA)".to_string(),
                        "Anti-bot or CAPTCHA challenge encountered; skipped".to_string(),
                        Confidence::UnverifiedObservation,
                    )
                } else {
                    (
                        ProbeState::Found,
                        "FOUND (200)".to_string(),
                        format!("Public profile accessible at {url}"),
                        Confidence::Verified,
                    )
                }
            } else {
                (
                    ProbeState::Unknown,
                    format!("UNKNOWN ({code})"),
                    format!("Unexpected HTTP status {code}"),
                    Confidence::UnverifiedObservation,
                )
            }
        }
        Err(e) => (
            ProbeState::Unknown,
            "UNKNOWN (ERR)".to_string(),
            format!("Network/timeout error: {e}"),
            Confidence::Error,
        ),
    };

    let mut res = OsintResult::new(
        username,
        "USERNAME",
        format!("Native/{}", platform.name),
        SourceClassification::ApiKeyFree,
        status_str,
        detail,
        url,
        dur,
        conf,
    );
    if state == ProbeState::Unknown {
        res = res.with_error("Unverified due to rate limit, challenge, or network failure");
    }
    res
}

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "USERNAME INTELLIGENCE (USER)",
        SourceClassification::ApiKeyFree,
        "Public username enumeration (Native Rust + Sherlock/Maigret/Blackbird/Socialscan)",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target Username{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let username = match validate_username(&raw) {
        Ok(u) => u,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {MUTED}Checking {} public platforms concurrently...{RESET}",
        PLATFORMS.len()
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS))
        .user_agent("TraceX-OSINT/0.9.9 (Public Profile Check)")
        .build()
        .expect("reqwest client");

    let results: Vec<OsintResult> = stream::iter(PLATFORMS.iter().map(|p| {
        let c = client.clone();
        let u = username.clone();
        async move { probe_platform(c, p, u).await }
    }))
    .buffer_unordered(12)
    .collect()
    .await;

    let mut found_count = 0usize;
    let mut not_found_count = 0usize;
    let mut unknown_count = 0usize;

    for res in &results {
        if res.status.starts_with("FOUND") {
            found_count += 1;
            println!(
                "  {BORDER_P}│{RESET}  {GREEN}[+]{RESET} {WHITE}{:<18}{RESET} {GREEN}{:<16}{RESET} {MUTED}{}{RESET}",
                res.tool_name.trim_start_matches("Native/"),
                res.status,
                res.source_url
            );
        } else if res.status.starts_with("NOT FOUND") {
            not_found_count += 1;
        } else {
            unknown_count += 1;
            println!(
                "  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} {WHITE}{:<18}{RESET} {GREY_MID}{:<16}{RESET} {MUTED}{}{RESET}",
                res.tool_name.trim_start_matches("Native/"),
                res.status,
                res.finding
            );
        }
    }

    session.extend(results.clone());

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {WHITE}{BOLD}Summary:{RESET} {GREEN}{found_count} found{RESET} │ {MUTED}{not_found_count} not found{RESET} │ {GREY_MID}{unknown_count} unknown{RESET}"
    );
    println!(
        "  {BORDER_P}│{RESET}  {ASH}Note: Missing or 404 results are not proof that an account does not exist.{RESET}"
    );

    // Optional external tools: Sherlock, Maigret, Blackbird, Socialscan
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}External Tool Integrations:{RESET}");

    let external_checks = [
        ("sherlock", vec![username.as_str(), "--timeout", "5", "--print-found"]),
        ("socialscan", vec![username.as_str()]),
        ("maigret", vec![username.as_str(), "--no-progressbar", "--timeout", "5"]),
        ("blackbird", vec!["--username", username.as_str()]),
    ];

    for (tool, args) in &external_checks {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            match run_external_tool(tool, args, 25).await {
                Ok(out) => {
                    let preview: Vec<&str> = out.stdout.lines().take(6).collect();
                    for line in &preview {
                        println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
                    }
                    session.push(OsintResult::new(
                        username.clone(),
                        "USERNAME",
                        tool.to_string(),
                        SourceClassification::ApiKeyFree,
                        format!("EXIT {:?}", out.exit_code),
                        if out.stdout.trim().is_empty() {
                            out.stderr.clone()
                        } else {
                            out.stdout.lines().take(10).collect::<Vec<_>>().join(" | ")
                        },
                        format!("local-cli://{tool}"),
                        out.duration_ms,
                        Confidence::UnverifiedObservation,
                    ));
                }
                Err(e) => {
                    println!("  {BORDER_P}│{RESET}  {RED}[!] {tool} error: {e}{RESET}");
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}[!] WhatsMyName{RESET}  {MUTED}Dataset queries can be run via Maigret/Blackbird or public JSON lists.{RESET}"
    );

    // Export standalone TXT summary
    let _ = fs::create_dir_all("output");
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let export_path = Path::new("output").join(format!("osint_user_{username}_{ts}.txt"));
    let mut export_body = format!("TraceX Username OSINT: {username} ({ts})\n\n");
    for r in &results {
        export_body.push_str(&format!(
            "[{}] {} | {} | {}\n",
            r.status, r.tool_name, r.source_url, r.finding
        ));
    }
    if fs::write(&export_path, export_body).is_ok() {
        println!(
            "  {BORDER_P}│{RESET}  {GREEN}✔ Exported results → {}{RESET}",
            export_path.display()
        );
    }

    print_module_footer();
}
