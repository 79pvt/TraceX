use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::has_shell_metachars;
use crate::osint::secret::scan_directory_for_secrets;
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "GITHUB INTELLIGENCE (GITHUB)",
        SourceClassification::OptionalAuthentication,
        "Public GitHub API discovery + authorized local repo scan (redacted) + gh/gitleaks/trufflehog",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter GitHub User, owner/repo, or Local Repo Path{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    if raw.is_empty() || has_shell_metachars(&raw) {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Empty or unsafe input.{RESET}");
        print_module_footer();
        return;
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let local_path = Path::new(raw.trim().trim_matches('"'));

    if local_path.exists() && local_path.is_dir() {
        // Authorized local repository secret scan (redacted)
        let t0 = Instant::now();
        println!(
            "  {BORDER_P}│{RESET}  {MUTED}Scanning local directory '{}' (secrets strictly redacted)...{RESET}",
            local_path.display()
        );
        let findings = scan_directory_for_secrets(local_path);
        print_kv("Redacted Findings", &findings.len().to_string());
        for f in findings.iter().take(12) {
            println!("  {BORDER_P}│{RESET}    {GREY_MID}[!]{RESET} {WHITE}{f}{RESET}");
        }
        session.push(OsintResult::new(
            local_path.display().to_string(),
            "GITHUB",
            "Native/LocalRepoScan",
            SourceClassification::Offline,
            "SCANNED",
            format!("{} redacted pattern/file hits", findings.len()),
            format!("file://{}", local_path.display()),
            t0.elapsed().as_millis() as u64,
            Confidence::UnverifiedObservation,
        ));

        let p_str = local_path.to_string_lossy().into_owned();
        for (tool, args) in [
            ("gitleaks", vec!["detect", "--source", p_str.as_str(), "--no-git", "--redact"]),
            ("trufflehog", vec!["filesystem", p_str.as_str()]),
        ] {
            if is_tool_installed(tool).is_some() {
                println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool} (redacted)...{RESET}");
                if let Ok(out) = run_external_tool(tool, &args, 25).await {
                    println!(
                        "  {BORDER_P}│{RESET}      {MUTED}{tool} finished (exit {:?}, {} lines){RESET}",
                        out.exit_code,
                        out.stdout.lines().count()
                    );
                }
            } else {
                print_missing_tool_notice(tool);
            }
        }
        print_module_footer();
        return;
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    let target = raw.trim();
    let t0 = Instant::now();

    if target.contains('/') {
        let repo_url = format!("https://api.github.com/repos/{target}");
        match client.get(&repo_url).send().await {
            Ok(r) if r.status().is_success() => {
                if let Ok(json) = r.json::<Value>().await {
                    let full_name = json.get("full_name").and_then(|v| v.as_str()).unwrap_or(target);
                    let desc = json.get("description").and_then(|v| v.as_str()).unwrap_or("N/A");
                    let stars = json.get("stargazers_count").and_then(|v| v.as_u64()).unwrap_or(0);
                    let forks = json.get("forks_count").and_then(|v| v.as_u64()).unwrap_or(0);
                    let lang = json.get("language").and_then(|v| v.as_str()).unwrap_or("N/A");
                    let html = json.get("html_url").and_then(|v| v.as_str()).unwrap_or(&repo_url);

                    print_kv("Repository", full_name);
                    print_kv("Description", desc);
                    print_kv("Language", lang);
                    print_kv("Stars / Forks", &format!("{stars} / {forks}"));
                    print_kv("URL", html);

                    session.push(OsintResult::new(
                        target.to_string(),
                        "GITHUB",
                        "Native/GitHub-RepoAPI",
                        SourceClassification::ApiKeyFree,
                        "FOUND",
                        format!("{full_name} ({lang}) ★{stars} forks:{forks}"),
                        html.to_string(),
                        t0.elapsed().as_millis() as u64,
                        Confidence::Verified,
                    ));
                }
            }
            Ok(r) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} GitHub API HTTP {}", r.status().as_u16()),
            Err(e) => println!("  {BORDER_P}│{RESET}  {RED}[!] GitHub API error: {e}{RESET}"),
        }
    } else {
        let user_url = format!("https://api.github.com/users/{target}");
        match client.get(&user_url).send().await {
            Ok(r) if r.status().is_success() => {
                if let Ok(json) = r.json::<Value>().await {
                    let login = json.get("login").and_then(|v| v.as_str()).unwrap_or(target);
                    let name = json.get("name").and_then(|v| v.as_str()).unwrap_or("N/A");
                    let repos = json.get("public_repos").and_then(|v| v.as_u64()).unwrap_or(0);
                    let followers = json.get("followers").and_then(|v| v.as_u64()).unwrap_or(0);
                    let bio = json.get("bio").and_then(|v| v.as_str()).unwrap_or("N/A");
                    let html = json.get("html_url").and_then(|v| v.as_str()).unwrap_or(&user_url);

                    print_kv("Account", login);
                    print_kv("Display Name", name);
                    print_kv("Public Repos", &repos.to_string());
                    print_kv("Followers", &followers.to_string());
                    print_kv("Bio", bio);

                    session.push(OsintResult::new(
                        target.to_string(),
                        "GITHUB",
                        "Native/GitHub-UserAPI",
                        SourceClassification::ApiKeyFree,
                        "FOUND",
                        format!("{login} ({name}) | {repos} public repos | {followers} followers"),
                        html.to_string(),
                        t0.elapsed().as_millis() as u64,
                        Confidence::Verified,
                    ));
                }
            }
            Ok(r) => println!("  {BORDER_P}│{RESET}  {GREY_MID}[?]{RESET} GitHub API HTTP {}", r.status().as_u16()),
            Err(e) => println!("  {BORDER_P}│{RESET}  {RED}[!] GitHub API error: {e}{RESET}"),
        }

        let repos_url = format!("https://api.github.com/users/{target}/repos?per_page=8&sort=updated");
        if let Ok(r) = client.get(&repos_url).send().await {
            if let Ok(list) = r.json::<Vec<Value>>().await {
                println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Recent Public Repositories:{RESET}");
                for repo in list.iter().take(8) {
                    let n = repo.get("full_name").and_then(|v| v.as_str()).unwrap_or("?");
                    let lang = repo.get("language").and_then(|v| v.as_str()).unwrap_or("-");
                    let stars = repo.get("stargazers_count").and_then(|v| v.as_u64()).unwrap_or(0);
                    println!("  {BORDER_P}│{RESET}    {WHITE}{n:<36}{RESET} {MUTED}{lang:<12} ★{stars}{RESET}");
                }
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {ASH}Note: Public GitHub search is rate-limited without auth; gh CLI / GitDorker use OPTIONAL-AUTHENTICATION.{RESET}"
    );
    for tool in ["gh", "gitleaks", "trufflehog"] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] {tool} installed and ready{RESET}");
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
