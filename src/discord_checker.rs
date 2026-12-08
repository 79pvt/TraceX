use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use chrono::DateTime;
use futures::stream::{self, StreamExt};
use serde_json::Value;

use crate::colors::{
    lerp, rgb, AMBER, ASH, BOLD, BORDER_P, GREEN, HIDE_CURSOR, MUTED, ORANGE_HOT, ORANGE_MID, RED,
    RESET, SHOW_CURSOR, SPINNER, WHITE,
};

const DISCORD_API: &str = "https://discord.com/api/v10/users/@me";
const TOKENS_FILE: &str = "./tokens.txt";
const OUTPUT_DIR: &str = "output";
const MAX_WORKERS: usize = 20;

#[derive(Debug)]
struct TokenResult {
    valid: bool,
    token: String,
    username: String,
    id: String,
    email: String,
    phone: String,
    mfa: bool,
    nitro: u64,
    created: String,
    status: String,
}

pub fn snowflake_to_date(id_str: &str) -> Option<String> {
    let uid: u64 = id_str.parse().ok()?;
    let epoch_secs = ((uid >> 22) + 1_420_070_400_000) / 1000;
    let dt = DateTime::from_timestamp(epoch_secs as i64, 0)?;
    Some(dt.format("%Y-%m-%d").to_string())
}

async fn check_token(client: reqwest::Client, token: String) -> TokenResult {
    let token = token.trim().to_string();
    let resp = client
        .get(DISCORD_API)
        .header("Authorization", &token)
        .header("Content-Type", "application/json")
        .send()
        .await;

    match resp {
        Ok(r) => {
            let status_code = r.status().as_u16();
            if status_code == 200 {
                if let Ok(data) = r.json::<Value>().await {
                    let uname = data
                        .get("username")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?");
                    let discrim = data
                        .get("discriminator")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    let id = data
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                        .to_string();
                    let created = snowflake_to_date(&id).unwrap_or_else(|| "N/A".to_string());
                    let email = data
                        .get("email")
                        .and_then(|v| v.as_str())
                        .unwrap_or("N/A")
                        .to_string();
                    let phone = data
                        .get("phone")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("N/A")
                        .to_string();
                    let mfa = data
                        .get("mfa_enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let nitro = data
                        .get("premium_type")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);

                    return TokenResult {
                        valid: true,
                        token,
                        username: format!("{uname}#{discrim}"),
                        id,
                        email,
                        phone,
                        mfa,
                        nitro,
                        created,
                        status: status_code.to_string(),
                    };
                }
            }
            TokenResult {
                valid: false,
                token,
                username: String::new(),
                id: String::new(),
                email: String::new(),
                phone: String::new(),
                mfa: false,
                nitro: 0,
                created: String::new(),
                status: status_code.to_string(),
            }
        }
        Err(_) => TokenResult {
            valid: false,
            token,
            username: String::new(),
            id: String::new(),
            email: String::new(),
            phone: String::new(),
            mfa: false,
            nitro: 0,
            created: String::new(),
            status: "ERR".to_string(),
        },
    }
}

pub async fn run_discord_checker() {
    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}DISCORD TOKEN CHECKER{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(49)
    );

    if !Path::new(TOKENS_FILE).exists() {
        println!(
            "  {BORDER_P}│{RESET}  {RED}[!] '{TOKENS_FILE}' not found.{RESET} {MUTED}Create it and put one token per line.{RESET}"
        );
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    let raw = match fs::read_to_string(TOKENS_FILE) {
        Ok(s) => s,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Failed to read '{TOKENS_FILE}': {e}{RESET}");
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
            return;
        }
    };

    let tokens: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();

    if tokens.is_empty() {
        println!("  {BORDER_P}│{RESET}  {AMBER}[!] '{TOKENS_FILE}' is empty.{RESET}");
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    if let Err(e) = fs::create_dir_all(OUTPUT_DIR) {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Failed to create '{OUTPUT_DIR}': {e}{RESET}");
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    let total = tokens.len();
    println!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Loaded {WHITE}{BOLD}{total}{RESET}{ORANGE_HOT} tokens.{RESET} {MUTED}Checking with {MAX_WORKERS} workers...{RESET}"
    );
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}{:<5}{:<28}{:<10}{:<8}MFA{RESET}",
        "#", "USERNAME", "STATUS", "NITRO"
    );
    println!("  {BORDER_P}│{RESET}  {ASH}{}{RESET}", "─".repeat(65));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .expect("reqwest client");

    let mut valid_results: Vec<TokenResult> = Vec::new();
    let mut invalid_results: Vec<TokenResult> = Vec::new();
    let mut completed = 0usize;
    let mut spin_idx = 0usize;

    {
        let mut out = io::stdout().lock();
        let _ = out.write_all(HIDE_CURSOR.as_bytes());
        let _ = out.flush();
    }

    let mut stream = stream::iter(tokens.into_iter().map(|tk| {
        let c = client.clone();
        async move { check_token(c, tk).await }
    }))
    .buffer_unordered(MAX_WORKERS);

    while let Some(res) = stream.next().await {
        completed += 1;
        if res.valid {
            let nitro_lbl = match res.nitro {
                0 => "None",
                1 => "Classic",
                2 => "Nitro",
                3 => "Basic",
                _ => "?",
            };
            let mfa_lbl = if res.mfa {
                format!("{GREEN}YES{RESET}")
            } else {
                format!("{AMBER}NO{RESET}")
            };
            println!(
                "\r  {BORDER_P}│{RESET}  {GREEN}{BOLD}{completed:<5}{RESET}{WHITE}{:<28}{RESET}{GREEN}VALID     {RESET}{AMBER}{nitro_lbl:<8}{RESET}{mfa_lbl}",
                res.username
            );
            valid_results.push(res);
        } else {
            invalid_results.push(res);
            let sp = SPINNER[spin_idx % SPINNER.len()];
            spin_idx += 1;
            let t_v = completed as f64 / total.max(1) as f64;
            let [r_c, g_c, b_c] = lerp([255, 120, 20], [245, 158, 11], t_v);
            let mut out = io::stdout().lock();
            let _ = write!(
                out,
                "\r  {BORDER_P}│{RESET}  {}{sp}{RESET} {MUTED}Checking... ({completed}/{total}) Valid: {GREEN}{}{RESET}{MUTED}  Invalid: {RED}{}{RESET}  ",
                rgb(r_c, g_c, b_c),
                valid_results.len(),
                invalid_results.len()
            );
            let _ = out.flush();
        }
    }

    {
        let mut out = io::stdout().lock();
        let _ = out.write_all(SHOW_CURSOR.as_bytes());
        let _ = out.flush();
    }
    println!("\n  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    let valid_path = Path::new(OUTPUT_DIR).join("valid_tokens.txt");
    let invalid_path = Path::new(OUTPUT_DIR).join("invalid_tokens.txt");

    let valid_text: String = valid_results
        .iter()
        .map(|r| {
            format!(
                "[{}] | ID: {} | Email: {} | Phone: {} | Nitro: {} | MFA: {} | Created: {} | Token: {}\n",
                r.username, r.id, r.email, r.phone, r.nitro, r.mfa, r.created, r.token
            )
        })
        .collect();
    let _ = fs::write(&valid_path, valid_text);

    let invalid_text: String = invalid_results
        .iter()
        .map(|r| format!("{} | HTTP {}\n", r.token, r.status))
        .collect();
    let _ = fs::write(&invalid_path, invalid_text);

    println!(
        "  {BORDER_P}│{RESET}  {WHITE}{BOLD}SCAN COMPLETE{RESET} — {GREEN}{} valid{RESET} / {RED}{} invalid{RESET}",
        valid_results.len(),
        invalid_results.len()
    );
    println!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}✦ Results saved: output/valid_tokens.txt & output/invalid_tokens.txt{RESET}"
    );
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}
