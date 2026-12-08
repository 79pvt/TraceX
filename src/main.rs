mod banner;
mod colors;
mod commands;
mod core;
mod discord_checker;
mod ip_lookup;
mod mc_lookup;
mod menu_ui;
mod osint;
mod proxy_checker;
mod proxy_manager;
mod proxy_scraper;
mod web_scanner;

use std::io::{self, Write};

use colors::{
    enable_terminal_support, get_term_width, CHARCOAL, GREY_HOT, GREY_MID, MUTED, NEON_GREEN,
    RESET, SHOW_CURSOR,
};
use commands::osint::OsintMenuOutcome;
use core::results::OsintSession;
use menu_ui::{prompt_menu_action, AnimationConfig, MenuInput, MenuState, MenuTransition};

fn map_command(cmd_raw: &str) -> &str {
    match cmd_raw {
        "00" | "0" => "cls",
        "01" | "1" => "ip",
        "02" | "2" => "token",
        "03" | "3" => "scan",
        "04" | "4" => "mcip",
        "05" | "5" => "scrape",
        "06" | "6" => "check",
        "07" | "7" => "osint",
        "666" => "exit",
        other => other,
    }
}

fn draw_divider() {
    let w = get_term_width().saturating_sub(4).clamp(20, 71);
    println!("  {CHARCOAL}{}{RESET}\n", "─".repeat(w));
}

#[tokio::main]
async fn main() {
    enable_terminal_support();

    {
        let mut out = io::stdout().lock();
        let _ = out.write_all(b"\x1b]2;TraceX\x1b\\");
        let _ = out.flush();
    }

    if !banner::boot_sequence() {
        return;
    }

    let anim_cfg = AnimationConfig::from_env();
    let mut menu_state = MenuState::default();
    banner::print_banner_animated(&mut menu_state, MenuTransition::Full, &anim_cfg);

    let mut osint_session = OsintSession::new();

    let main_footer = banner::main_menu_footer();

    loop {
        let prompt = format!("  {GREY_HOT}Choice{RESET} {NEON_GREEN}❯{RESET} ");
        let raw = match prompt_menu_action(
            &prompt,
            "COMMANDS",
            banner::MAIN_MENU_ITEMS,
            Some(&main_footer),
            &mut menu_state,
            map_command,
            &anim_cfg,
            &["osint"],
        ) {
            MenuInput::Command(line) => line,
            MenuInput::Eof => {
                print!("{SHOW_CURSOR}{RESET}");
                println!("\n\n  {GREY_MID}Session interrupted{RESET}\n");
                break;
            }
        };

        if raw.is_empty() {
            continue;
        }

        let cmd_raw = raw
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_lowercase();
        let target_cmd = map_command(&cmd_raw);

        match target_cmd {
            "cls" | "refresh" | "clear" | "help" | "commands" => {
                banner::print_banner_animated(&mut menu_state, MenuTransition::Full, &anim_cfg);
                continue;
            }
            "ip" | "iplookup" => ip_lookup::run_ip_lookup().await,
            "token" | "tokens" | "discord" => discord_checker::run_discord_checker().await,
            "scan" | "portscan" | "web" => web_scanner::run_web_scanner().await,
            "mcip" | "mc" | "mclookup" => mc_lookup::run_mc_lookup().await,
            "scrape" | "proxyscrape" => proxy_scraper::run_proxy_scraper().await,
            "check" | "checkproxy" | "proxycheck" => proxy_checker::run_proxy_checker().await,
            "osint" => {
                let prev_main_selected = menu_state.selected;
                match commands::osint::run_osint_menu(&mut osint_session, &mut menu_state, &anim_cfg)
                    .await
                {
                    OsintMenuOutcome::BackToMain => {
                        menu_state.selected = prev_main_selected;
                        banner::print_banner_animated(
                            &mut menu_state,
                            MenuTransition::SmoothReplace,
                            &anim_cfg,
                        );
                        continue;
                    }
                    OsintMenuOutcome::ExitApp => {
                        print!("{SHOW_CURSOR}{RESET}");
                        println!("\n  {GREY_MID}Session ended{RESET}\n");
                        break;
                    }
                }
            }
            "exit" | "quit" | "q" => {
                print!("{SHOW_CURSOR}{RESET}");
                println!("\n  {GREY_MID}Session ended{RESET}\n");
                break;
            }
            _ => {
                println!(
                    "  {GREY_MID}Unknown command '{cmd_raw}'.{RESET} {MUTED}Type 00 to refresh the menu.{RESET}"
                );
            }
        }

        draw_divider();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::osint::map_osint_command;
    use crate::core::results::{mask_secret_value, redact_sensitive};
    use crate::core::validation::{
        has_shell_metachars, validate_domain, validate_email, validate_ip, validate_phone,
        validate_url, validate_username,
    };
    use serde_json::json;

    #[test]
    fn test_command_mapping() {
        assert_eq!(map_command("00"), "cls");
        assert_eq!(map_command("0"), "cls");
        assert_eq!(map_command("01"), "ip");
        assert_eq!(map_command("1"), "ip");
        assert_eq!(map_command("02"), "token");
        assert_eq!(map_command("03"), "scan");
        assert_eq!(map_command("04"), "mcip");
        assert_eq!(map_command("05"), "scrape");
        assert_eq!(map_command("06"), "check");
        assert_eq!(map_command("07"), "osint");
        assert_eq!(map_command("7"), "osint");
        assert_eq!(map_command("666"), "exit");
        assert_eq!(map_command("scan"), "scan");
    }

    #[test]
    fn test_osint_submenu_mapping() {
        assert_eq!(map_osint_command("01"), "user");
        assert_eq!(map_osint_command("1"), "user");
        assert_eq!(map_osint_command("user"), "user");
        assert_eq!(map_osint_command("12"), "ssl");
        assert_eq!(map_osint_command("20"), "report");
        assert_eq!(map_osint_command("back"), "back");
        assert_eq!(map_osint_command("cls"), "cls");
        assert_eq!(map_osint_command("exit"), "exit");
        assert_eq!(map_osint_command("deps"), "deps");
    }

    #[test]
    fn test_osint_validators_and_redaction() {
        assert_eq!(validate_domain("https://Example.COM/path").unwrap(), "example.com");
        assert!(validate_domain("-bad.com").is_err());
        assert!(validate_domain("evil.com;rm -rf /").is_err());

        assert!(validate_ip("8.8.8.8").is_ok());
        assert!(validate_ip("not-an-ip").is_err());

        assert!(validate_url("example.com").is_ok());
        assert!(validate_url("ftp://example.com").is_err());

        assert_eq!(validate_username("octocat").unwrap(), "octocat");
        assert!(validate_username("--help").is_err());

        let (norm, local, dom) = validate_email("User.Name@Example.COM").unwrap();
        assert_eq!(norm, "User.Name@example.com");
        assert_eq!(local, "User.Name");
        assert_eq!(dom, "example.com");

        assert_eq!(validate_phone("+1 (415) 555-2671").unwrap(), "+14155552671");
        assert!(validate_phone("abc").is_err());
        assert!(has_shell_metachars("foo|bar"));

        let red = redact_sensitive("token=ghp_1234567890abcdefghij");
        assert!(!red.contains("abcdefghij"));
        assert!(red.contains("REDACTED"));
        assert!(mask_secret_value("AKIAIOSFODNN7EXAMPLE").contains("REDACTED"));
    }

    #[test]
    fn test_phone_and_magic_offline() {
        let (cc, country, _, nsn, _) = osint::phone::parse_phone_metadata("+447911123456");
        assert_eq!(cc, "44");
        assert_eq!(country, "United Kingdom");
        assert_eq!(nsn, "7911123456");

        assert_eq!(osint::metadata::detect_magic_type(b"%PDF-1.7"), "PDF Document");
        assert_eq!(
            osint::metadata::detect_magic_type(b"\x89PNG\r\n\x1a\n"),
            "PNG Image"
        );
    }

    #[test]
    fn test_lerp_bounds() {
        assert_eq!(colors::lerp([0, 0, 0], [200, 100, 50], 0.0), [0, 0, 0]);
        assert_eq!(colors::lerp([0, 0, 0], [200, 100, 50], 1.0), [200, 100, 50]);
        assert_eq!(colors::lerp([0, 0, 0], [200, 100, 50], 0.5), [100, 50, 25]);
    }

    #[test]
    fn test_clean_url_to_domain() {
        assert_eq!(
            web_scanner::clean_url_to_domain("https://example.com:8443/path"),
            "example.com"
        );
        assert_eq!(
            web_scanner::clean_url_to_domain("example.com"),
            "example.com"
        );
        assert_eq!(
            web_scanner::clean_url_to_domain("127.0.0.1:8080"),
            "127.0.0.1"
        );
    }

    #[test]
    fn test_pack_varint_and_motd() {
        assert_eq!(mc_lookup::pack_varint(0), vec![0x00]);
        assert_eq!(mc_lookup::pack_varint(47), vec![47]);
        assert_eq!(mc_lookup::pack_varint(300), vec![0xAC, 0x02]);

        let motd = json!({
            "text": "§aWelcome ",
            "extra": [{"text": "§lPlayers"}]
        });
        assert_eq!(mc_lookup::clean_motd(&motd), "Welcome Players");
    }

    #[test]
    fn test_snowflake_to_date() {
        assert_eq!(
            discord_checker::snowflake_to_date("175928847299117063"),
            Some("2016-04-30".to_string())
        );
        assert_eq!(discord_checker::snowflake_to_date("not-a-number"), None);
    }

    #[test]
    fn test_proxy_parsing_and_normalization() {
        let p1 = proxy_checker::parse_proxy_str("127.0.0.1:8080").unwrap();
        assert_eq!(p1.host, "127.0.0.1");
        assert_eq!(p1.port, 8080);
        assert!(p1.user.is_none());

        let p2 = proxy_checker::parse_proxy_str("socks5://user:pass@10.0.0.1:1080").unwrap();
        assert_eq!(p2.host, "10.0.0.1");
        assert_eq!(p2.port, 1080);
        assert_eq!(p2.user, Some("user"));
        assert_eq!(p2.pass, Some("pass"));

        assert_eq!(
            proxy_manager::normalize_proxy_url("1.2.3.4:1080"),
            Some("socks5://1.2.3.4:1080".to_string())
        );
        assert_eq!(
            proxy_manager::normalize_proxy_url("http://1.2.3.4:8080"),
            Some("http://1.2.3.4:8080".to_string())
        );
    }
}
