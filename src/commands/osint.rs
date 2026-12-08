use crate::colors::{
    get_term_width, ASH, CHARCOAL, GREY_HOT, GREY_MID, MUTED, NEON_GREEN, RESET, SHOW_CURSOR,
};
use crate::core::executor::{check_all_tools, print_dependency_report};
use crate::core::results::OsintSession;
use crate::menu_ui::{
    prompt_menu_action, render_menu_screen, AnimationConfig, MenuInput, MenuItem, MenuState,
    MenuTransition,
};
use crate::osint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsintMenuOutcome {
    BackToMain,
    ExitApp,
}

pub fn map_osint_command(cmd_raw: &str) -> &str {
    match cmd_raw {
        "01" | "1" | "user" | "username" => "user",
        "02" | "2" | "email" | "mail" => "email",
        "03" | "3" | "domain" => "domain",
        "04" | "4" | "ip" => "ip",
        "05" | "5" | "dns" => "dns",
        "06" | "6" | "whois" | "rdap" => "whois",
        "07" | "7" | "sub" | "subdomain" | "subdomains" => "sub",
        "08" | "8" | "phone" => "phone",
        "09" | "9" | "meta" | "metadata" => "meta",
        "10" | "image" | "img" => "image",
        "11" | "web" | "website" => "web",
        "12" | "ssl" | "tls" | "cert" => "ssl",
        "13" | "wayback" | "archive" => "wayback",
        "14" | "github" | "gh" => "github",
        "15" | "secret" | "secrets" => "secret",
        "16" | "company" | "org" => "company",
        "17" | "crawl" | "crawler" => "crawl",
        "18" | "network" | "net" => "network",
        "19" | "forensics" | "forensic" => "forensics",
        "20" | "report" | "reports" => "report",
        "deps" | "dep" | "tools" | "checkdeps" => "deps",
        "back" | "b" | "main" | "menu" | "00" => "back",
        "cls" | "clear" | "refresh" | "help" | "commands" | "0" => "cls",
        "exit" | "quit" | "q" | "666" => "exit",
        other => other,
    }
}

pub const OSINT_MENU_ITEMS: &[MenuItem] = &[
    MenuItem {
        label: "01 / USER",
        desc: "Username Intelligence",
        primary_cmd: "user",
    },
    MenuItem {
        label: "02 / EMAIL",
        desc: "Email Intelligence",
        primary_cmd: "email",
    },
    MenuItem {
        label: "03 / DOMAIN",
        desc: "Domain Intelligence",
        primary_cmd: "domain",
    },
    MenuItem {
        label: "04 / IP",
        desc: "IP Intelligence",
        primary_cmd: "ip",
    },
    MenuItem {
        label: "05 / DNS",
        desc: "DNS Records Lookup",
        primary_cmd: "dns",
    },
    MenuItem {
        label: "06 / WHOIS",
        desc: "WHOIS / RDAP Lookup",
        primary_cmd: "whois",
    },
    MenuItem {
        label: "07 / SUB",
        desc: "Subdomain Discovery",
        primary_cmd: "sub",
    },
    MenuItem {
        label: "08 / PHONE",
        desc: "Phone Intelligence",
        primary_cmd: "phone",
    },
    MenuItem {
        label: "09 / META",
        desc: "Metadata Extractor",
        primary_cmd: "meta",
    },
    MenuItem {
        label: "10 / IMAGE",
        desc: "Image Analysis",
        primary_cmd: "image",
    },
    MenuItem {
        label: "11 / WEB",
        desc: "Website Intelligence",
        primary_cmd: "web",
    },
    MenuItem {
        label: "12 / SSL",
        desc: "SSL Certificate Intelligence",
        primary_cmd: "ssl",
    },
    MenuItem {
        label: "13 / WAYBACK",
        desc: "Website Archive Search",
        primary_cmd: "wayback",
    },
    MenuItem {
        label: "14 / GITHUB",
        desc: "GitHub Intelligence",
        primary_cmd: "github",
    },
    MenuItem {
        label: "15 / SECRET",
        desc: "Secret Detection",
        primary_cmd: "secret",
    },
    MenuItem {
        label: "16 / COMPANY",
        desc: "Company Intelligence",
        primary_cmd: "company",
    },
    MenuItem {
        label: "17 / CRAWL",
        desc: "Website Crawler",
        primary_cmd: "crawl",
    },
    MenuItem {
        label: "18 / NETWORK",
        desc: "Network Diagnostics",
        primary_cmd: "network",
    },
    MenuItem {
        label: "19 / FORENSICS",
        desc: "Digital Forensics",
        primary_cmd: "forensics",
    },
    MenuItem {
        label: "20 / REPORT",
        desc: "OSINT Report Generator",
        primary_cmd: "report",
    },
    MenuItem {
        label: "DEPS",
        desc: "External Tool Dependency Check",
        primary_cmd: "deps",
    },
    MenuItem {
        label: "BACK",
        desc: "Return to main menu",
        primary_cmd: "back",
    },
    MenuItem {
        label: "CLS",
        desc: "Clear current screen",
        primary_cmd: "cls",
    },
];

fn format_osint_footer(installed_tools: usize, total_tools: usize, findings_count: usize) -> String {
    format!(
        " {MUTED}20 modules{RESET}  {ASH}·{RESET}  {MUTED}{installed_tools}/{total_tools} external tools{RESET}  {ASH}·{RESET}  {GREY_MID}{findings_count} findings{RESET}"
    )
}

fn current_osint_footer(session: &OsintSession) -> String {
    let statuses = check_all_tools();
    let installed = statuses.iter().filter(|s| s.installed).count();
    let total = statuses.len();
    format_osint_footer(installed, total, session.results.len())
}

fn print_osint_screen(
    session: &OsintSession,
    state: &mut MenuState,
    transition: MenuTransition,
    cfg: &AnimationConfig,
) -> String {
    let footer = current_osint_footer(session);
    state.selected = 0;
    render_menu_screen(
        "OSINT MODULE",
        OSINT_MENU_ITEMS,
        Some(&footer),
        state,
        transition,
        cfg,
    );
    footer
}

fn draw_osint_divider() {
    let w = get_term_width().saturating_sub(4).clamp(20, 71);
    println!("  {CHARCOAL}{}{RESET}\n", "─".repeat(w));
}

pub async fn run_osint_menu(
    session: &mut OsintSession,
    state: &mut MenuState,
    cfg: &AnimationConfig,
) -> OsintMenuOutcome {
    let mut footer = print_osint_screen(session, state, MenuTransition::SmoothReplace, cfg);

    loop {
        let prompt = format!("  {GREY_HOT}OSINT{RESET} {NEON_GREEN}❯{RESET} ");
        let raw = match prompt_menu_action(
            &prompt,
            "OSINT MODULE",
            OSINT_MENU_ITEMS,
            Some(&footer),
            state,
            map_osint_command,
            cfg,
            &["back"],
        ) {
            MenuInput::Command(line) => line,
            MenuInput::Eof => {
                print!("{SHOW_CURSOR}");
                return OsintMenuOutcome::ExitApp;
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
        let target_cmd = map_osint_command(&cmd_raw);

        match target_cmd {
            "back" => return OsintMenuOutcome::BackToMain,
            "exit" => return OsintMenuOutcome::ExitApp,
            "cls" => {
                footer = print_osint_screen(session, state, MenuTransition::Full, cfg);
                continue;
            }
            "deps" => print_dependency_report(),
            "user" => osint::username::run(session).await,
            "email" => osint::email::run(session).await,
            "domain" => osint::domain::run(session).await,
            "ip" => osint::ip::run(session).await,
            "dns" => osint::dns::run(session).await,
            "whois" => osint::whois::run(session).await,
            "sub" => osint::subdomain::run(session).await,
            "phone" => osint::phone::run(session).await,
            "meta" => osint::metadata::run(session).await,
            "image" => osint::image::run(session).await,
            "web" => osint::website::run(session).await,
            "ssl" => osint::ssl::run(session).await,
            "wayback" => osint::wayback::run(session).await,
            "github" => osint::github::run(session).await,
            "secret" => osint::secret::run(session).await,
            "company" => osint::company::run(session).await,
            "crawl" => osint::crawler::run(session).await,
            "network" => osint::network::run(session).await,
            "forensics" => osint::forensics::run(session).await,
            "report" => osint::report::run(session).await,
            _ => {
                println!(
                    "  {GREY_MID}[?] Unknown OSINT command '{cmd_raw}'.{RESET} {MUTED}Type 'CLS' for OSINT menu or 'BACK' for main menu.{RESET}"
                );
            }
        }

        footer = current_osint_footer(session);
        draw_osint_divider();
    }
}
