pub mod company;
pub mod crawler;
pub mod dns;
pub mod domain;
pub mod email;
pub mod forensics;
pub mod github;
pub mod image;
pub mod ip;
pub mod metadata;
pub mod network;
pub mod phone;
pub mod report;
pub mod secret;
pub mod ssl;
pub mod subdomain;
pub mod username;
pub mod wayback;
pub mod website;
pub mod whois;

use crate::colors::{BOLD, BORDER_P, GREY_MID, MUTED, ORANGE_HOT, RESET, WHITE};
use crate::core::config::SourceClassification;

pub fn print_module_header(title: &str, classification: SourceClassification, subtitle: &str) {
    let title_len = title.chars().count();
    let dash_count = 64usize.saturating_sub(title_len);
    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}{title}{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(dash_count)
    );
    println!("  {BORDER_P}│{RESET}  {GREY_MID}{classification}{RESET}");
    println!("  {BORDER_P}│{RESET}  {MUTED}{subtitle}{RESET}");
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
}

pub fn print_module_footer() {
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}

pub fn print_kv(label: &str, value: &str) {
    println!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}{label:<22}{RESET} : {WHITE}{value}{RESET}"
    );
}
