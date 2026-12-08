use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use url::Url;

use crate::colors::{
    read_prompt, ASH, BOLD, BORDER_P, GREEN, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};

pub const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (465, "SMTPS"),
    (587, "SMTP Submit"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (1433, "MSSQL"),
    (1521, "Oracle DB"),
    (2082, "cPanel HTTP"),
    (2083, "cPanel HTTPS"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (25565, "Minecraft"),
];

pub fn clean_url_to_domain(url_str: &str) -> String {
    let trimmed = url_str.trim();
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };

    if let Ok(parsed) = Url::parse(&with_scheme) {
        if let Some(host) = parsed.host_str() {
            return host.trim_matches(&['[', ']'][..]).to_string();
        }
    }

    let host = trimmed.split('/').next().unwrap_or(trimmed);
    if !host.starts_with('[') {
        if let Some((h, _)) = host.split_once(':') {
            return h.to_string();
        }
    }
    host.to_string()
}

async fn grab_banner(ip: IpAddr, port: u16) -> String {
    let timeout_dur = Duration::from_millis(1500);
    let fut = async {
        let mut stream = TcpStream::connect((ip, port)).await.ok()?;
        if port == 80 || port == 8080 {
            let req = format!("HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.ok()?;
        } else {
            stream.write_all(b"\r\n").await.ok()?;
        }
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        let first_line = text.trim().lines().next().unwrap_or("").trim();
        if first_line.is_empty() {
            None
        } else {
            Some(first_line.chars().take(40).collect::<String>())
        }
    };

    match tokio::time::timeout(timeout_dur, fut).await {
        Ok(Some(b)) => b,
        _ => "—".to_string(),
    }
}

async fn check_port(ip: IpAddr, port: u16, service: &'static str) -> Option<(u16, &'static str, String)> {
    let conn = tokio::time::timeout(
        Duration::from_millis(1200),
        TcpStream::connect((ip, port)),
    )
    .await;

    if let Ok(Ok(stream)) = conn {
        drop(stream);
        let banner = grab_banner(ip, port).await;
        Some((port, service, banner))
    } else {
        None
    }
}

pub async fn run_web_scanner() {
    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}WEBSITE IP & PORT SCANNER{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(45)
    );
    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target URL or Domain{RESET} {ORANGE_MID}❯{RESET} "
    );
    let target_in = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    if target_in.is_empty() {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Target cannot be empty.{RESET}");
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    let domain = clean_url_to_domain(&target_in);
    let ip: IpAddr = match lookup_host((domain.as_str(), 0)).await {
        Ok(mut addrs) => {
            let all: Vec<IpAddr> = addrs.by_ref().map(|a| a.ip()).collect();
            match all.iter().find(|a| a.is_ipv4()).or_else(|| all.first()) {
                Some(a) => *a,
                None => {
                    println!(
                        "  {BORDER_P}│{RESET}  {RED}[!] DNS Resolution failed for '{domain}': no addresses{RESET}"
                    );
                    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
                    return;
                }
            }
        }
        Err(e) => {
            println!(
                "  {BORDER_P}│{RESET}  {RED}[!] DNS Resolution failed for '{domain}': {e}{RESET}"
            );
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
            return;
        }
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Target Host{RESET}  : {WHITE}{BOLD}{domain}{RESET}");
    println!("  {BORDER_P}│{RESET}  {ORANGE_HOT}Resolved IP{RESET}   : {WHITE}{BOLD}{ip}{RESET}");
    println!(
        "  {BORDER_P}│{RESET}  {MUTED}Scanning {} ports with banner grabbing...{RESET}",
        COMMON_PORTS.len()
    );
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}{:<8}{:<18}{:<10}BANNER{RESET}",
        "PORT", "SERVICE", "STATUS"
    );
    println!("  {BORDER_P}│{RESET}  {ASH}{}{RESET}", "─".repeat(65));

    let mut open_count = 0usize;
    let t0 = Instant::now();

    let mut stream = stream::iter(
        COMMON_PORTS
            .iter()
            .map(|&(port, srv)| check_port(ip, port, srv)),
    )
    .buffer_unordered(40);

    while let Some(res) = stream.next().await {
        if let Some((port, srv, banner)) = res {
            open_count += 1;
            println!(
                "  {BORDER_P}│{RESET}  {ORANGE_HOT}{BOLD}{port:<8}{RESET}{WHITE}{srv:<18}{RESET}{GREEN}OPEN      {RESET}{ASH}{banner}{RESET}"
            );
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    if open_count == 0 {
        println!("  {BORDER_P}│{RESET}  {MUTED}No open ports found.{RESET}");
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {WHITE}{BOLD}SCAN COMPLETE{RESET} — {GREEN}{open_count} open port(s){RESET} found in {ORANGE_HOT}{elapsed:.2}s{RESET}"
    );
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}
