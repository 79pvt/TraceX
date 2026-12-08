use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

use crate::colors::{
    read_prompt, ASH, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{
    find_binary, is_tool_installed, print_missing_tool_notice, run_external_tool,
};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_host_or_ip;
use crate::osint::{print_kv, print_module_footer, print_module_header};

const DIAG_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
];

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "NETWORK DIAGNOSTICS (NETWORK)",
        SourceClassification::ApiKeyFree,
        "Authorized active port/service probe, ping/traceroute + Nmap/RustScan/Naabu/MTR",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Authorized Target Host or IP{RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let target = match validate_host_or_ip(&raw) {
        Ok(t) => t,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    // Mandatory explicit confirmation for active scanning
    let confirm_prompt = format!(
        "  {BORDER_P}│{RESET}  {GREY_MID}[!] Active scan confirmation: do you own or have explicit permission for '{target}'? (yes/NO){RESET} {ORANGE_MID}❯{RESET} "
    );
    let confirm = read_prompt(&confirm_prompt)
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_lowercase();
    if confirm != "yes" && confirm != "y" {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Active network scan aborted (confirmation required).{RESET}");
        print_module_footer();
        return;
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let ip: IpAddr = match lookup_host((target.as_str(), 0)).await {
        Ok(mut addrs) => {
            let all: Vec<IpAddr> = addrs.by_ref().map(|a| a.ip()).collect();
            match all.iter().find(|a| a.is_ipv4()).or_else(|| all.first()) {
                Some(a) => *a,
                None => {
                    println!("  {BORDER_P}│{RESET}  {RED}[!] DNS lookup returned no IP addresses.{RESET}");
                    print_module_footer();
                    return;
                }
            }
        }
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] DNS resolution failed: {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    print_kv("Target / IP", &format!("{target} ({ip})"));
    let t0 = Instant::now();

    let open_ports: Vec<(u16, &'static str, f64, String)> =
        stream::iter(DIAG_PORTS.iter().map(|&(port, svc)| async move {
            let start = Instant::now();
            match tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect((ip, port)))
                .await
            {
                Ok(Ok(mut stream)) => {
                    let rtt = start.elapsed().as_secs_f64() * 1000.0;
                    let _ = stream.write_all(b"\r\n").await;
                    let mut buf = [0u8; 128];
                    let banner = match tokio::time::timeout(
                        Duration::from_millis(700),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => String::from_utf8_lossy(&buf[..n])
                            .trim()
                            .lines()
                            .next()
                            .unwrap_or("—")
                            .chars()
                            .take(36)
                            .collect(),
                        _ => "—".to_string(),
                    };
                    Some((port, svc, rtt, banner))
                }
                _ => None,
            }
        }))
        .buffer_unordered(16)
        .filter_map(|x| async move { x })
        .collect()
        .await;

    for (port, svc, rtt, banner) in &open_ports {
        println!(
            "  {BORDER_P}│{RESET}    {GREEN}[OPEN]{RESET} {WHITE}{port:<6} {svc:<12}{RESET} {MUTED}{rtt:.1}ms  {banner}{RESET}"
        );
    }
    if open_ports.is_empty() {
        println!("  {BORDER_P}│{RESET}    {MUTED}No open ports detected in quick diagnostic set.{RESET}");
    }

    session.push(OsintResult::new(
        target.clone(),
        "NETWORK",
        "Native/TcpDiag",
        SourceClassification::ApiKeyFree,
        "SCANNED",
        format!("{} open ports on {ip}", open_ports.len()),
        format!("tcp://{ip}"),
        t0.elapsed().as_millis() as u64,
        Confidence::Verified,
    ));

    // Ping check
    let ip_s = ip.to_string();
    #[cfg(windows)]
    let ping_args = ["-n", "2", ip_s.as_str()];
    #[cfg(not(windows))]
    let ping_args = ["-c", "2", ip_s.as_str()];
    if find_binary(&["ping"]).is_some() {
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(6),
            tokio::process::Command::new("ping").args(ping_args).output(),
        )
        .await
        {
            println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
            println!("  {BORDER_P}│{RESET}  {ASH}ICMP Ping Summary:{RESET}");
            for line in String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .take(5)
            {
                println!("  {BORDER_P}│{RESET}      {MUTED}{line}{RESET}");
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    for (tool, args) in [
        ("nmap", vec!["-sT", "-F", "--open", ip_s.as_str()]),
        ("rustscan", vec!["-a", ip_s.as_str(), "--ulimit", "1000"]),
        ("naabu", vec!["-host", ip_s.as_str(), "-top-ports", "100", "-silent"]),
        ("mtr", vec!["-r", "-c", "2", "-n", ip_s.as_str()]),
    ] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] {tool} available — running...{RESET}");
            if let Ok(out) = run_external_tool(tool, &args, 25).await {
                for line in out.stdout.lines().take(8) {
                    println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
