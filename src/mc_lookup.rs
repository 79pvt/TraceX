use std::net::IpAddr;
use std::time::{Duration, Instant};

use chrono::Local;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

use crate::colors::{
    read_prompt, ASH, BOLD, BORDER_P, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET, WHITE,
};

async fn resolve_mc_srv(domain: &str) -> (String, u16) {
    let srv_name = format!("_minecraft._tcp.{domain}");
    let url = format!("https://cloudflare-dns.com/dns-query?name={srv_name}&type=SRV");

    if let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        if let Ok(resp) = client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(data) = resp.json::<Value>().await {
                    if let Some(answers) = data.get("Answer").and_then(|a| a.as_array()) {
                        if let Some(srv_data) =
                            answers.first().and_then(|a| a.get("data")).and_then(|d| d.as_str())
                        {
                            let parts: Vec<&str> = srv_data.split_whitespace().collect();
                            if parts.len() >= 4 {
                                if let Ok(port) = parts[2].parse::<u16>() {
                                    let host = parts[3].trim_end_matches('.').to_string();
                                    return (host, port);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (domain.to_string(), 25565)
}

pub fn pack_varint(mut val: u32) -> Vec<u8> {
    let mut total = Vec::with_capacity(5);
    loop {
        let mut tobytes = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            tobytes |= 0x80;
        }
        total.push(tobytes);
        if val == 0 {
            break;
        }
    }
    total
}

async fn unpack_varint<R: AsyncRead + Unpin>(stream: &mut R) -> Result<u32, String> {
    let mut total: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        let mut byte = [0u8; 1];
        let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(0);
        }
        let b = byte[0];
        total |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            return Err("VarInt too big".to_string());
        }
    }
    Ok(total)
}

pub fn strip_mc_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '§' {
            if let Some(next) = chars.next() {
                let is_code = matches!(next, '0'..='9' | 'a'..='f' | 'k'..='o' | 'r');
                if !is_code {
                    out.push(c);
                    out.push(next);
                }
            }
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

pub fn clean_motd(motd_obj: &Value) -> String {
    let raw = match motd_obj {
        Value::String(s) => s.clone(),
        Value::Object(map) => {
            let mut acc = map
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(Value::Array(extra)) = map.get("extra") {
                for e in extra {
                    if let Some(t) = e.get("text").and_then(|v| v.as_str()) {
                        acc.push_str(t);
                    } else if let Some(s) = e.as_str() {
                        acc.push_str(s);
                    }
                }
            }
            acc
        }
        Value::Array(arr) => {
            let mut acc = String::new();
            for e in arr {
                if let Some(t) = e.get("text").and_then(|v| v.as_str()) {
                    acc.push_str(t);
                } else if let Some(s) = e.as_str() {
                    acc.push_str(s);
                }
            }
            acc
        }
        other => other.to_string(),
    };
    strip_mc_codes(&raw)
}

fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut res = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            res.push(',');
        }
        res.push(b as char);
    }
    res
}

async fn query_mc_status(host: &str, port: u16) -> Result<(IpAddr, u16, f64, Value), String> {
    let target_ip = match lookup_host((host, port)).await {
        Ok(mut addrs) => {
            let all: Vec<IpAddr> = addrs.by_ref().map(|a| a.ip()).collect();
            *all.iter()
                .find(|a| a.is_ipv4())
                .or_else(|| all.first())
                .ok_or_else(|| format!("Cannot resolve '{host}': no addresses"))?
        }
        Err(e) => return Err(format!("Cannot resolve '{host}': {e}")),
    };

    let fut = async {
        let t0 = Instant::now();
        let mut stream = TcpStream::connect((target_ip, port))
            .await
            .map_err(|e| e.to_string())?;
        let latency = t0.elapsed().as_secs_f64() * 1000.0;

        let host_bytes = host.as_bytes();
        let mut packet_data = Vec::new();
        packet_data.extend_from_slice(&pack_varint(0x00));
        packet_data.extend_from_slice(&pack_varint(47));
        packet_data.extend_from_slice(&pack_varint(host_bytes.len() as u32));
        packet_data.extend_from_slice(host_bytes);
        packet_data.extend_from_slice(&port.to_be_bytes());
        packet_data.extend_from_slice(&pack_varint(1));

        let mut handshake = pack_varint(packet_data.len() as u32);
        handshake.extend_from_slice(&packet_data);
        stream
            .write_all(&handshake)
            .await
            .map_err(|e| e.to_string())?;

        let mut status_req = pack_varint(1);
        status_req.push(0x00);
        stream
            .write_all(&status_req)
            .await
            .map_err(|e| e.to_string())?;

        let _length = unpack_varint(&mut stream).await?;
        let packet_id = unpack_varint(&mut stream).await?;
        if packet_id != 0x00 {
            return Err("Unexpected packet ID".to_string());
        }

        let json_len = unpack_varint(&mut stream).await? as usize;
        let mut data_bytes = vec![0u8; json_len];
        stream
            .read_exact(&mut data_bytes)
            .await
            .map_err(|e| e.to_string())?;

        let json: Value = serde_json::from_slice(&data_bytes).map_err(|e| e.to_string())?;
        Ok((target_ip, port, latency, json))
    };

    tokio::time::timeout(Duration::from_secs(7), fut)
        .await
        .map_err(|_| "timed out".to_string())?
}

pub async fn run_mc_lookup() {
    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}MINECRAFT SERVER IP LOOKUP{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(44)
    );
    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter MC Server Address{RESET} {MUTED}(e.g. play.hypixel.net){RESET} {ORANGE_MID}❯{RESET} "
    );
    let server_in = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    if server_in.is_empty() {
        println!("  {BORDER_P}│{RESET}  {RED}[!] Server address cannot be empty.{RESET}");
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    let (domain, port) = if server_in.contains(':') && !server_in.starts_with('[') {
        let mut parts = server_in.splitn(2, ':');
        let d = parts.next().unwrap_or("").to_string();
        let p = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(25565);
        (d, p)
    } else {
        resolve_mc_srv(&server_in).await
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!(
        "  {BORDER_P}│{RESET}  {MUTED}Resolving SRV record & pinging SLP protocol...{RESET}"
    );

    let (ip_addr, used_port, lat_ms, data) = match query_mc_status(&domain, port).await {
        Ok(res) => res,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Ping Failed: {e}{RESET}");
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
            return;
        }
    };

    let version_name = data
        .pointer("/version/name")
        .and_then(|v| v.as_str())
        .unwrap_or("N/A");
    let protocol_ver = data
        .pointer("/version/protocol")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let online = data
        .pointer("/players/online")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let max_players = data
        .pointer("/players/max")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let motd = data
        .get("description")
        .map(clean_motd)
        .unwrap_or_default();
    let has_favicon = data.get("favicon").and_then(|v| v.as_str()).is_some();
    let sample = data
        .pointer("/players/sample")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let fields = vec![
        ("🎮  Server Domain", server_in),
        ("🌐  Resolved IP:Port", format!("{ip_addr}:{used_port}")),
        (
            "📦  MC Version",
            format!("{version_name} (Protocol {protocol_ver})"),
        ),
        (
            "👥  Players Online",
            format!("{} / {}", format_commas(online), format_commas(max_players)),
        ),
        ("⚡  Ping Latency", format!("{lat_ms:.1} ms")),
        (
            "📝  Server MOTD",
            if motd.is_empty() {
                "N/A".to_string()
            } else {
                motd
            },
        ),
        (
            "🖼️   Favicon",
            if has_favicon { "Yes" } else { "No" }.to_string(),
        ),
    ];

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    for (label, val) in fields {
        println!(
            "  {BORDER_P}│{RESET}  {ORANGE_HOT}{label:<22}{RESET} : {WHITE}{BOLD}{val}{RESET}"
        );
    }

    if !sample.is_empty() {
        println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
        println!(
            "  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}Player Sample ({} shown):{RESET}",
            sample.len()
        );
        for p in sample.iter().take(8) {
            let pname = p.get("name").and_then(|v| v.as_str()).unwrap_or("Unknown");
            let pid = p.get("id").and_then(|v| v.as_str()).unwrap_or("N/A");
            println!(
                "  {BORDER_P}│{RESET}    {ASH}›{RESET} {WHITE}{pname:<22}{RESET} {MUTED}[{pid}]{RESET}"
            );
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ASH}Developed By ϻᴀχ .  │  {ts}{RESET}");
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}
