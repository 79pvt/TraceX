use std::io::{self, Write};
use std::time::Duration;

use chrono::Local;
use serde_json::Value;

use crate::colors::{
    lerp, read_prompt, rgb, ASH, BOLD, BORDER_P, HIDE_CURSOR, MUTED, ORANGE_HOT, ORANGE_MID, RED,
    RESET, SHOW_CURSOR, SPINNER, WHITE,
};

async fn animated_lookup(ip_target: &str) -> Result<Value, String> {
    let url = format!("http://ip-api.com/json/{ip_target}?fields=66846719");

    let mut handle = tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
        resp.json::<Value>().await.map_err(|e| e.to_string())
    });

    let mut spin_idx = 0usize;
    {
        let mut out = io::stdout().lock();
        let _ = out.write_all(HIDE_CURSOR.as_bytes());
        let _ = out.flush();
    }

    let result = loop {
        tokio::select! {
            res = &mut handle => {
                break match res {
                    Ok(inner) => inner,
                    Err(e) => Err(e.to_string()),
                };
            }
            _ = tokio::time::sleep(Duration::from_millis(60)) => {
                let sp = SPINNER[spin_idx % SPINNER.len()];
                let t_v = (spin_idx % 20) as f64 / 19.0;
                let [r_c, g_c, b_c] = lerp([255, 120, 20], [245, 158, 11], t_v);
                let mut out = io::stdout().lock();
                let _ = write!(
                    out,
                    "\r  {BORDER_P}│{RESET}  {}{sp}{RESET} {MUTED}Querying ip-api.com ...{RESET}  ",
                    rgb(r_c, g_c, b_c)
                );
                let _ = out.flush();
                spin_idx += 1;
            }
        }
    };

    {
        let mut out = io::stdout().lock();
        let _ = write!(out, "{SHOW_CURSOR}\r{}\r", " ".repeat(60));
        let _ = out.flush();
    }

    result
}

fn val_str(data: &Value, key: &str) -> String {
    match data.get(key) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => "N/A".to_string(),
    }
}

fn val_bool_yn(data: &Value, key: &str) -> &'static str {
    if data.get(key).and_then(|v| v.as_bool()).unwrap_or(false) {
        "YES"
    } else {
        "NO"
    }
}

pub async fn run_ip_lookup() {
    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}IP GEOLOCATION & THREAT INTEL{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(40)
    );
    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter IP Address{RESET} {MUTED}(blank = your IP){RESET} {ORANGE_MID}❯{RESET} "
    );
    let ip_in = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    let data = match animated_lookup(&ip_in).await {
        Ok(d) => d,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Lookup Failed: {e}{RESET}");
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
            return;
        }
    };

    if data.get("status").and_then(|v| v.as_str()) == Some("fail") {
        let msg = data
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error");
        println!("  {BORDER_P}│{RESET}  {RED}[!] Lookup Failed: {msg}{RESET}");
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
        return;
    }

    let ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let country = format!(
        "{} ({})",
        val_str(&data, "country"),
        data.get("countryCode")
            .and_then(|v| v.as_str())
            .unwrap_or("")
    );
    let lat_lon = format!("{} / {}", val_str(&data, "lat"), val_str(&data, "lon"));

    let fields: Vec<(&str, String)> = vec![
        ("🌐  IP Address", val_str(&data, "query")),
        ("📍  Country", country),
        ("🗺️   Region", val_str(&data, "regionName")),
        ("🏙️   City", val_str(&data, "city")),
        ("📮  ZIP", val_str(&data, "zip")),
        ("📡  ISP", val_str(&data, "isp")),
        ("🏢  Organisation", val_str(&data, "org")),
        ("⚡  ASN", val_str(&data, "as")),
        ("🕐  Timezone", val_str(&data, "timezone")),
        ("📌  Lat / Lon", lat_lon),
        ("🔒  Proxy / VPN", val_bool_yn(&data, "proxy").to_string()),
        ("🌀  Hosting / DC", val_bool_yn(&data, "hosting").to_string()),
        ("📱  Mobile", val_bool_yn(&data, "mobile").to_string()),
        ("🗓️   Timestamp", ts.clone()),
    ];

    for (label, val) in fields {
        println!(
            "  {BORDER_P}│{RESET}  {ORANGE_HOT}{label:<22}{RESET} : {WHITE}{BOLD}{val}{RESET}"
        );
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    println!("  {BORDER_P}│{RESET}  {ASH}✦ TraceX IP Engine  │  {ts}{RESET}");
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}
