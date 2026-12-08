#![allow(dead_code)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use url::Url;

pub fn has_shell_metachars(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\0' | '\r' | '\n' | ';' | '&' | '|' | '$' | '`' | '>' | '<' | '(' | ')' | '{' | '}'
        )
    })
}

pub fn validate_domain(raw: &str) -> Result<String, String> {
    let mut s = raw.trim().to_lowercase();
    if s.starts_with("http://") || s.starts_with("https://") {
        if let Ok(u) = Url::parse(&s) {
            if let Some(h) = u.host_str() {
                s = h.to_string();
            }
        }
    }
    s = s.trim_end_matches('.').to_string();
    if s.is_empty() || s.len() > 253 || s.starts_with('-') || has_shell_metachars(&s) {
        return Err("Invalid domain format".to_string());
    }
    if !s.contains('.') {
        return Err("Domain must contain at least one '.'".to_string());
    }
    let valid = s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    if !valid {
        return Err("Invalid domain characters".to_string());
    }
    Ok(s)
}

pub fn validate_ip(raw: &str) -> Result<IpAddr, String> {
    let s = raw.trim();
    if s.is_empty() || has_shell_metachars(s) {
        return Err("Empty or unsafe IP input".to_string());
    }
    s.parse::<IpAddr>()
        .map_err(|_| format!("Invalid IPv4/IPv6 address: '{s}'"))
}

pub fn validate_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_shell_metachars(trimmed) {
        return Err("Empty or unsafe URL".to_string());
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&normalized).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("Unsupported URL scheme '{other}'")),
    }
    if parsed.host_str().is_none() {
        return Err("URL missing host".to_string());
    }
    Ok(parsed)
}

pub fn validate_username(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || s.starts_with('-') || has_shell_metachars(s) {
        return Err("Invalid username".to_string());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("Username contains unsupported characters".to_string());
    }
    Ok(s.to_string())
}

pub fn validate_email(raw: &str) -> Result<(String, String, String), String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 254 || s.starts_with('-') || has_shell_metachars(s) {
        return Err("Invalid email format".to_string());
    }
    let (local, domain) = s
        .split_once('@')
        .ok_or_else(|| "Email must contain '@'".to_string())?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return Err("Invalid email local-part".to_string());
    }
    let local_ok = local.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '/' | '=' | '?' | '^' | '_' | '`' | '{' | '|' | '}' | '~' | '.'
            )
    });
    if !local_ok {
        return Err("Invalid characters in email local-part".to_string());
    }
    let valid_domain = validate_domain(domain)?;
    Ok((format!("{local}@{valid_domain}"), local.to_string(), valid_domain))
}

pub fn validate_phone(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Empty phone input".to_string());
    }
    let mut digits = String::new();
    let has_plus = s.starts_with('+');
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if !matches!(c, '+' | ' ' | '-' | '(' | ')' | '.') {
            return Err("Phone number contains invalid characters".to_string());
        }
    }
    if digits.len() < 7 || digits.len() > 15 {
        return Err("Phone number must contain 7 to 15 digits".to_string());
    }
    if has_plus {
        Ok(format!("+{digits}"))
    } else {
        Ok(digits)
    }
}

pub fn validate_local_path(raw: &str, must_exist: bool) -> Result<PathBuf, String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Path cannot be empty".to_string());
    }
    let p = Path::new(trimmed).to_path_buf();
    if must_exist && !p.exists() {
        return Err(format!("Path does not exist: '{}'", p.display()));
    }
    Ok(p)
}

pub fn validate_host_or_ip(raw: &str) -> Result<String, String> {
    if let Ok(ip) = validate_ip(raw) {
        return Ok(ip.to_string());
    }
    validate_domain(raw)
}
