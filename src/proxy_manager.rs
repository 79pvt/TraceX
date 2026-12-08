#![allow(dead_code)]

use std::fs;
use std::path::Path;

pub const PROXY_FILE: &str = "proxies.txt";
pub const ALIVE_PROXY_FILE: &str = "proxies_alive.txt";

pub fn load_proxies(filepath: &str) -> Vec<String> {
    if !Path::new(filepath).exists() {
        return Vec::new();
    }
    match fs::read_to_string(filepath) {
        Ok(content) => content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect(),
        Err(_) => Vec::new(),
    }
}

pub fn get_proxy_count() -> usize {
    let count = load_proxies(PROXY_FILE).len();
    if count > 0 {
        count
    } else {
        load_proxies("proxies/proxies.txt").len()
    }
}

pub fn normalize_proxy_url(proxy_str: &str) -> Option<String> {
    let s = proxy_str.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("socks5://") || s.starts_with("socks4://") || s.starts_with("http://") {
        Some(s.to_string())
    } else {
        Some(format!("socks5://{s}"))
    }
}
