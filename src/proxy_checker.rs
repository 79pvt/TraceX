use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Local;
use crossterm::cursor::{Hide, MoveUp};
use crossterm::queue;
use crossterm::style::{Color, Print, ResetColor, SetForegroundColor};
use crossterm::terminal::{Clear, ClearType};
use futures::stream::{self, StreamExt};
use rand::seq::SliceRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::colors::{
    build_progress_bar, format_commas, pad_box_line, truncate_ellipsis, CursorShowGuard, ASH,
    BOLD, BORDER_P, COLOR_ASH, GREEN, GREY_HOT, GREY_MID, MUTED, NEON_GREEN, PANEL_INNER, RED,
    RESET, SPINNER, WHITE,
};

const CANDIDATE_FILES: &[&str] = &["proxies/proxies.txt", "proxies.txt"];
const THREADS: usize = 650;
const TIMEOUT_MS: u64 = 2300;
const PROTO_TIMEOUT_MS: u64 = 1000;
const MAX_TO_CHECK: usize = 70_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProto {
    Http,
    Https,
    Socks4,
    Socks5,
}

impl ProxyProto {
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
        }
    }
}

pub fn strip_proxy_scheme(proxy_str: &str) -> &str {
    let s = proxy_str.trim();
    for prefix in ["socks5://", "socks4://", "https://", "http://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return rest;
        }
    }
    s
}

pub fn format_proxy_with_proto(proxy_str: &str, proto: ProxyProto) -> String {
    format!("{}://{}", proto.scheme(), strip_proxy_scheme(proxy_str))
}

pub struct ParsedProxy<'a> {
    pub user: Option<&'a str>,
    pub pass: Option<&'a str>,
    pub host: &'a str,
    pub port: u16,
}

pub fn parse_proxy_str(proxy_str: &str) -> Option<ParsedProxy<'_>> {
    let mut s = proxy_str.trim();
    for prefix in ["socks5://", "socks4://", "https://", "http://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }

    let (user, pass, addr) = if let Some((auth, addr)) = s.split_once('@') {
        let (u, p) = auth.split_once(':')?;
        (Some(u), Some(p), addr)
    } else {
        (None, None, s)
    };

    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() {
        return None;
    }

    Some(ParsedProxy {
        user,
        pass,
        host,
        port,
    })
}

fn base_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if !roots.iter().any(|r| r == exe_dir) {
                roots.push(exe_dir.to_path_buf());
            }
            if let Some(target_dir) = exe_dir.parent() {
                let is_target_sub = target_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("target"));
                if is_target_sub {
                    if let Some(proj_root) = target_dir.parent() {
                        if !roots.iter().any(|r| r == proj_root) {
                            roots.push(proj_root.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    roots
}

fn find_proxy_input_in_root(root: &Path) -> Option<PathBuf> {
    for rel in CANDIDATE_FILES {
        let candidate = root.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let proxies_dir = root.join("proxies");
    if proxies_dir.is_dir() {
        let mut entries: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(&proxies_dir)
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
            })
            .filter_map(|p| {
                let modified = p.metadata().ok()?.modified().ok()?;
                Some((modified, p))
            })
            .collect();
        entries.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, newest)) = entries.into_iter().next() {
            return Some(newest);
        }
    }
    None
}

fn resolve_proxy_io_paths() -> Option<(PathBuf, PathBuf)> {
    for root in base_search_roots() {
        if let Some(input_file) = find_proxy_input_in_root(&root) {
            return Some((input_file, root));
        }
    }
    None
}

fn write_proxy_list_file(path: &Path, data: &[String]) -> io::Result<usize> {
    let body = if data.is_empty() {
        String::new()
    } else {
        format!("{}\n", data.join("\n"))
    };
    fs::write(path, body)?;
    Ok(data.len())
}

async fn check_tcp(proxy_str: String) -> Option<String> {
    let parsed = parse_proxy_str(&proxy_str)?;
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let conn = tokio::time::timeout(
        Duration::from_millis(TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await;

    match conn {
        Ok(Ok(_)) => Some(proxy_str),
        _ => None,
    }
}

async fn probe_socks5(parsed: &ParsedProxy<'_>) -> bool {
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let fut = async {
        let mut stream = TcpStream::connect(&addr).await.ok()?;
        let has_auth = parsed.user.is_some() && parsed.pass.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await.ok()?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        }

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.ok()?;
        if resp[0] != 0x05 {
            return None;
        }

        if resp[1] == 0x02 {
            let u = parsed.user?.as_bytes();
            let p = parsed.pass?.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return None;
            }
            let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
            auth_pkt.push(0x01);
            auth_pkt.push(u.len() as u8);
            auth_pkt.extend_from_slice(u);
            auth_pkt.push(p.len() as u8);
            auth_pkt.extend_from_slice(p);
            stream.write_all(&auth_pkt).await.ok()?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await.ok()?;
            if auth_resp[1] != 0x00 {
                return None;
            }
        } else if resp[1] != 0x00 {
            return None;
        }

        // CONNECT 1.1.1.1:80
        stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 80])
            .await
            .ok()?;
        let mut conn_resp = [0u8; 4];
        stream.read_exact(&mut conn_resp).await.ok()?;
        if conn_resp[0] == 0x05 && conn_resp[1] == 0x00 {
            Some(())
        } else {
            None
        }
    };

    tokio::time::timeout(Duration::from_millis(PROTO_TIMEOUT_MS), fut)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn probe_socks4(parsed: &ParsedProxy<'_>) -> bool {
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let fut = async {
        let mut stream = TcpStream::connect(&addr).await.ok()?;
        // SOCKS4 CONNECT 1.1.1.1:80 with empty userid
        stream
            .write_all(&[0x04, 0x01, 0x00, 80, 1, 1, 1, 1, 0x00])
            .await
            .ok()?;
        let mut resp = [0u8; 8];
        stream.read_exact(&mut resp).await.ok()?;
        if resp[1] == 0x5A {
            Some(())
        } else {
            None
        }
    };

    tokio::time::timeout(Duration::from_millis(PROTO_TIMEOUT_MS), fut)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn detect_protocol(proxy_str: String) -> (String, ProxyProto) {
    if let Some(parsed) = parse_proxy_str(&proxy_str) {
        let (is_s5, is_s4) = tokio::join!(probe_socks5(&parsed), probe_socks4(&parsed));
        if is_s5 {
            return (proxy_str, ProxyProto::Socks5);
        }
        if is_s4 {
            return (proxy_str, ProxyProto::Socks4);
        }
        if matches!(parsed.port, 443 | 8443 | 9443 | 10443) {
            return (proxy_str, ProxyProto::Https);
        }
    }
    (proxy_str, ProxyProto::Http)
}

const FEED_ROWS: usize = 3;
const LIVE_BLOCK_ROWS: u16 = 7;

#[derive(Clone)]
struct CheckerFeedItem {
    tag: &'static str,
    tag_color: &'static str,
    proxy: String,
    right_note: &'static str,
}

fn render_progress_row(
    spin_idx: usize,
    stage_label: &str,
    done: usize,
    total: usize,
    elapsed_secs: f64,
) -> String {
    let active = done < total;
    let pct = if total == 0 {
        100.0
    } else {
        (done as f64 / total as f64) * 100.0
    };
    let sp = if active {
        format!("{NEON_GREEN}{}{RESET}", SPINNER[spin_idx % SPINNER.len()])
    } else {
        format!("{NEON_GREEN}●{RESET}")
    };
    let bar_w = 24usize;
    let bar = build_progress_bar(done, total, bar_w, active);
    let prefix_vis = format!("  x {stage_label:<14} [{}] {pct:5.1}%", " ".repeat(bar_w));
    let suffix_vis = format!("{elapsed_secs:>5.1}s  ");
    let gap = PANEL_INNER.saturating_sub(prefix_vis.chars().count() + suffix_vis.chars().count());
    let styled = format!(
        "  {sp} {GREY_HOT}{stage_label:<14}{RESET} {ASH}[{RESET}{bar}{ASH}]{RESET} {WHITE}{pct:5.1}%{RESET}{}{MUTED}{suffix_vis}{RESET}",
        " ".repeat(gap)
    );
    pad_box_line(
        &styled,
        prefix_vis.chars().count() + gap + suffix_vis.chars().count(),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_checker_block(
    out: &mut impl Write,
    move_up: bool,
    row0: String,
    row1_styled: &str,
    row1_vis_len: usize,
    feed: &VecDeque<CheckerFeedItem>,
    empty_msg: &str,
) {
    let row1 = pad_box_line(row1_styled, row1_vis_len);
    let sep = format!("  {BORDER_P}├{}┤{RESET}", "─".repeat(PANEL_INNER));
    let bot = format!("  {BORDER_P}└{}┘{RESET}", "─".repeat(PANEL_INNER));

    if move_up {
        let _ = queue!(out, MoveUp(LIVE_BLOCK_ROWS));
    }

    for line in [row0, row1, sep] {
        let _ = queue!(out, Clear(ClearType::CurrentLine), Print(line), Print("\r\n"));
    }

    for idx in 0..FEED_ROWS {
        let line = if let Some(item) = feed.get(idx) {
            let proxy_disp = truncate_ellipsis(&item.proxy, 42);
            let vis = format!("  ● {:<7} {:<42} {:>14}", item.tag, proxy_disp, item.right_note);
            let styled = format!(
                "  {}●{RESET} {}{:<7}{RESET} {GREY_HOT}{proxy_disp:<42}{RESET} {MUTED}{:>14}{RESET}",
                item.tag_color, item.tag_color, item.tag, item.right_note
            );
            pad_box_line(&styled, vis.chars().count())
        } else if idx == 0 && feed.is_empty() {
            let vis = format!("  · {empty_msg}");
            pad_box_line(&format!("  {MUTED}· {empty_msg}{RESET}"), vis.chars().count())
        } else {
            pad_box_line("", 0)
        };
        let _ = queue!(out, Clear(ClearType::CurrentLine), Print(line), Print("\r\n"));
    }

    let _ = queue!(out, Clear(ClearType::CurrentLine), Print(bot), Print("\r\n"));
    let _ = out.flush();
}

fn proto_tag_style(proto: ProxyProto) -> (&'static str, &'static str) {
    match proto {
        ProxyProto::Socks5 => ("SOCKS5", NEON_GREEN),
        ProxyProto::Socks4 => ("SOCKS4", GREY_HOT),
        ProxyProto::Https => ("HTTPS", GREEN),
        ProxyProto::Http => ("HTTP", GREY_MID),
    }
}

pub async fn run_proxy_checker() {
    let interactive = io::stdout().is_terminal();
    let title = "Proxy checker";
    let header_dashes = PANEL_INNER.saturating_sub(6 + title.len() + 2);
    let top_border = format!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}{title}{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(header_dashes)
    );
    let mid_sep = format!("  {BORDER_P}├{}┤{RESET}", "─".repeat(PANEL_INNER));

    println!("{top_border}");

    let (input_file, output_root) = match resolve_proxy_io_paths() {
        Some(paths) => paths,
        None => {
            let msg = "  No proxy file found (proxies/proxies.txt or proxies.txt)";
            println!(
                "{}",
                pad_box_line(&format!("  {RED}No proxy file found (proxies/proxies.txt or proxies.txt){RESET}"), msg.chars().count())
            );
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
            return;
        }
    };

    let raw_content = match fs::read(&input_file) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => {
            let msg = truncate_ellipsis(&format!("  Failed to read {}: {e}", input_file.display()), PANEL_INNER);
            println!(
                "{}",
                pad_box_line(&format!("  {RED}{}{RESET}", msg.trim_start()), msg.chars().count())
            );
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
            return;
        }
    };

    let mut seen = HashSet::new();
    let mut proxies: Vec<String> = Vec::new();
    for line in raw_content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.contains(':') && seen.insert(trimmed.to_string()) {
            proxies.push(trimmed.to_string());
        }
    }

    let total_unique = proxies.len();
    if total_unique == 0 {
        let msg = "  Proxy file is empty";
        println!(
            "{}",
            pad_box_line(&format!("  {RED}Proxy file is empty{RESET}"), msg.chars().count())
        );
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
        return;
    }

    if total_unique > MAX_TO_CHECK {
        let half = MAX_TO_CHECK / 2;
        let mut rest = proxies.split_off(half);
        let mut rng = rand::thread_rng();
        rest.shuffle(&mut rng);
        proxies.extend(rest.into_iter().take(MAX_TO_CHECK - half));
    }

    let total_to_check = proxies.len();
    let uniq_s = format_commas(total_unique);
    let chk_s = format_commas(total_to_check);
    let sub_vis = format!("  {uniq_s} unique  ·  checking {chk_s}  ·  {THREADS} workers");
    let sub_line = pad_box_line(
        &format!("  {WHITE}{uniq_s}{RESET} {MUTED}unique  ·  checking{RESET} {WHITE}{chk_s}{RESET} {MUTED}·  {THREADS} workers{RESET}"),
        sub_vis.chars().count(),
    );

    {
        let mut out = io::stdout().lock();
        if interactive {
            let _ = queue!(
                out,
                Hide,
                Print(&sub_line),
                Print("\r\n"),
                Print(&mid_sep),
                Print("\r\n")
            );
            let _ = out.flush();
        } else {
            let _ = writeln!(out, "{sub_line}\n{mid_sep}");
            let _ = out.flush();
        }
    }

    let _cursor_guard = CursorShowGuard {
        active: interactive,
    };

    // Stage 1: TCP liveness check
    let mut alive: Vec<String> = Vec::new();
    let mut completed = 0usize;
    let mut spin_idx = 0usize;
    let mut feed: VecDeque<CheckerFeedItem> = VecDeque::with_capacity(FEED_ROWS);
    let t0 = Instant::now();

    let render_tcp_row1 = |done: usize, alive_len: usize, elapsed_s: f64| -> (String, usize) {
        let dead = done.saturating_sub(alive_len);
        let rate = if elapsed_s > 0.05 {
            (done as f64 / elapsed_s) as usize
        } else {
            0
        };
        let done_s = format_commas(done);
        let tot_s = format_commas(total_to_check);
        let alive_s = format_commas(alive_len);
        let dead_s = format_commas(dead);
        let rate_s = format_commas(rate);
        let vis = format!(
            "  Checked {done_s}/{tot_s}   Alive {alive_s}   Dead {dead_s}   {rate_s}/s"
        );
        let styled = format!(
            "  {MUTED}Checked{RESET} {WHITE}{done_s}/{tot_s}{RESET}   {MUTED}Alive{RESET} {NEON_GREEN}{BOLD}{alive_s}{RESET}   {MUTED}Dead{RESET} {GREY_MID}{dead_s}{RESET}   {GREY_MID}{rate_s}/s{RESET}"
        );
        (styled, vis.chars().count())
    };

    if interactive {
        let mut out = io::stdout().lock();
        let row0 = render_progress_row(spin_idx, "1/2 TCP probe", 0, total_to_check, 0.0);
        let (r1s, r1v) = render_tcp_row1(0, 0, 0.0);
        render_checker_block(
            &mut out,
            false,
            row0,
            &r1s,
            r1v,
            &feed,
            "probing tcp endpoints",
        );
    }

    let mut tcp_stream = stream::iter(proxies.into_iter().map(check_tcp)).buffer_unordered(THREADS);
    let mut tick = tokio::time::interval(Duration::from_millis(80));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_res = tcp_stream.next() => {
                match maybe_res {
                    Some(res) => {
                        completed += 1;
                        if let Some(p) = res {
                            if feed.len() == FEED_ROWS {
                                feed.pop_front();
                            }
                            feed.push_back(CheckerFeedItem {
                                tag: "ALIVE",
                                tag_color: NEON_GREEN,
                                proxy: p.clone(),
                                right_note: "tcp ok",
                            });
                            alive.push(p);
                        }
                        if interactive && (completed % 48 == 0 || completed == total_to_check) {
                            let elapsed_s = t0.elapsed().as_secs_f64();
                            let row0 = render_progress_row(spin_idx, "1/2 TCP probe", completed, total_to_check, elapsed_s);
                            let (r1s, r1v) = render_tcp_row1(completed, alive.len(), elapsed_s);
                            let mut out = io::stdout().lock();
                            render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "probing tcp endpoints");
                        } else if !interactive && (completed % 10_000 == 0 || completed == total_to_check) {
                            let msg = format!("  [1/2] {completed}/{total_to_check} checked · {} alive", alive.len());
                            println!("{}", pad_box_line(&format!("  {MUTED}[1/2] {completed}/{total_to_check} checked · {} alive{RESET}", alive.len()), msg.chars().count()));
                        }
                    }
                    None => break,
                }
            }
            _ = tick.tick() => {
                if interactive {
                    spin_idx = spin_idx.wrapping_add(1);
                    let elapsed_s = t0.elapsed().as_secs_f64();
                    let row0 = render_progress_row(spin_idx, "1/2 TCP probe", completed, total_to_check, elapsed_s);
                    let (r1s, r1v) = render_tcp_row1(completed, alive.len(), elapsed_s);
                    let mut out = io::stdout().lock();
                    render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "probing tcp endpoints");
                }
            }
        }
    }

    if interactive {
        let elapsed_s = t0.elapsed().as_secs_f64();
        let row0 = render_progress_row(spin_idx, "1/2 TCP probe", completed, total_to_check, elapsed_s);
        let (r1s, r1v) = render_tcp_row1(completed, alive.len(), elapsed_s);
        let mut out = io::stdout().lock();
        render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "probing tcp endpoints");
    }

    if alive.is_empty() {
        if interactive {
            let mut out = io::stdout().lock();
            let _ = queue!(
                out,
                MoveUp(1),
                Clear(ClearType::CurrentLine),
                Print(&mid_sep),
                Print("\r\n")
            );
            let _ = out.flush();
        } else {
            println!("{mid_sep}");
        }
        let msg = "  Zero alive proxies found";
        println!(
            "{}",
            pad_box_line(&format!("  {RED}Zero alive proxies found{RESET}"), msg.chars().count())
        );
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
        return;
    }

    let timestamp = Local::now().format("%Y-%m-%d_%H-%M-%S").to_string();
    let folder_name = format!("Alive_Proxies_{timestamp}");
    let folder_path = output_root.join(&folder_name);
    if let Err(e) = fs::create_dir_all(&folder_path) {
        if interactive {
            let mut out = io::stdout().lock();
            let _ = queue!(out, MoveUp(1), Clear(ClearType::CurrentLine), Print(&mid_sep), Print("\r\n"));
            let _ = out.flush();
        } else {
            println!("{mid_sep}");
        }
        let msg = truncate_ellipsis(&format!("  Failed to create '{}': {e}", folder_path.display()), PANEL_INNER);
        println!(
            "{}",
            pad_box_line(&format!("  {RED}{}{RESET}", msg.trim_start()), msg.chars().count())
        );
        println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
        return;
    }

    // Eagerly save TCP-alive proxies right after Stage 1 so nothing is lost if Stage 2 is interrupted.
    let mut write_errors: Vec<String> = Vec::new();
    if let Err(e) = write_proxy_list_file(&folder_path.join("all.txt"), &alive) {
        write_errors.push(format!("all.txt: {e}"));
    }
    if let Err(e) = write_proxy_list_file(&output_root.join("proxies_alive.txt"), &alive) {
        write_errors.push(format!("proxies_alive.txt: {e}"));
    }
    if let Err(e) = write_proxy_list_file(&output_root.join("proxies_alive"), &alive) {
        write_errors.push(format!("proxies_alive: {e}"));
    }

    // Stage 2: Protocol classification in-place inside the same live dashboard
    let total_alive = alive.len();
    let mut http_list = Vec::new();
    let mut https_list = Vec::new();
    let mut socks4_list = Vec::new();
    let mut socks5_list = Vec::new();
    let mut all_alive = Vec::with_capacity(total_alive);

    completed = 0;
    feed.clear();

    let render_proto_row1 = |http_n: usize, https_n: usize, s4_n: usize, s5_n: usize, done: usize| -> (String, usize) {
        let vis = format!(
            "  HTTP {http_n}   HTTPS {https_n}   SOCKS4 {s4_n}   SOCKS5 {s5_n}   {done}/{total_alive}"
        );
        let styled = format!(
            "  {MUTED}HTTP{RESET} {GREY_MID}{http_n}{RESET}   {MUTED}HTTPS{RESET} {GREEN}{https_n}{RESET}   {MUTED}SOCKS4{RESET} {GREY_HOT}{s4_n}{RESET}   {MUTED}SOCKS5{RESET} {NEON_GREEN}{BOLD}{s5_n}{RESET}   {MUTED}{done}/{total_alive}{RESET}"
        );
        (styled, vis.chars().count())
    };

    if interactive {
        let elapsed_s = t0.elapsed().as_secs_f64();
        let row0 = render_progress_row(spin_idx, "2/2 Protocol", 0, total_alive, elapsed_s);
        let (r1s, r1v) = render_proto_row1(0, 0, 0, 0, 0);
        let mut out = io::stdout().lock();
        render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "classifying protocols");
    }

    let mut proto_stream =
        stream::iter(alive.into_iter().map(detect_protocol)).buffer_unordered(THREADS);

    loop {
        tokio::select! {
            maybe_res = proto_stream.next() => {
                match maybe_res {
                    Some((proxy, proto)) => {
                        completed += 1;
                        let bare = strip_proxy_scheme(&proxy).to_string();
                        all_alive.push(format_proxy_with_proto(&bare, proto));
                        let (tag, tag_color) = proto_tag_style(proto);
                        match proto {
                            ProxyProto::Socks5 => socks5_list.push(bare.clone()),
                            ProxyProto::Socks4 => socks4_list.push(bare.clone()),
                            ProxyProto::Https => https_list.push(bare.clone()),
                            ProxyProto::Http => http_list.push(bare.clone()),
                        }
                        if feed.len() == FEED_ROWS {
                            feed.pop_front();
                        }
                        feed.push_back(CheckerFeedItem {
                            tag,
                            tag_color,
                            proxy: bare,
                            right_note: "verified",
                        });

                        if interactive && (completed % 16 == 0 || completed == total_alive) {
                            let elapsed_s = t0.elapsed().as_secs_f64();
                            let row0 = render_progress_row(spin_idx, "2/2 Protocol", completed, total_alive, elapsed_s);
                            let (r1s, r1v) = render_proto_row1(http_list.len(), https_list.len(), socks4_list.len(), socks5_list.len(), completed);
                            let mut out = io::stdout().lock();
                            render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "classifying protocols");
                        }
                    }
                    None => break,
                }
            }
            _ = tick.tick() => {
                if interactive {
                    spin_idx = spin_idx.wrapping_add(1);
                    let elapsed_s = t0.elapsed().as_secs_f64();
                    let row0 = render_progress_row(spin_idx, "2/2 Protocol", completed, total_alive, elapsed_s);
                    let (r1s, r1v) = render_proto_row1(http_list.len(), https_list.len(), socks4_list.len(), socks5_list.len(), completed);
                    let mut out = io::stdout().lock();
                    render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "classifying protocols");
                }
            }
        }
    }

    if interactive {
        let elapsed_s = t0.elapsed().as_secs_f64();
        let row0 = render_progress_row(spin_idx, "2/2 Protocol", completed, total_alive, elapsed_s);
        let (r1s, r1v) = render_proto_row1(
            http_list.len(),
            https_list.len(),
            socks4_list.len(),
            socks5_list.len(),
            completed,
        );
        let mut out = io::stdout().lock();
        render_checker_block(&mut out, true, row0, &r1s, r1v, &feed, "classifying protocols");
        let _ = queue!(
            out,
            MoveUp(1),
            Clear(ClearType::CurrentLine),
            SetForegroundColor(Color::Rgb {
                r: COLOR_ASH[0],
                g: COLOR_ASH[1],
                b: COLOR_ASH[2]
            }),
            Print(&mid_sep),
            ResetColor,
            Print("\r\n")
        );
        let _ = out.flush();
    } else {
        println!("{mid_sep}");
    }

    let mut c_http = 0usize;
    let mut c_https = 0usize;
    let mut c_socks4 = 0usize;
    let mut c_socks5 = 0usize;
    let mut c_all = 0usize;

    for (name, data, target) in [
        ("http.txt", &http_list, &mut c_http),
        ("https.txt", &https_list, &mut c_https),
        ("socks4.txt", &socks4_list, &mut c_socks4),
        ("socks5.txt", &socks5_list, &mut c_socks5),
        ("all.txt", &all_alive, &mut c_all),
    ] {
        match write_proxy_list_file(&folder_path.join(name), data) {
            Ok(n) => *target = n,
            Err(e) => write_errors.push(format!("{name}: {e}")),
        }
    }

    if let Err(e) = write_proxy_list_file(&output_root.join("proxies_alive.txt"), &all_alive) {
        write_errors.push(format!("proxies_alive.txt: {e}"));
    }
    if let Err(e) = write_proxy_list_file(&output_root.join("proxies_alive"), &all_alive) {
        write_errors.push(format!("proxies_alive: {e}"));
    }

    let elapsed = t0.elapsed().as_secs_f64();
    let all_s = format_commas(c_all);
    let disp_folder = truncate_ellipsis(&folder_path.display().to_string(), 42);
    let done_vis = format!("  Saved {all_s} in {elapsed:.1}s → {disp_folder}");
    println!(
        "{}",
        pad_box_line(
            &format!("  {NEON_GREEN}Saved{RESET} {WHITE}{BOLD}{all_s}{RESET} {MUTED}in {elapsed:.1}s →{RESET} {WHITE}{disp_folder}{RESET}"),
            done_vis.chars().count()
        )
    );
    for err in &write_errors {
        let e_vis = truncate_ellipsis(&format!("  Write error: {err}"), PANEL_INNER);
        println!(
            "{}",
            pad_box_line(&format!("  {RED}{}{RESET}", e_vis.trim_start()), e_vis.chars().count())
        );
    }

    let rows = [
        ("http.txt", c_http, GREY_MID),
        ("https.txt", c_https, GREEN),
        ("socks4.txt", c_socks4, GREY_HOT),
        ("socks5.txt", c_socks5, NEON_GREEN),
    ];
    for (name, count, color) in rows {
        let bar = build_progress_bar(count, c_all, 16, false);
        let cnt_s = format_commas(count);
        let vis = format!("  {name:<11} [{bar_spaces}]  {cnt_s:>7}", bar_spaces = " ".repeat(16));
        let styled = format!(
            "  {color}{name:<11}{RESET} {ASH}[{RESET}{bar}{ASH}]{RESET}  {WHITE}{cnt_s:>7}{RESET}"
        );
        println!("{}", pad_box_line(&styled, vis.chars().count()));
    }

    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for esc_c in chars.by_ref() {
                    if esc_c.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn test_checker_row_width_alignment() {
        let row = render_progress_row(2, "1/2 TCP probe", 1234, 70_000, 12.3);
        assert_eq!(strip_ansi(&row).trim_start().chars().count(), PANEL_INNER + 2);
    }

    #[test]
    fn test_find_proxy_input_and_write_files() {
        let tmp = std::env::temp_dir().join(format!(
            "tracex_proxy_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("proxies")).unwrap();
        let fallback = tmp.join("proxies").join("proxies_120000.txt");
        fs::write(&fallback, "1.2.3.4:8080\n").unwrap();

        let found = find_proxy_input_in_root(&tmp).unwrap();
        assert_eq!(found, fallback);

        let out_dir = tmp.join("Alive_Proxies_test");
        fs::create_dir_all(&out_dir).unwrap();
        let list = vec!["1.2.3.4:8080".to_string()];
        assert_eq!(write_proxy_list_file(&out_dir.join("all.txt"), &list).unwrap(), 1);
        assert_eq!(fs::read_to_string(out_dir.join("all.txt")).unwrap(), "1.2.3.4:8080\n");

        assert_eq!(strip_proxy_scheme("http://1.2.3.4:1080"), "1.2.3.4:1080");
        assert_eq!(
            format_proxy_with_proto("http://1.2.3.4:1080", ProxyProto::Socks5),
            "socks5://1.2.3.4:1080"
        );
        assert_eq!(
            format_proxy_with_proto("1.2.3.4:443", ProxyProto::Https),
            "https://1.2.3.4:443"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
