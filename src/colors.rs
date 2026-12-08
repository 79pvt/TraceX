#![allow(dead_code)]

use std::io::{self, BufRead, Write};

use crossterm::cursor::Show;
use crossterm::style::ResetColor;

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const ITALIC: &str = "\x1b[3m";
pub const UNDERLINE: &str = "\x1b[4m";
pub const HIDE_CURSOR: &str = "\x1b[?25l";
pub const SHOW_CURSOR: &str = "\x1b[?25h";
pub const CLS_LINE: &str = "\x1b[2K";

pub const COLOR_GREY_HOT: [u8; 3] = [230, 230, 230];
pub const COLOR_GREY_MID: [u8; 3] = [180, 180, 180];
pub const COLOR_GREY_DEEP: [u8; 3] = [130, 130, 130];
pub const COLOR_GREY_SOFT: [u8; 3] = [160, 160, 160];
pub const COLOR_CHARCOAL: [u8; 3] = [30, 30, 30];
pub const COLOR_OBSIDIAN: [u8; 3] = [12, 12, 12];
pub const COLOR_ASH: [u8; 3] = [55, 55, 55];
pub const COLOR_NEON_GREEN: [u8; 3] = [0, 255, 156];

pub const GREY_HOT: &str = "\x1b[38;2;230;230;230m";
pub const GREY_MID: &str = "\x1b[38;2;180;180;180m";
pub const GREY_DEEP: &str = "\x1b[38;2;130;130;130m";
pub const GREY_SOFT: &str = "\x1b[38;2;160;160;160m";
pub const CHARCOAL: &str = "\x1b[38;2;30;30;30m";
pub const OBSIDIAN: &str = "\x1b[38;2;12;12;12m";
pub const ASH: &str = "\x1b[38;2;55;55;55m";

pub const ORANGE_HOT: &str = GREY_HOT;
pub const ORANGE_MID: &str = GREY_MID;
pub const ORANGE_DEEP: &str = GREY_DEEP;
pub const AMBER: &str = GREY_MID;

pub const WHITE: &str = "\x1b[38;2;255;255;255m";
pub const SILVER: &str = "\x1b[38;2;200;200;200m";
pub const GRAY: &str = "\x1b[38;2;140;140;140m";
pub const MUTED: &str = "\x1b[38;2;95;95;95m";
pub const GREEN: &str = "\x1b[38;2;80;220;100m";
pub const NEON_GREEN: &str = "\x1b[38;2;0;255;156m";
pub const RED: &str = "\x1b[38;2;240;80;80m";

pub const BORDER_P: &str = GREY_HOT;
pub const BORDER_T: &str = GREY_DEEP;
pub const ACCENT: &str = GREY_MID;
pub const DEEP_PURPLE: &str = GREY_DEEP;
pub const TEAL: &str = GREY_HOT;
pub const DARK_TEAL: &str = GREY_DEEP;
pub const PURPLE: &str = GREY_MID;
pub const DARK_CHARCOAL: &str = "\x1b[38;2;20;20;20m";
pub const CYAN: &str = GREY_HOT;

pub const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub const THEME_GRADIENT: &[[u8; 3]] = &[
    [12, 12, 12],
    [40, 40, 40],
    [90, 90, 90],
    [140, 140, 140],
    [190, 190, 190],
    [230, 230, 230],
    [255, 255, 255],
];

pub fn rgb(r: u8, g: u8, b: u8) -> String {
    format!("\x1b[38;2;{r};{g};{b}m")
}

pub fn bg(r: u8, g: u8, b: u8) -> String {
    format!("\x1b[48;2;{r};{g};{b}m")
}

pub fn mv(row: usize, col: usize) -> String {
    format!("\x1b[{row};{col}H")
}

pub fn lerp(c1: [u8; 3], c2: [u8; 3], t: f64) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        (c1[0] as f64 + (c2[0] as f64 - c1[0] as f64) * t) as u8,
        (c1[1] as f64 + (c2[1] as f64 - c1[1] as f64) * t) as u8,
        (c1[2] as f64 + (c2[2] as f64 - c1[2] as f64) * t) as u8,
    ]
}

pub fn lerp_multi(colors: &[[u8; 3]], t: f64) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    if colors.is_empty() {
        return [255, 255, 255];
    }
    if colors.len() == 1 {
        return colors[0];
    }
    let scaled = t * (colors.len() - 1) as f64;
    let idx = scaled as usize;
    if idx >= colors.len() - 1 {
        return colors[colors.len() - 1];
    }
    lerp(colors[idx], colors[idx + 1], scaled - idx as f64)
}

#[cfg(windows)]
pub fn enable_terminal_support() {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const CP_UTF8: u32 = 65001;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, dwMode: u32) -> i32;
        fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
        fn SetConsoleCP(wCodePageID: u32) -> i32;
    }

    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = GetStdHandle(std_handle);
            if !handle.is_null() {
                let mut mode: u32 = 0;
                if GetConsoleMode(handle, &mut mode) != 0 {
                    SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn enable_terminal_support() {}

pub fn clear_console() {
    let mut out = io::stdout().lock();
    let _ = out.write_all(b"\x1b[2J\x1b[3J\x1b[H");
    let _ = out.flush();
}

pub fn get_term_width() -> usize {
    get_term_size().0
}

pub fn get_term_size() -> (usize, usize) {
    if let Some((terminal_size::Width(w), terminal_size::Height(h))) =
        terminal_size::terminal_size()
    {
        ((w as usize).max(40), (h as usize).max(15))
    } else {
        (80, 30)
    }
}

pub fn read_prompt(prompt: &str) -> io::Result<Option<String>> {
    {
        let mut out = io::stdout().lock();
        out.write_all(prompt.as_bytes())?;
        out.flush()?;
    }
    let mut line = String::new();
    let bytes = io::stdin().lock().read_line(&mut line)?;
    if bytes == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

pub const PANEL_INNER: usize = 71;
pub const NEON_GREEN_TIP: &str = "\x1b[38;2;140;255;210m";

pub struct CursorShowGuard {
    pub active: bool,
}

impl Drop for CursorShowGuard {
    fn drop(&mut self) {
        if self.active {
            let mut out = io::stdout();
            let _ = crossterm::execute!(out, Show, ResetColor);
        }
    }
}

pub fn format_commas(n: usize) -> String {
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

pub fn build_progress_bar(done: usize, total: usize, width: usize, active: bool) -> String {
    let frac = if total == 0 {
        1.0
    } else {
        (done as f64 / total as f64).clamp(0.0, 1.0)
    };
    let filled = ((width as f64) * frac).round() as usize;
    let filled = filled.min(width);

    let mut bar = String::new();
    if filled > 0 {
        let solid = if active && filled < width {
            filled - 1
        } else {
            filled
        };
        if solid > 0 {
            bar.push_str("\x1b[38;2;0;255;156m");
            bar.push_str(&"█".repeat(solid));
        }
        if active && filled < width {
            bar.push_str(NEON_GREEN_TIP);
            bar.push('▓');
        }
    }
    let rem = width.saturating_sub(filled);
    if rem > 0 {
        bar.push_str(ASH);
        bar.push_str(&"░".repeat(rem));
    }
    bar.push_str(RESET);
    bar
}

pub fn pad_box_line(inner_styled: &str, visible_len: usize) -> String {
    let pad = PANEL_INNER.saturating_sub(visible_len);
    format!(
        "  {BORDER_P}│{RESET}{inner_styled}{}{BORDER_P}│{RESET}",
        " ".repeat(pad)
    )
}

pub fn truncate_ellipsis(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else if max_len > 1 {
        let mut out: String = s.chars().take(max_len - 1).collect();
        out.push('…');
        out
    } else {
        s.chars().take(max_len).collect()
    }
}
