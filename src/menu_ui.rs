use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use crossterm::cursor::{self, Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::queue;
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{
    self, disable_raw_mode, enable_raw_mode, Clear, ClearType,
};

use crate::banner::{animate_ascii_header, render_ascii_header};
use crate::colors::{
    clear_console, lerp, read_prompt, ASH, BOLD, COLOR_ASH, COLOR_GREY_HOT, COLOR_GREY_MID,
    COLOR_NEON_GREEN, GREY_HOT, RESET, WHITE,
};

pub const BOX_WIDTH: usize = 58;
const INNER_WIDTH: usize = 56;
const COLOR_DIM_BASE: [u8; 3] = [24, 24, 24];
const COLOR_SILVER_RGB: [u8; 3] = [200, 200, 200];
const COLOR_SELECTED_DESC: [u8; 3] = [195, 255, 226];
const COLOR_TIP_SPARK: [u8; 3] = [0, 255, 156];
const COLOR_TRAIL_1: [u8; 3] = [115, 248, 198];
const COLOR_TRAIL_2: [u8; 3] = [185, 232, 214];
const COLOR_RETURN_HINT: [u8; 3] = [0, 175, 108];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MenuItem {
    pub label: &'static str,
    pub desc: &'static str,
    pub primary_cmd: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuTransition {
    Full,
    SmoothReplace,
}

#[derive(Debug, Clone, Copy)]
pub struct AnimationConfig {
    pub border_step_ms: u64,
    pub title_step_ms: u64,
    pub row_reveal_ms: u64,
    pub highlight_step_ms: u64,
    pub clear_step_ms: u64,
    pub border_horiz_cells_per_frame: usize,
    pub border_vert_cells_per_frame: usize,
    pub enabled: bool,
}

impl Default for AnimationConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl AnimationConfig {
    pub fn instant() -> Self {
        Self {
            border_step_ms: 0,
            title_step_ms: 0,
            row_reveal_ms: 0,
            highlight_step_ms: 0,
            clear_step_ms: 0,
            border_horiz_cells_per_frame: usize::MAX,
            border_vert_cells_per_frame: usize::MAX,
            enabled: false,
        }
    }

    pub fn from_env() -> Self {
        let base = Self {
            border_step_ms: 8,
            title_step_ms: 22,
            row_reveal_ms: 24,
            highlight_step_ms: 16,
            clear_step_ms: 10,
            border_horiz_cells_per_frame: 2,
            border_vert_cells_per_frame: 1,
            enabled: true,
        };

        let Ok(raw) = std::env::var("TRACEX_ANIM_SPEED") else {
            return base;
        };
        let val = raw.trim().to_ascii_lowercase();
        match val.as_str() {
            "0" | "off" | "none" | "instant" => Self::instant(),
            "fast" => base.scaled(0.5),
            "normal" | "1" | "1.0" => base,
            "slow" => base.scaled(1.75),
            _ => match val.parse::<f64>() {
                Ok(mult) if mult <= 0.0 => Self::instant(),
                Ok(mult) => base.scaled(mult.clamp(0.1, 5.0)),
                Err(_) => base,
            },
        }
    }

    pub fn scaled(self, mult: f64) -> Self {
        let scale = |ms: u64| -> u64 { ((ms as f64) * mult).round().max(1.0) as u64 };
        Self {
            border_step_ms: scale(self.border_step_ms),
            title_step_ms: scale(self.title_step_ms),
            row_reveal_ms: scale(self.row_reveal_ms),
            highlight_step_ms: scale(self.highlight_step_ms),
            clear_step_ms: scale(self.clear_step_ms),
            border_horiz_cells_per_frame: self.border_horiz_cells_per_frame,
            border_vert_cells_per_frame: self.border_vert_cells_per_frame,
            enabled: self.enabled,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MenuState {
    pub anchored: bool,
    pub scrolled_header: bool,
    pub box_top_y: u16,
    pub last_reserved_bottom: usize,
    pub selected: usize,
    pub term_size: (usize, usize),
}

impl Default for MenuState {
    fn default() -> Self {
        Self {
            anchored: false,
            scrolled_header: false,
            box_top_y: 0,
            last_reserved_bottom: 0,
            selected: 0,
            term_size: query_term_size(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuInput {
    Command(String),
    Eof,
}

pub fn query_term_size() -> (usize, usize) {
    match terminal::size() {
        Ok((w, h)) => ((w as usize).max(40), (h as usize).max(15)),
        Err(_) => (80, 30),
    }
}

pub fn top_border_chars() -> Vec<char> {
    let mut chars = Vec::with_capacity(BOX_WIDTH);
    chars.extend(['╔', '═', '◆']);
    chars.extend(std::iter::repeat_n('═', 52));
    chars.extend(['◆', '═', '╗']);
    chars
}

pub fn bottom_border_chars() -> Vec<char> {
    let mut chars = Vec::with_capacity(BOX_WIDTH);
    chars.extend(['╚', '═', '◆']);
    chars.extend(std::iter::repeat_n('═', 52));
    chars.extend(['◆', '═', '╝']);
    chars
}

pub fn format_top_border() -> String {
    let line: String = top_border_chars().into_iter().collect();
    format!("{GREY_HOT}{line}{RESET}")
}

pub fn format_bottom_border() -> String {
    let line: String = bottom_border_chars().into_iter().collect();
    format!("{GREY_HOT}{line}{RESET}")
}

pub fn format_title_row(title: &str) -> String {
    let title_len = title.chars().count();
    let available = INNER_WIDTH.saturating_sub(title_len + 2);
    let left_dashes = available / 2;
    let right_dashes = available - left_dashes;
    format!(
        "{GREY_HOT}║{RESET}{ASH}{} {WHITE}{BOLD}{title}{RESET}{ASH} {}{RESET}{GREY_HOT}║{RESET}",
        "─".repeat(left_dashes),
        "─".repeat(right_dashes)
    )
}

fn title_inner_parts(title: &str) -> (String, String, String) {
    let title_len = title.chars().count();
    let available = INNER_WIDTH.saturating_sub(title_len + 2);
    let left_dashes = available / 2;
    let right_dashes = available - left_dashes;
    (
        "─".repeat(left_dashes),
        format!(" {title} "),
        "─".repeat(right_dashes),
    )
}

pub fn selection_indicator(highlight_t: f64, reveal_t: f64) -> char {
    if reveal_t < 0.35 || highlight_t < 0.15 {
        ' '
    } else if highlight_t < 0.5 {
        '·'
    } else if highlight_t < 0.85 {
        '›'
    } else {
        '▸'
    }
}

pub fn format_item_row(cmd: &str, desc: &str, highlight_t: f64, reveal_t: f64) -> String {
    let ht = highlight_t.clamp(0.0, 1.0);
    let rt = reveal_t.clamp(0.0, 1.0);

    let target_cmd = lerp(COLOR_GREY_MID, COLOR_NEON_GREEN, ht);
    let target_desc = lerp(COLOR_SILVER_RGB, COLOR_SELECTED_DESC, ht);

    let cmd_rgb = lerp(COLOR_DIM_BASE, target_cmd, rt);
    let desc_rgb = lerp(COLOR_DIM_BASE, target_desc, rt);

    let ind_ch = selection_indicator(ht, rt);
    let indicator = if ind_ch == ' ' {
        " ".to_string()
    } else {
        let ind_rgb = lerp(COLOR_DIM_BASE, COLOR_NEON_GREEN, ht.max(0.4) * rt);
        format!(
            "\x1b[38;2;{};{};{}m{ind_ch}{RESET}",
            ind_rgb[0], ind_rgb[1], ind_rgb[2]
        )
    };

    let ret_cue = if ht >= 0.85 && rt >= 0.9 {
        format!(
            "\x1b[38;2;{};{};{}m↵{RESET}",
            COLOR_RETURN_HINT[0], COLOR_RETURN_HINT[1], COLOR_RETURN_HINT[2]
        )
    } else {
        " ".to_string()
    };

    format!(
        "{GREY_HOT}║{RESET}{indicator}\x1b[38;2;{};{};{}m{BOLD}{cmd:<14}{RESET} \x1b[38;2;{};{};{}m{desc:<37}{RESET} {ret_cue} {GREY_HOT}║{RESET}",
        cmd_rgb[0], cmd_rgb[1], cmd_rgb[2], desc_rgb[0], desc_rgb[1], desc_rgb[2]
    )
}

pub fn format_static_box(
    title: &str,
    items: &[MenuItem],
    footer: Option<&str>,
    term_w: usize,
) -> String {
    let pad = " ".repeat(term_w.saturating_sub(BOX_WIDTH) / 2);
    let mut lines = Vec::with_capacity(items.len() + 4);
    lines.push(format!("{pad}{}", format_top_border()));
    lines.push(format!("{pad}{}", format_title_row(title)));
    for item in items {
        lines.push(format!(
            "{pad}{}",
            format_item_row(item.label, item.desc, 0.0, 1.0)
        ));
    }
    lines.push(format!("{pad}{}", format_bottom_border()));
    if let Some(f) = footer {
        lines.push(format!("{pad}{f}"));
    }
    lines.join("\n")
}

/// Returns clockwise perimeter coordinates `(box_row, col_offset, char)` starting from top-left.
#[cfg(test)]
pub fn perimeter_points(num_items: usize) -> Vec<(usize, usize, char)> {
    let box_rows = 3 + num_items;
    let top = top_border_chars();
    let bot = bottom_border_chars();
    let mut pts = Vec::with_capacity(BOX_WIDTH * 2 + (box_rows - 2) * 2);

    for (c, ch) in top.into_iter().enumerate() {
        pts.push((0, c, ch));
    }
    for r in 1..(box_rows - 1) {
        pts.push((r, BOX_WIDTH - 1, '║'));
    }
    for (c, ch) in bot.into_iter().enumerate().rev() {
        pts.push((box_rows - 1, c, ch));
    }
    for r in (1..(box_rows - 1)).rev() {
        pts.push((r, 0, '║'));
    }
    pts
}

pub fn perimeter_batches(
    num_items: usize,
    horiz_step: usize,
    vert_step: usize,
) -> Vec<Vec<(usize, usize, char)>> {
    let box_rows = 3 + num_items;
    let top = top_border_chars();
    let bot = bottom_border_chars();
    let h_step = horiz_step.max(1);
    let v_step = vert_step.max(1);
    let mut batches = Vec::new();

    // 1. Top edge left -> right
    let top_pts: Vec<(usize, usize, char)> = top.into_iter().enumerate().map(|(c, ch)| (0, c, ch)).collect();
    for chunk in top_pts.chunks(h_step) {
        batches.push(chunk.to_vec());
    }
    // 2. Right edge top -> bottom
    let right_pts: Vec<(usize, usize, char)> = (1..(box_rows - 1))
        .map(|r| (r, BOX_WIDTH - 1, '║'))
        .collect();
    for chunk in right_pts.chunks(v_step) {
        batches.push(chunk.to_vec());
    }
    // 3. Bottom edge right -> left
    let bot_pts: Vec<(usize, usize, char)> = bot
        .into_iter()
        .enumerate()
        .rev()
        .map(|(c, ch)| (box_rows - 1, c, ch))
        .collect();
    for chunk in bot_pts.chunks(h_step) {
        batches.push(chunk.to_vec());
    }
    // 4. Left edge bottom -> top
    let left_pts: Vec<(usize, usize, char)> = (1..(box_rows - 1))
        .rev()
        .map(|r| (r, 0, '║'))
        .collect();
    for chunk in left_pts.chunks(v_step) {
        batches.push(chunk.to_vec());
    }

    batches
}

pub fn match_menu_item<F>(items: &[MenuItem], typed: &str, mapper: F) -> Option<usize>
where
    F: Fn(&str) -> &str,
{
    let tok = typed.split_whitespace().next()?.to_ascii_lowercase();
    if tok.is_empty() {
        return None;
    }
    let mapped = mapper(&tok);
    if let Some(idx) = items.iter().position(|it| it.primary_cmd == mapped) {
        return Some(idx);
    }
    items.iter().position(|it| {
        let low = it.label.to_ascii_lowercase();
        low.starts_with(&tok) || low.split('/').any(|part| part.trim().starts_with(&tok))
    })
}

fn header_line_count(header: &str) -> usize {
    header.bytes().filter(|&b| b == b'\n').count() + 1
}

fn is_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn rgb_color(c: [u8; 3]) -> Color {
    Color::Rgb {
        r: c[0],
        g: c[1],
        b: c[2],
    }
}

struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn acquire() -> Option<Self> {
        if enable_raw_mode().is_ok() {
            Some(Self { active: true })
        } else {
            None
        }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = disable_raw_mode();
            let mut out = io::stdout();
            let _ = crossterm::execute!(out, Show, ResetColor);
        }
    }
}

fn drain_pending_events() {
    while event::poll(Duration::ZERO).unwrap_or(false) {
        let _ = event::read();
    }
}

fn queue_item_inner(
    out: &mut impl Write,
    left_col: u16,
    row_y: u16,
    cmd: &str,
    desc: &str,
    highlight_t: f64,
    reveal_t: f64,
) {
    let ht = highlight_t.clamp(0.0, 1.0);
    let rt = reveal_t.clamp(0.0, 1.0);

    let target_cmd = lerp(COLOR_GREY_MID, COLOR_NEON_GREEN, ht);
    let target_desc = lerp(COLOR_SILVER_RGB, COLOR_SELECTED_DESC, ht);

    let cmd_rgb = lerp(COLOR_DIM_BASE, target_cmd, rt);
    let desc_rgb = lerp(COLOR_DIM_BASE, target_desc, rt);

    let ind_ch = selection_indicator(ht, rt);
    let ind_rgb = if ind_ch == ' ' {
        COLOR_DIM_BASE
    } else {
        lerp(COLOR_DIM_BASE, COLOR_NEON_GREEN, ht.max(0.4) * rt)
    };

    let (ret_ch, ret_rgb) = if rt < 0.4 {
        // Subtle scanline blip on initial row emergence.
        ('▏', COLOR_TIP_SPARK)
    } else if ht >= 0.85 && rt >= 0.9 {
        ('↵', COLOR_RETURN_HINT)
    } else {
        (' ', COLOR_DIM_BASE)
    };

    let _ = queue!(
        out,
        MoveTo(left_col + 1, row_y),
        SetForegroundColor(rgb_color(ind_rgb)),
        Print(ind_ch),
        SetForegroundColor(rgb_color(cmd_rgb)),
        SetAttribute(Attribute::Bold),
        Print(format!("{cmd:<14}")),
        SetAttribute(Attribute::Reset),
        Print(' '),
        SetForegroundColor(rgb_color(desc_rgb)),
        Print(format!("{desc:<37}")),
        Print(' '),
        SetForegroundColor(rgb_color(ret_rgb)),
        Print(ret_ch),
        Print(' '),
        ResetColor
    );
}

fn smooth_clear_previous(
    out: &mut impl Write,
    box_top_y: u16,
    last_reserved_bottom: usize,
    cfg: &AnimationConfig,
) {
    let _ = queue!(out, Hide);
    for r in (0..=last_reserved_bottom).rev() {
        let y = box_top_y.saturating_add(r as u16);
        let _ = queue!(out, MoveTo(0, y), Clear(ClearType::CurrentLine));
        if cfg.enabled && cfg.clear_step_ms > 0 {
            let _ = out.flush();
            std::thread::sleep(Duration::from_millis(cfg.clear_step_ms));
        }
    }
    let _ = queue!(out, MoveTo(0, box_top_y));
    let _ = out.flush();
}

fn draw_box_instant(
    out: &mut impl Write,
    left_col: u16,
    box_top_y: u16,
    title: &str,
    items: &[MenuItem],
    selected: usize,
    footer: Option<&str>,
) {
    let _ = queue!(
        out,
        MoveTo(left_col, box_top_y),
        Print(format_top_border()),
        MoveTo(left_col, box_top_y + 1),
        Print(format_title_row(title))
    );

    for (idx, item) in items.iter().enumerate() {
        let y = box_top_y + 2 + idx as u16;
        let hl = if idx == selected { 1.0 } else { 0.0 };
        let _ = queue!(
            out,
            MoveTo(left_col, y),
            Print(format_item_row(item.label, item.desc, hl, 1.0))
        );
    }

    let bot_y = box_top_y + 2 + items.len() as u16;
    let _ = queue!(out, MoveTo(left_col, bot_y), Print(format_bottom_border()));
    if let Some(f) = footer {
        let _ = queue!(out, MoveTo(left_col, bot_y + 1), Print(f));
    }
    let _ = out.flush();
}

fn animate_border_and_menu(
    out: &mut impl Write,
    left_col: u16,
    box_top_y: u16,
    title: &str,
    items: &[MenuItem],
    selected: usize,
    footer: Option<&str>,
    cfg: &AnimationConfig,
) {
    // Stage 1: Border draw animation (top -> right -> bottom -> left) with a 3-cell comet trail.
    let batches = perimeter_batches(
        items.len(),
        cfg.border_horiz_cells_per_frame,
        cfg.border_vert_cells_per_frame,
    );
    let mut trail: Vec<(usize, usize, char)> = Vec::with_capacity(4);

    for chunk in batches {
        for (pr, pc, pch) in trail.drain(..) {
            let _ = queue!(
                out,
                MoveTo(left_col + pc as u16, box_top_y + pr as u16),
                SetForegroundColor(rgb_color(COLOR_GREY_HOT)),
                Print(pch)
            );
        }
        for (idx, &(r, c, ch)) in chunk.iter().enumerate() {
            let dist_from_head = chunk.len() - 1 - idx;
            let color = match dist_from_head {
                0 => COLOR_TIP_SPARK,
                1 => COLOR_TRAIL_1,
                2 => COLOR_TRAIL_2,
                _ => COLOR_GREY_HOT,
            };
            if dist_from_head <= 2 {
                trail.push((r, c, ch));
            }
            let _ = queue!(
                out,
                MoveTo(left_col + c as u16, box_top_y + r as u16),
                SetForegroundColor(rgb_color(color)),
                Print(ch)
            );
        }
        let _ = queue!(out, ResetColor);
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(cfg.border_step_ms));
    }

    for (pr, pc, pch) in trail.drain(..) {
        let _ = queue!(
            out,
            MoveTo(left_col + pc as u16, box_top_y + pr as u16),
            SetForegroundColor(rgb_color(COLOR_GREY_HOT)),
            Print(pch),
            ResetColor
        );
    }
    let _ = out.flush();

    // Corner diamond lock-in pulse once the perimeter closes.
    let bot_rel = 2 + items.len() as u16;
    let diamonds = [
        (left_col + 2, box_top_y),
        (left_col + 55, box_top_y),
        (left_col + 2, box_top_y + bot_rel),
        (left_col + 55, box_top_y + bot_rel),
    ];
    for flash_color in [COLOR_TIP_SPARK, [255, 255, 255], COLOR_GREY_HOT] {
        for &(dx, dy) in &diamonds {
            let _ = queue!(
                out,
                MoveTo(dx, dy),
                SetForegroundColor(rgb_color(flash_color)),
                Print('◆')
            );
        }
        let _ = queue!(out, ResetColor);
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(cfg.title_step_ms));
    }

    // Stage 2: Delayed menu title reveal with outward horizontal rule sweep.
    let (left_d, mid_title, right_d) = title_inner_parts(title);
    let left_dash_len = left_d.chars().count();
    let right_dash_len = right_d.chars().count();
    let title_col = left_col + 1 + left_dash_len as u16;
    let right_start_col = title_col + mid_title.chars().count() as u16;

    let sweep_steps = 5usize;
    for step in 1..=sweep_steps {
        let t = step as f64 / sweep_steps as f64;
        let title_rgb = lerp(COLOR_DIM_BASE, [255, 255, 255], t);
        let l_vis = ((left_dash_len as f64) * t).round() as usize;
        let r_vis = ((right_dash_len as f64) * t).round() as usize;
        let l_blank = left_dash_len.saturating_sub(l_vis);
        let r_blank = right_dash_len.saturating_sub(r_vis);

        let _ = queue!(
            out,
            MoveTo(left_col + 1, box_top_y + 1),
            Print(" ".repeat(l_blank)),
            SetForegroundColor(rgb_color(COLOR_ASH)),
            Print("─".repeat(l_vis)),
            MoveTo(title_col, box_top_y + 1),
            SetForegroundColor(rgb_color(title_rgb)),
            SetAttribute(Attribute::Bold),
            Print(&mid_title),
            SetAttribute(Attribute::Reset),
            MoveTo(right_start_col, box_top_y + 1),
            SetForegroundColor(rgb_color(COLOR_ASH)),
            Print("─".repeat(r_vis)),
            Print(" ".repeat(r_blank)),
            ResetColor
        );
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(cfg.title_step_ms));
    }

    std::thread::sleep(Duration::from_millis(cfg.title_step_ms));

    // Stage 3: Individual staggered command row reveal top -> bottom.
    let stages = [0.22, 0.58, 1.0];
    let total_frames = items.len() + stages.len();
    for frame in 0..total_frames {
        for (i, item) in items.iter().enumerate() {
            if frame >= i && frame < i + stages.len() {
                let reveal_t = stages[frame - i];
                let hl_t = if i == selected { 1.0 } else { 0.0 };
                queue_item_inner(
                    out,
                    left_col,
                    box_top_y + 2 + i as u16,
                    item.label,
                    item.desc,
                    hl_t,
                    reveal_t,
                );
            }
        }
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(cfg.row_reveal_ms));
    }

    // Stage 4: Optional footer reveal.
    if let Some(f) = footer {
        let foot_y = box_top_y + 3 + items.len() as u16;
        let _ = queue!(out, MoveTo(left_col, foot_y), Print(f));
        let _ = out.flush();
    }
}

pub fn render_menu_screen(
    title: &str,
    items: &[MenuItem],
    footer: Option<&str>,
    state: &mut MenuState,
    transition: MenuTransition,
    cfg: &AnimationConfig,
) {
    let (term_w, term_h) = query_term_size();
    state.term_size = (term_w, term_h);
    if state.selected >= items.len() {
        state.selected = 0;
    }

    let box_rows = 3 + items.len();
    let footer_rows = usize::from(footer.is_some());
    let prompt_rel_row = box_rows + footer_rows + 1;
    let interactive = is_interactive_tty();

    let header = render_ascii_header();
    let header_rows = header_line_count(&header);
    let will_scroll_header = header_rows + prompt_rel_row + 1 > term_h;

    if !interactive || !cfg.enabled || term_h <= box_rows + footer_rows {
        let mut out = io::stdout().lock();
        clear_console();
        let _ = writeln!(out, "{header}");
        let _ = writeln!(out, "{}\n", format_static_box(title, items, footer, term_w));
        let _ = out.flush();
        state.anchored = false;
        state.scrolled_header = will_scroll_header;
        state.last_reserved_bottom = prompt_rel_row;
        return;
    }

    let _raw_guard = RawModeGuard::acquire();
    drain_pending_events();

    let mut out = io::stdout().lock();
    let do_smooth_replace = matches!(transition, MenuTransition::SmoothReplace)
        && state.anchored
        && !state.scrolled_header;

    if do_smooth_replace {
        smooth_clear_previous(&mut out, state.box_top_y, state.last_reserved_bottom, cfg);
    } else {
        if matches!(transition, MenuTransition::SmoothReplace) && state.anchored {
            smooth_clear_previous(&mut out, state.box_top_y, state.last_reserved_bottom, cfg);
        }
        animate_ascii_header(&mut out, term_w, cfg.title_step_ms);
    }

    // Reserve viewport space before reading exact screen coordinate via crossterm.
    let _ = queue!(out, Hide, Print("\r\n".repeat(prompt_rel_row)));
    let _ = out.flush();

    let (_, bottom_y) = cursor::position().unwrap_or((0, prompt_rel_row as u16));
    let box_top_y = bottom_y.saturating_sub(prompt_rel_row as u16);
    let left_col = (term_w.saturating_sub(BOX_WIDTH) / 2) as u16;

    // Clear the reserved interior explicitly so border animation starts on an empty area.
    for r in 0..=prompt_rel_row {
        let _ = queue!(
            out,
            MoveTo(0, box_top_y + r as u16),
            Clear(ClearType::CurrentLine)
        );
    }
    let _ = out.flush();

    animate_border_and_menu(
        &mut out,
        left_col,
        box_top_y,
        title,
        items,
        state.selected,
        footer,
        cfg,
    );

    let prompt_y = box_top_y + prompt_rel_row as u16;
    let _ = queue!(out, MoveTo(0, prompt_y), Show);
    let _ = out.flush();

    state.anchored = true;
    state.scrolled_header = will_scroll_header;
    state.box_top_y = box_top_y;
    state.last_reserved_bottom = prompt_rel_row;
}

fn redraw_resized_screen(
    title: &str,
    items: &[MenuItem],
    footer: Option<&str>,
    state: &mut MenuState,
    prompt_prefix: &str,
    typed: &str,
) {
    let (term_w, term_h) = query_term_size();
    state.term_size = (term_w, term_h);

    let box_rows = 3 + items.len();
    let footer_rows = usize::from(footer.is_some());
    let prompt_rel_row = box_rows + footer_rows + 1;
    let header = render_ascii_header();
    let header_rows = header_line_count(&header);

    let mut out = io::stdout().lock();
    let _ = queue!(
        out,
        Hide,
        Clear(ClearType::All),
        Clear(ClearType::Purge),
        MoveTo(0, 0)
    );
    for line in header.lines() {
        let _ = queue!(out, Print(line), Print("\r\n"));
    }
    if header.ends_with('\n') {
        let _ = queue!(out, Print("\r\n"));
    }

    if term_h <= box_rows + footer_rows {
        let _ = queue!(
            out,
            Print(format_static_box(title, items, footer, term_w).replace('\n', "\r\n")),
            Print("\r\n\r\n"),
            Print(prompt_prefix),
            Print(typed),
            Show
        );
        let _ = out.flush();
        state.anchored = false;
        state.scrolled_header = true;
        state.last_reserved_bottom = prompt_rel_row;
        return;
    }

    let _ = queue!(out, Print("\r\n".repeat(prompt_rel_row)));
    let _ = out.flush();

    let (_, bottom_y) = cursor::position().unwrap_or((0, prompt_rel_row as u16));
    let box_top_y = bottom_y.saturating_sub(prompt_rel_row as u16);
    let left_col = (term_w.saturating_sub(BOX_WIDTH) / 2) as u16;

    draw_box_instant(
        &mut out,
        left_col,
        box_top_y,
        title,
        items,
        state.selected,
        footer,
    );

    let prompt_y = box_top_y + prompt_rel_row as u16;
    let _ = queue!(
        out,
        MoveTo(0, prompt_y),
        Clear(ClearType::CurrentLine),
        Print(prompt_prefix),
        Print(typed),
        Show
    );
    let _ = out.flush();

    state.anchored = true;
    state.scrolled_header = header_rows + prompt_rel_row + 1 > term_h;
    state.box_top_y = box_top_y;
    state.last_reserved_bottom = prompt_rel_row;
}

fn update_selection_highlight(
    items: &[MenuItem],
    state: &mut MenuState,
    old_idx: usize,
    new_idx: usize,
    prompt_prefix: &str,
    typed: &str,
    cfg: &AnimationConfig,
) {
    if old_idx == new_idx || !state.anchored {
        state.selected = new_idx;
        return;
    }

    let prompt_y = state.box_top_y + state.last_reserved_bottom as u16;
    let left_col = (state.term_size.0.saturating_sub(BOX_WIDTH) / 2) as u16;
    let old_y = state.box_top_y + 2 + old_idx as u16;
    let new_y = state.box_top_y + 2 + new_idx as u16;

    let mut out = io::stdout().lock();
    let _ = queue!(out, Hide);

    let steps: usize = if cfg.enabled && cfg.highlight_step_ms > 0 {
        3
    } else {
        1
    };

    for step in 1..=steps {
        let t = step as f64 / steps as f64;
        queue_item_inner(
            &mut out,
            left_col,
            old_y,
            items[old_idx].label,
            items[old_idx].desc,
            1.0 - t,
            1.0,
        );
        queue_item_inner(
            &mut out,
            left_col,
            new_y,
            items[new_idx].label,
            items[new_idx].desc,
            t,
            1.0,
        );
        let _ = out.flush();

        if step < steps {
            std::thread::sleep(Duration::from_millis(cfg.highlight_step_ms));
        }
    }

    let _ = queue!(
        out,
        MoveTo(0, prompt_y),
        Clear(ClearType::CurrentLine),
        Print(prompt_prefix),
        Print(typed),
        Show
    );
    let _ = out.flush();
    state.selected = new_idx;
}

fn redraw_prompt_line(prompt_prefix: &str, typed: &str, anchored: bool, prompt_y: u16) {
    let mut out = io::stdout().lock();
    if anchored {
        let _ = queue!(
            out,
            MoveTo(0, prompt_y),
            Clear(ClearType::CurrentLine),
            Print(prompt_prefix),
            Print(typed)
        );
    } else {
        let _ = queue!(
            out,
            Print("\r"),
            Clear(ClearType::CurrentLine),
            Print(prompt_prefix),
            Print(typed)
        );
    }
    let _ = out.flush();
}

pub fn prompt_menu_action<F>(
    prompt_prefix: &str,
    title: &str,
    items: &[MenuItem],
    footer: Option<&str>,
    state: &mut MenuState,
    mapper: F,
    cfg: &AnimationConfig,
    keep_line_on_transition: &[&str],
) -> MenuInput
where
    F: Fn(&str) -> &str,
{
    if is_interactive_tty() {
        if let Some(_raw_guard) = RawModeGuard::acquire() {
            return read_menu_events(
                prompt_prefix,
                title,
                items,
                footer,
                state,
                &mapper,
                cfg,
                keep_line_on_transition,
            );
        }
    }

    match read_prompt(prompt_prefix) {
        Ok(Some(line)) => MenuInput::Command(line),
        Ok(None) | Err(_) => MenuInput::Eof,
    }
}

fn read_menu_events<F>(
    prompt_prefix: &str,
    title: &str,
    items: &[MenuItem],
    footer: Option<&str>,
    state: &mut MenuState,
    mapper: &F,
    cfg: &AnimationConfig,
    keep_line_on_transition: &[&str],
) -> MenuInput
where
    F: Fn(&str) -> &str,
{
    let mut typed = String::new();
    let prompt_y = state.box_top_y + state.last_reserved_bottom as u16;
    redraw_prompt_line(prompt_prefix, &typed, state.anchored, prompt_y);

    loop {
        let ev = match event::read() {
            Ok(ev) => ev,
            Err(_) => return MenuInput::Eof,
        };

        match ev {
            Event::Resize(_, _) => {
                // Coalesce resize bursts cleanly before redrawing.
                while event::poll(Duration::from_millis(35)).unwrap_or(false) {
                    match event::read() {
                        Ok(Event::Resize(_, _)) => continue,
                        Ok(_) => break,
                        Err(_) => break,
                    }
                }
                let new_size = query_term_size();
                if new_size != state.term_size && state.anchored {
                    redraw_resized_screen(title, items, footer, state, prompt_prefix, &typed);
                } else {
                    state.term_size = new_size;
                }
            }
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind,
                ..
            }) => {
                if kind == KeyEventKind::Release {
                    continue;
                }
                if modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(code, KeyCode::Char('c') | KeyCode::Char('C') | KeyCode::Char('d') | KeyCode::Char('D'))
                {
                    let mut out = io::stdout().lock();
                    let _ = queue!(out, Print("\r\n"));
                    let _ = out.flush();
                    return MenuInput::Eof;
                }

                let cur_prompt_y = state.box_top_y + state.last_reserved_bottom as u16;

                match code {
                    KeyCode::Up => {
                        if state.anchored && !items.is_empty() {
                            let old = state.selected;
                            let next = if old == 0 { items.len() - 1 } else { old - 1 };
                            update_selection_highlight(
                                items,
                                state,
                                old,
                                next,
                                prompt_prefix,
                                &typed,
                                cfg,
                            );
                        }
                    }
                    KeyCode::Down => {
                        if state.anchored && !items.is_empty() {
                            let old = state.selected;
                            let next = (old + 1) % items.len();
                            update_selection_highlight(
                                items,
                                state,
                                old,
                                next,
                                prompt_prefix,
                                &typed,
                                cfg,
                            );
                        }
                    }
                    KeyCode::Tab => {
                        if state.anchored && !items.is_empty() {
                            let old = state.selected;
                            let next = (old + 1) % items.len();
                            update_selection_highlight(
                                items,
                                state,
                                old,
                                next,
                                prompt_prefix,
                                &typed,
                                cfg,
                            );
                        }
                    }
                    KeyCode::BackTab => {
                        if state.anchored && !items.is_empty() {
                            let old = state.selected;
                            let next = if old == 0 { items.len() - 1 } else { old - 1 };
                            update_selection_highlight(
                                items,
                                state,
                                old,
                                next,
                                prompt_prefix,
                                &typed,
                                cfg,
                            );
                        }
                    }
                    KeyCode::Home | KeyCode::PageUp => {
                        if state.anchored && !items.is_empty() && state.selected != 0 {
                            let old = state.selected;
                            update_selection_highlight(
                                items,
                                state,
                                old,
                                0,
                                prompt_prefix,
                                &typed,
                                cfg,
                            );
                        }
                    }
                    KeyCode::End | KeyCode::PageDown => {
                        if state.anchored && !items.is_empty() {
                            let last = items.len() - 1;
                            if state.selected != last {
                                let old = state.selected;
                                update_selection_highlight(
                                    items,
                                    state,
                                    old,
                                    last,
                                    prompt_prefix,
                                    &typed,
                                    cfg,
                                );
                            }
                        }
                    }
                    KeyCode::Esc => {
                        if !typed.is_empty() {
                            typed.clear();
                            redraw_prompt_line(prompt_prefix, &typed, state.anchored, cur_prompt_y);
                        }
                    }
                    KeyCode::Backspace => {
                        if typed.pop().is_some() {
                            if let Some(idx) = match_menu_item(items, &typed, mapper) {
                                if state.anchored && idx != state.selected {
                                    let old = state.selected;
                                    update_selection_highlight(
                                        items,
                                        state,
                                        old,
                                        idx,
                                        prompt_prefix,
                                        &typed,
                                        cfg,
                                    );
                                    continue;
                                }
                            }
                            redraw_prompt_line(prompt_prefix, &typed, state.anchored, cur_prompt_y);
                        }
                    }
                    KeyCode::Enter => {
                        let chosen = if !typed.trim().is_empty() {
                            typed.trim().to_string()
                        } else if state.anchored {
                            items
                                .get(state.selected)
                                .map(|it| it.primary_cmd.to_string())
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };

                        let tok = chosen
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let mapped = mapper(&tok);
                        let keep_anchored =
                            state.anchored && keep_line_on_transition.contains(&mapped);

                        if !keep_anchored {
                            let mut out = io::stdout().lock();
                            let _ = queue!(out, Print("\r\n"));
                            let _ = out.flush();
                            if !chosen.is_empty() && mapped != "cls" {
                                state.anchored = false;
                            }
                        }
                        return MenuInput::Command(chosen);
                    }
                    KeyCode::Char(ch) => {
                        if !ch.is_control() {
                            typed.push(ch);
                            if let Some(idx) = match_menu_item(items, &typed, mapper) {
                                if state.anchored && idx != state.selected {
                                    let old = state.selected;
                                    update_selection_highlight(
                                        items,
                                        state,
                                        old,
                                        idx,
                                        prompt_prefix,
                                        &typed,
                                        cfg,
                                    );
                                    continue;
                                }
                            }
                            redraw_prompt_line(prompt_prefix, &typed, state.anchored, cur_prompt_y);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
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
    fn test_border_geometry_and_alignment() {
        let items = [
            MenuItem {
                label: "COMMANDS",
                desc: "Show Commands",
                primary_cmd: "cls",
            },
            MenuItem {
                label: "07 / OSINT",
                desc: "OSINT Intelligence Module",
                primary_cmd: "osint",
            },
        ];

        assert_eq!(strip_ansi(&format_top_border()).chars().count(), BOX_WIDTH);
        assert_eq!(
            strip_ansi(&format_bottom_border()).chars().count(),
            BOX_WIDTH
        );
        assert_eq!(
            strip_ansi(&format_title_row("COMMANDS")).chars().count(),
            BOX_WIDTH
        );
        assert_eq!(
            strip_ansi(&format_title_row("OSINT MODULE")).chars().count(),
            BOX_WIDTH
        );

        let unsel = format_item_row(items[0].label, items[0].desc, 0.0, 1.0);
        let sel = format_item_row(items[1].label, items[1].desc, 1.0, 1.0);
        assert_eq!(strip_ansi(&unsel).chars().count(), BOX_WIDTH);
        assert_eq!(strip_ansi(&sel).chars().count(), BOX_WIDTH);
        assert!(sel.contains("\x1b[38;2;0;255;156m"));
        assert!(!unsel.contains("\x1b[38;2;0;255;156m"));
    }

    #[test]
    fn test_perimeter_clockwise_order_and_batches() {
        let pts = perimeter_points(2);
        assert_eq!(pts.len(), 122);
        assert_eq!(pts[0], (0, 0, '╔'));
        assert_eq!(pts[2], (0, 2, '◆'));
        assert_eq!(pts[57], (0, 57, '╗'));
        assert_eq!(pts[58], (1, 57, '║'));
        assert_eq!(pts[61], (4, 57, '╝'));
        assert_eq!(pts[118], (4, 0, '╚'));
        assert_eq!(pts[119], (3, 0, '║'));
        assert_eq!(pts[121], (1, 0, '║'));

        let batches = perimeter_batches(2, 2, 1);
        let flattened: Vec<(usize, usize, char)> = batches.into_iter().flatten().collect();
        assert_eq!(flattened, pts);
    }

    #[test]
    fn test_match_menu_item() {
        let items = [
            MenuItem {
                label: "01 / IP",
                desc: "IP Geolocation & Lookup",
                primary_cmd: "ip",
            },
            MenuItem {
                label: "07 / OSINT",
                desc: "OSINT Intelligence Module",
                primary_cmd: "osint",
            },
        ];
        fn mapper(s: &str) -> &str {
            match s {
                "1" | "01" => "ip",
                "7" | "07" => "osint",
                other => other,
            }
        }
        assert_eq!(match_menu_item(&items, "7", mapper), Some(1));
        assert_eq!(match_menu_item(&items, "os", mapper), Some(1));
        assert_eq!(match_menu_item(&items, "ip", mapper), Some(0));
        assert_eq!(match_menu_item(&items, "", mapper), None);
    }

    #[test]
    fn test_static_box_and_animation_config() {
        let items = [
            MenuItem {
                label: "01 / IP",
                desc: "IP Geolocation & Lookup",
                primary_cmd: "ip",
            },
            MenuItem {
                label: "BACK",
                desc: "Return to main menu",
                primary_cmd: "back",
            },
        ];
        let rendered = format_static_box("COMMANDS", &items, None, 80);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(strip_ansi(lines[0]).trim().starts_with("╔═◆"));
        assert!(strip_ansi(lines[0]).trim().ends_with("◆═╗"));
        assert!(strip_ansi(lines[4]).trim().starts_with("╚═◆"));
        assert!(strip_ansi(lines[4]).trim().ends_with("◆═╝"));
        for line in &lines {
            assert_eq!(strip_ansi(line).trim().chars().count(), BOX_WIDTH);
        }

        let instant = AnimationConfig::instant();
        assert!(!instant.enabled);
        let fast = AnimationConfig {
            border_step_ms: 10,
            title_step_ms: 20,
            row_reveal_ms: 20,
            highlight_step_ms: 10,
            clear_step_ms: 10,
            border_horiz_cells_per_frame: 2,
            border_vert_cells_per_frame: 1,
            enabled: true,
        }
        .scaled(0.5);
        assert_eq!(fast.border_step_ms, 5);
        assert_eq!(fast.row_reveal_ms, 10);

        assert_eq!(selection_indicator(0.0, 1.0), ' ');
        assert_eq!(selection_indicator(0.3, 1.0), '·');
        assert_eq!(selection_indicator(0.65, 1.0), '›');
        assert_eq!(selection_indicator(1.0, 1.0), '▸');
    }
}
