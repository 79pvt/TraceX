use std::io::{self, BufRead, IsTerminal, Write};
use std::time::Duration;

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::queue;
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{Clear, ClearType};

use crate::colors::{
    clear_console, get_term_width, lerp, ASH, BOLD, GREY_HOT, GREY_MID, MUTED, RESET, WHITE,
};
use crate::menu_ui::{
    format_static_box, render_menu_screen, AnimationConfig, MenuItem, MenuState, MenuTransition,
};

pub const WHITE_PURE: &str = WHITE;

pub const BRAILLE_ART: &[&str] = &[
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠟⠛⠛⠋⠉⠉⠉⠉⠉⠛⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠟⠛⠛⢻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⠁           ⢹⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠛⠉  ⣀⡀ ⢸⣿⡿⠋⢀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁ ⠤⣴⣶⣶⣾⣿⣿⣿⣿⠋⢀⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠋ ⣀⣤⣶⣿⣿  ⢸⠏⢀⣴⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣾⣿⣿⣿⣿⣿⡟⠁⣰⣿⡿⠛⡿⠿⠿⣿⣿⣿⣿⣿⡿⠟⠛⢻⣿⣿⣿⣿⣿⡿⠿⣿⣿⣿⣿⣿⠿⠿⣇⣀⣬⣭⣿⣿⣿⣿   ⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠋ ⣴⣿⡟  ⢀⡀ ⣼⣿⡿⠋⠁⣀⡤⠂⢲⣿⣿⣿⠟⠁  ⣼⣿⠟⠉⣀⡤ ⣼⣿⣿⣿⣿⣿⣿⠟  ⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠁⢀⣼⣿⣿⡷⢠⣿⠏⢠⣾⡿⠉⢠⣴⣿⠟ ⣠⣿⣿⠟⠁⣠⣴⣦⣾⡿⠁⠠⢞⣫⣴⣾⢿⣿⣿⣿⣿⡿⠁⣠  ⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠁ ⢾⣿⣿⣿⣧⣿⡏ ⠿⠟⡁ ⠿⠛⢁⡔ ⠛⠛⣡ ⠸⣿⣿⠿⠛⡁ ⠘⠿⠿⠛⢁⣼⣿⣿⠟⠋⢠⣾⣿  ⣿⣿⡿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁ ⣰⣿⣿⣿⣿⣿⣿⣧⣀⣠⣾⣿⣄⣀⣴⣿⣇⢀⣠⣾⣿⣧⡀ ⢀⣠⣾⣿⣄⣀⣀⣤⣾⣿⣿⠟ ⢀⣴⣿⣿⣿  ⠛⢉⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣤⣶⣿⣿⣿⣿⣿⣦⣤⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿",
];

pub const TRACEX_LOGO: &[&str] = &[
    "╔╦╗  ╦═╗  ╔═╗  ╔══  ╔══  ╦ ╦",
    " ║   ╠╦╝  ╠═╣  ║    ╠══  ╚╦╝",
    " ║   ╠╩╗  ║ ║  ║    ║    ╔╩╗",
    " ╩   ╩ ╩  ╩ ╩  ╚══  ╚══  ╩ ╩",
];

pub const UPDATES_LIST: &[&str] = &[
    " Modules            ",
    " · Proxy & net tools",
    " · 20 OSINT modules ",
    " · Interactive menu ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
    "                    ",
];

pub fn shine_braille(line: &str, row_idx: usize, total_rows: usize) -> String {
    let denom = total_rows.saturating_sub(1).max(1) as f64;
    let t = row_idx as f64 / denom;
    let shine = (1.0 - (t - 0.45).abs() * 1.6).clamp(0.25, 1.0);
    let r = (110.0 + 145.0 * shine) as u8;
    let g = (110.0 + 145.0 * shine) as u8;
    let b = (115.0 + 140.0 * shine) as u8;
    format!("\x1b[38;2;{r};{g};{b}m{line}{RESET}")
}

fn center_chars(s: &str, width: usize) -> String {
    let char_len = s.chars().count();
    if char_len >= width {
        return s.chars().take(width).collect();
    }
    let total_pad = width - char_len;
    let left = total_pad / 2;
    let right = total_pad - left;
    format!("{}{}{}", " ".repeat(left), s, " ".repeat(right))
}

pub fn render_loading_screen() -> String {
    let w_t = get_term_width();
    let b = GREY_HOT;
    let w = WHITE_PURE;
    let a = GREY_MID;
    let rst = RESET;

    if w_t >= 115 {
        let box_w = 115usize;
        let pad_box = w_t.saturating_sub(box_w) / 2;
        let p = " ".repeat(pad_box);
        let mut lines = Vec::new();

        lines.push(format!("{p}{b}╔{}╗{rst}", "═".repeat(113)));

        let h1_v = " TraceX  v0.9.9";
        let h1_text = format!(" {w}{BOLD}TraceX{rst}  {a}v0.9.9{rst}");
        let pad_h1 = 113usize.saturating_sub(h1_v.chars().count());
        lines.push(format!("{p}{b}║{rst}{h1_text}{}{b}║{rst}", " ".repeat(pad_h1)));

        let h2_v = " Network & OSINT toolkit";
        let h2_text = format!(" {a}Network & OSINT toolkit{rst}");
        let pad_h2 = 113usize.saturating_sub(h2_v.chars().count());
        lines.push(format!("{p}{b}║{rst}{h2_text}{}{b}║{rst}", " ".repeat(pad_h2)));

        lines.push(format!("{p}{b}╠{}╦{}╣{rst}", "═".repeat(20), "═".repeat(92)));

        for i in 0..15 {
            let up_text = UPDATES_LIST[i];
            let up_fmt = if i == 0 {
                format!("{w}{BOLD}{up_text}{rst}")
            } else if !up_text.trim().is_empty() {
                format!("{a}{up_text}{rst}")
            } else {
                " ".repeat(20)
            };

            let br_raw = BRAILLE_ART[i];
            let br_fmt = shine_braille(br_raw, i, 15);
            lines.push(format!("{p}{b}║{rst}{up_fmt}{b}║{rst}{br_fmt}{b}║{rst}"));
        }

        lines.push(format!("{p}{b}╠{}╩{}╣{rst}", "═".repeat(20), "═".repeat(92)));
        lines.push(format!("{p}{b}║{}║{rst}", " ".repeat(113)));
        lines.push(format!("{p}{b}║  ╔{}╗  ║{rst}", "═".repeat(107)));

        let s_v = " Mode  Interactive          Modules  20 OSINT · 6 Network";
        let s_colored = format!(
            " {a}Mode{rst}  {w}Interactive{rst}          {a}Modules{rst}  {w}20 OSINT · 6 Network{rst}"
        );
        let pad_s = 107usize.saturating_sub(s_v.chars().count());
        lines.push(format!("{p}{b}║  ║{rst}{s_colored}{}{b}║  ║{rst}", " ".repeat(pad_s)));

        lines.push(format!("{p}{b}║  ╚{}╝  ║{rst}", "═".repeat(107)));
        lines.push(format!("{p}{b}║{}║{rst}", " ".repeat(113)));
        lines.push(format!("{p}{b}╚{}╝{rst}", "═".repeat(113)));
        lines.join("\n")
    } else {
        let box_w = w_t.saturating_sub(2).clamp(40, 115);
        let inner_w = box_w - 2;
        let pad_box = w_t.saturating_sub(box_w) / 2;
        let p = " ".repeat(pad_box);
        let mut lines = Vec::new();

        lines.push(format!("{p}{b}╔{}╗{rst}", "═".repeat(inner_w)));

        let h1_v = " TraceX  v0.9.9";
        let h1_text = format!(" {w}{BOLD}TraceX{rst}  {a}v0.9.9{rst}");
        let pad_h1 = inner_w.saturating_sub(h1_v.chars().count());
        lines.push(format!("{p}{b}║{rst}{h1_text}{}{b}║{rst}", " ".repeat(pad_h1)));

        let h2_v = " Network & OSINT toolkit";
        let h2_text = format!(" {a}Network & OSINT toolkit{rst}");
        let pad_h2 = inner_w.saturating_sub(h2_v.chars().count());
        lines.push(format!("{p}{b}║{rst}{h2_text}{}{b}║{rst}", " ".repeat(pad_h2)));

        lines.push(format!("{p}{b}╠{}╣{rst}", "═".repeat(inner_w)));

        for i in 0..15 {
            let raw = BRAILLE_ART[i];
            let raw_chars = raw.chars().count();
            let slice_br: String = if raw_chars > inner_w {
                let start = (raw_chars - inner_w) / 2;
                raw.chars().skip(start).take(inner_w).collect()
            } else {
                center_chars(raw, inner_w)
            };
            lines.push(format!(
                "{p}{b}║{rst}{}{b}║{rst}",
                shine_braille(&slice_br, i, 15)
            ));
        }

        lines.push(format!("{p}{b}╠{}╣{rst}", "═".repeat(inner_w)));

        let st_inner = inner_w.saturating_sub(4).max(20);
        lines.push(format!("{p}{b}║  ╔{}╗  ║{rst}", "═".repeat(st_inner)));

        let s = format!(" {a}Mode{rst} {w}Interactive{rst}   {a}Modules{rst} {w}20 OSINT{rst}");
        let s_v = " Mode Interactive   Modules 20 OSINT";
        let pad_s = st_inner.saturating_sub(s_v.chars().count());
        lines.push(format!("{p}{b}║  ║{rst}{s}{}{b}║  ║{rst}", " ".repeat(pad_s)));

        lines.push(format!("{p}{b}║  ╚{}╝  ║{rst}", "═".repeat(st_inner)));
        lines.push(format!("{p}{b}╚{}╝{rst}", "═".repeat(inner_w)));
        lines.join("\n")
    }
}

pub fn boot_sequence() -> bool {
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let w_t = get_term_width();
    let prompt_v = "Press Enter to continue";
    let pad_prompt = " ".repeat(w_t.saturating_sub(prompt_v.len()) / 2);
    let prompt_str = format!("{GREY_MID}Press {WHITE_PURE}Enter{GREY_MID} to continue{RESET} ");

    if !interactive {
        clear_console();
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{}\n", render_loading_screen());
        let _ = write!(out, "{pad_prompt}{prompt_str}");
        let _ = out.flush();
    } else {
        let screen = render_loading_screen();
        let screen_lines: Vec<&str> = screen.lines().collect();
        let mut out = io::stdout().lock();
        let _ = queue!(
            out,
            Hide,
            Clear(ClearType::All),
            Clear(ClearType::Purge),
            MoveTo(0, 0)
        );
        let _ = out.flush();

        // Sweep reveal across the boot frame in 2-line increments for a scanline entrance.
        for (idx, line) in screen_lines.iter().enumerate() {
            let _ = queue!(out, Print(line), Print("\r\n"));
            if idx % 2 == 1 || idx + 1 == screen_lines.len() {
                let _ = out.flush();
                std::thread::sleep(Duration::from_millis(16));
            }
        }
        let _ = queue!(
            out,
            Print("\r\n"),
            Print(&pad_prompt),
            Print(&prompt_str),
            Show
        );
        let _ = out.flush();
    }

    let mut buf = String::new();
    match io::stdin().lock().read_line(&mut buf) {
        Ok(0) | Err(_) => false,
        Ok(_) => true,
    }
}

pub fn render_ascii_header() -> String {
    let w = get_term_width();
    let mut out = Vec::new();

    let tag = "Network & OSINT toolkit";
    let pad_tag = w.saturating_sub(tag.len()) / 2;
    out.push(format!(
        "{}{GREY_MID}{tag}{RESET}\n",
        " ".repeat(pad_tag)
    ));

    let logo_w = 33usize;
    let pad_logo = w.saturating_sub(logo_w) / 2;
    let pad_str = " ".repeat(pad_logo);

    let ramp: [[u8; 3]; 4] = [
        [255, 255, 255],
        [230, 230, 230],
        [195, 195, 195],
        [155, 155, 155],
    ];
    for (idx, line) in TRACEX_LOGO.iter().enumerate() {
        let c = ramp[idx];
        out.push(format!(
            "{pad_str}\x1b[38;2;{};{};{}m{BOLD}{line}{RESET}",
            c[0], c[1], c[2]
        ));
    }

    let sub = "Select or type a command";
    let pad_sub = w.saturating_sub(sub.len()) / 2;
    out.push(format!("\n{}{MUTED}{sub}{RESET}\n", " ".repeat(pad_sub)));

    out.join("\n")
}

pub fn animate_ascii_header(out: &mut impl Write, term_w: usize, step_ms: u64) {
    let tag = "Network & OSINT toolkit";
    let pad_tag = term_w.saturating_sub(tag.len()) / 2;
    let logo_w = 33usize;
    let pad_logo = term_w.saturating_sub(logo_w) / 2;
    let sub = "Select or type a command";
    let pad_sub = term_w.saturating_sub(sub.len()) / 2;

    let ramp: [[u8; 3]; 4] = [
        [255, 255, 255],
        [230, 230, 230],
        [195, 195, 195],
        [155, 155, 155],
    ];

    // Reserve header lines cleanly at (0, 0).
    let _ = queue!(
        out,
        Hide,
        Clear(ClearType::All),
        Clear(ClearType::Purge),
        MoveTo(0, 0)
    );

    for step in 1..=4 {
        let t = step as f64 / 4.0;
        let tag_rgb = lerp([30, 30, 30], [180, 180, 180], t);
        let _ = queue!(
            out,
            MoveTo(pad_tag as u16, 0),
            SetForegroundColor(Color::Rgb {
                r: tag_rgb[0],
                g: tag_rgb[1],
                b: tag_rgb[2]
            }),
            Print(tag)
        );
        for (idx, line) in TRACEX_LOGO.iter().enumerate() {
            // Stagger each logo row slightly for a top-down sheen entrance.
            let local_t = ((t * 1.4) - (idx as f64 * 0.14)).clamp(0.0, 1.0);
            let c = lerp([28, 28, 28], ramp[idx], local_t);
            let _ = queue!(
                out,
                MoveTo(pad_logo as u16, 2 + idx as u16),
                SetForegroundColor(Color::Rgb {
                    r: c[0],
                    g: c[1],
                    b: c[2]
                }),
                SetAttribute(Attribute::Bold),
                Print(line),
                SetAttribute(Attribute::Reset)
            );
        }
        let sub_rgb = lerp([24, 24, 24], [95, 95, 95], t);
        let _ = queue!(
            out,
            MoveTo(pad_sub as u16, 7),
            SetForegroundColor(Color::Rgb {
                r: sub_rgb[0],
                g: sub_rgb[1],
                b: sub_rgb[2]
            }),
            Print(sub),
            ResetColor
        );
        let _ = out.flush();
        if step_ms > 0 {
            std::thread::sleep(Duration::from_millis(step_ms));
        }
    }

    let _ = queue!(out, MoveTo(0, 9));
    let _ = out.flush();
}

pub const MAIN_MENU_ITEMS: &[MenuItem] = &[
    MenuItem {
        label: "COMMANDS",
        desc: "Show Commands",
        primary_cmd: "cls",
    },
    MenuItem {
        label: "01 / IP",
        desc: "IP Geolocation & Lookup",
        primary_cmd: "ip",
    },
    MenuItem {
        label: "02 / TOKEN",
        desc: "Discord Token Checker",
        primary_cmd: "token",
    },
    MenuItem {
        label: "03 / SCAN",
        desc: "Web Port & Host Scanner",
        primary_cmd: "scan",
    },
    MenuItem {
        label: "04 / MCIP",
        desc: "Minecraft Server Lookup",
        primary_cmd: "mcip",
    },
    MenuItem {
        label: "05 / SCRAPE",
        desc: "Proxy Scraper",
        primary_cmd: "scrape",
    },
    MenuItem {
        label: "06 / CHECK",
        desc: "Proxy Checker",
        primary_cmd: "check",
    },
    MenuItem {
        label: "07 / OSINT",
        desc: "OSINT Intelligence Module",
        primary_cmd: "osint",
    },
    MenuItem {
        label: "CLS",
        desc: "Clear screen / menu",
        primary_cmd: "cls",
    },
    MenuItem {
        label: "EXIT",
        desc: "Disconnect",
        primary_cmd: "exit",
    },
];

pub fn main_menu_footer() -> String {
    format!(" {MUTED}↑/↓ navigate{RESET}  {ASH}·{RESET}  {MUTED}enter run{RESET}  {ASH}·{RESET}  {MUTED}cls refresh{RESET}  {ASH}·{RESET}  {MUTED}exit quit{RESET}")
}

#[allow(dead_code)]
pub fn render_commands_box() -> String {
    format!(
        "{}\n",
        format_static_box("COMMANDS", MAIN_MENU_ITEMS, None, get_term_width())
    )
}

pub fn print_banner_animated(
    state: &mut MenuState,
    transition: MenuTransition,
    cfg: &AnimationConfig,
) {
    let footer = main_menu_footer();
    render_menu_screen(
        "COMMANDS",
        MAIN_MENU_ITEMS,
        Some(&footer),
        state,
        transition,
        cfg,
    );
}

#[allow(dead_code)]
pub fn print_banner(_tokens_count: usize, _active_proxies: usize) {
    let mut state = MenuState::default();
    let cfg = AnimationConfig::instant();
    print_banner_animated(&mut state, MenuTransition::Full, &cfg);
}
