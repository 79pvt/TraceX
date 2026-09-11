import sys
import time
from datetime import datetime

from modules.colors import (
    RESET, BOLD, DIM, HIDE_CURSOR, SHOW_CURSOR, mv, lerp_multi, rgb,
    CHARCOAL, OBSIDIAN, ASH, WHITE, GRAY, SILVER, MUTED, GREEN, RED,
    clear_console, get_term_width
)

GREY_HOT   = "\033[38;2;230;230;230m"  
GREY_MID   = "\033[38;2;180;180;180m"
GREY_DEEP  = "\033[38;2;130;130;130m"
GREY_SOFT  = "\033[38;2;160;160;160m"
WHITE_PURE = "\033[38;2;255;255;255m"

BRAILLE_ART = [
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
    "⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿"
]

TRACEX_LOGO = [
    "╔╦╗  ╦═╗  ╔═╗  ╔══  ╔══  ╦ ╦",
    " ║   ╠╦╝  ╠═╣  ║    ╠══  ╚╦╝",
    " ║   ╠╩╗  ║ ║  ║    ║    ╔╩╗",
    " ╩   ╩ ╩  ╩ ╩  ╚══  ╚══  ╩ ╩"
]

UPDATES_LIST = [
    "      Updates:      ",
    " ~UI Refresh        ",
    " ~Made By ϻᴀχ .     ",
    " ~Stable Builds     ",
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
    "                    "
]

def shine_braille(line, row_idx, total_rows=15):
    """Apply a vertical grey → white shine gradient on each braille line"""
    t = row_idx / max(1, total_rows - 1)

    shine = 1.0 - abs(t - 0.45) * 1.6
    shine = max(0.25, min(1.0, shine))

    r = int(110 + 145 * shine)
    g = int(110 + 145 * shine)
    b = int(115 + 140 * shine)

    return f"\033[38;2;{r};{g};{b}m{line}{RESET}"

def render_loading_screen(tokens_count=0, active_proxies=0):
    w_t = get_term_width()
    b = GREY_HOT
    w = WHITE_PURE
    a = GREY_MID
    ash = ASH
    rst = RESET
    g = GREEN

    if w_t >= 115:
        box_w = 115
        pad_box = max(0, (w_t - box_w) // 2)
        p = " " * pad_box

        lines = []
        lines.append(f"{p}{b}╔{'═' * 113}╗{rst}")
        
        h1_text = f" Welcome to {w}{BOLD}TraceX{rst}{b} | Version: {a}XV.9.9{rst}"
        pad_h1 = 113 - 36
        lines.append(f"{p}{b}║{rst}{h1_text}{' ' * pad_h1}{b}║{rst}")

        h2_text = f" Type {a}\"help\"{rst} for commands."
        pad_h2 = 113 - 26
        lines.append(f"{p}{b}║{rst}{h2_text}{' ' * pad_h2}{b}║{rst}")

        lines.append(f"{p}{b}╠{'═' * 20}╦{'═' * 92}╣{rst}")

        for i in range(15):
            up_text = UPDATES_LIST[i]
            if i == 0:
                up_fmt = f"{w}{BOLD}{up_text}{rst}"
            elif up_text.strip():
                up_fmt = f"{a}{up_text}{rst}"
            else:
                up_fmt = f"{' ' * 20}"

            br_raw = BRAILLE_ART[i]
            br_fmt = shine_braille(br_raw, i)          

            lines.append(f"{p}{b}║{rst}{up_fmt}{b}║{rst}{br_fmt}{b}║{rst}")

        lines.append(f"{p}{b}╠{'═' * 20}╩{'═' * 92}╣{rst}")
        lines.append(f"{p}{b}║{' ' * 113}║{rst}")

        lines.append(f"{p}{b}║  ╔{'═' * 107}╗  ║{rst}")
        
        s_colored = f" {w}Role     >{rst} {w}[Admin]{rst}           {w}System     >{rst} {w}[Activated]{rst}"
        pad_s = 53
        lines.append(f"{p}{b}║  ║{rst}{s_colored}{' ' * pad_s}{b}║  ║{rst}")

        lines.append(f"{p}{b}║  ╚{'═' * 107}╝  ║{rst}")
        lines.append(f"{p}{b}║{' ' * 113}║{rst}")
        lines.append(f"{p}{b}╚{'═' * 113}╝{rst}")
        return "\n".join(lines)

    else:
        box_w = max(40, min(w_t - 2, 115))
        inner_w = box_w - 2
        pad_box = max(0, (w_t - box_w) // 2)
        p = " " * pad_box

        lines = []
        lines.append(f"{p}{b}╔{'═' * inner_w}╗{rst}")
        
        h1_v = " Welcome to TraceX | Version: XV.9.9"
        h1_text = f" Welcome to {w}{BOLD}TraceX{rst}{b} | Version: {a}XV.9.9{rst}"
        lines.append(f"{p}{b}║{rst}{h1_text}{' ' * max(0, inner_w - len(h1_v))}{b}║{rst}")

        h2_v = " Type \"help\" for commands."
        h2_text = f" Type {a}\"help\"{rst} for commands."
        lines.append(f"{p}{b}║{rst}{h2_text}{' ' * max(0, inner_w - len(h2_v))}{b}║{rst}")

        lines.append(f"{p}{b}╠{'═' * inner_w}╣{rst}")

        for i in range(15):
            raw = BRAILLE_ART[i]
            if len(raw) > inner_w:
                start = (len(raw) - inner_w) // 2
                slice_br = raw[start:start + inner_w]
            else:
                slice_br = raw.center(inner_w)
            lines.append(f"{p}{b}║{rst}{shine_braille(slice_br, i)}{b}║{rst}")

        lines.append(f"{p}{b}╠{'═' * inner_w}╣{rst}")

        st_inner = max(20, inner_w - 4)
        lines.append(f"{p}{b}║  ╔{'═' * st_inner}╗  ║{rst}")
        
        s = f" {w}Role>{rst}{w}[Admin]{rst}   {w}System>{rst}{g}[Activated]{rst}"
        s_v = " Role>[Admin]   System>[Activated]"
        lines.append(f"{p}{b}║  ║{rst}{s}{' ' * max(0, st_inner - len(s_v))}{b}║  ║{rst}")

        lines.append(f"{p}{b}║  ╚{'═' * st_inner}╝  ║{rst}")
        lines.append(f"{p}{b}╚{'═' * inner_w}╝{rst}")
        return "\n".join(lines)

def boot_sequence():
    clear_console()
    sys.stdout.write(render_loading_screen() + "\n\n")
    sys.stdout.flush()
    try:
        w_t = get_term_width()
        prompt_str = f"{GREY_HOT}▶{RESET} {WHITE_PURE}Press {GREY_MID}[ENTER]{RESET}{WHITE_PURE} to start session...{RESET} "
        pad_prompt = max(0, (w_t - 36) // 2)
        sys.stdout.write(f"{' ' * pad_prompt}{prompt_str}")
        sys.stdout.flush()
        input()
    except (KeyboardInterrupt, EOFError):
        sys.exit(0)

def render_ascii_header():
    w = get_term_width()
    out = []
    
    tag = "Working Late ?!"
    pad_tag = max(0, (w - len(tag)) // 2)
    out.append(f"{' ' * pad_tag}{GREY_HOT} {WHITE_PURE}{BOLD}Working Late ?!{RESET}{GREY_HOT} {RESET}\n")

    logo_w = 33
    pad_logo = max(0, (w - logo_w) // 2)
    pad_str = " " * pad_logo

    for line in TRACEX_LOGO:
        out.append(f"{pad_str}{GREY_HOT}{BOLD}{line}{RESET}")

    sub = "type a command below"
    pad_sub = max(0, (w - len(sub)) // 2)
    out.append(f"\n{' ' * pad_sub}{MUTED}{sub}{RESET}\n")

    return "\n".join(out)

def render_commands_box():
    w = get_term_width()
    b = GREY_HOT
    a = GREY_MID
    wh = WHITE_PURE
    m = MUTED
    rst = RESET

    box_w = 58
    pad_box = max(0, (w - box_w) // 2)
    pad = " " * pad_box

    items = [
        ("COMMANDS", "Show Commands"),
        ("01 / IP", "IP Geolocation & Lookup"),
        ("02 / TOKEN", "Discord Token Checker"),
        ("03 / SCAN", "Web Port & Host Scanner"),
        ("04 / MCIP", "Minecraft Server Lookup"),
        ("05 / SCRAPE", "Proxy Scraper"),
        ("06 / CHECK", "Proxy Checker"),
        ("CLS", "Clear screen / menu"),
        ("EXIT", "Disconnect"),
    ]

    lines = []
    lines.append(f"{pad}{b}╔═◆{'═' * 52}◆═╗{rst}")
    lines.append(f"{pad}{b}║{rst}{ASH}─────────────────────── {wh}{BOLD}COMMANDS{rst}{ASH} ───────────────────────{rst}{b}║{rst}")

    for cmd, desc in items:
        cmd_fmt = cmd.ljust(14)
        desc_fmt = desc.ljust(38)
        lines.append(f"{pad}{b}║ {a}{BOLD}{cmd_fmt}{rst} {SILVER}{desc_fmt}{rst} {b}║{rst}")

    lines.append(f"{pad}{b}╚═◆{'═' * 52}◆═╗{rst}\n")

    return "\n".join(lines)

def print_banner(tokens_count=0, active_proxies=0):
    clear_console()
    sys.stdout.write(render_ascii_header() + "\n")
    sys.stdout.write(render_commands_box())
    sys.stdout.flush()