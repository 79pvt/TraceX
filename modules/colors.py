import os
import sys
import shutil

if hasattr(sys.stdout, 'reconfigure'):
    try: sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception: pass
if hasattr(sys.stderr, 'reconfigure'):
    try: sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception: pass
if os.name == 'nt':
    os.system('')

RESET       = "\x1b[0m"
BOLD        = "\x1b[1m"
DIM         = "\x1b[2m"
ITALIC      = "\x1b[3m"
UNDERLINE   = "\x1b[4m"
HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
CLS_LINE    = "\x1b[2K"

def rgb(r, g, b):  return f"\x1b[38;2;{r};{g};{b}m"
def bg(r, g, b):   return f"\x1b[48;2;{r};{g};{b}m"
def mv(row, col):  return f"\x1b[{row};{col}H"

def lerp(c1, c2, t):
    t = max(0.0, min(1.0, t))
    return [
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    ]

def lerp_multi(colors, t):
    t = max(0.0, min(1.0, t))
    if len(colors) == 1:
        return colors[0]
    scaled = t * (len(colors) - 1)
    idx = int(scaled)
    if idx >= len(colors) - 1:
        return list(colors[-1])
    return lerp(colors[idx], colors[idx + 1], scaled - idx)

COLOR_GREY_HOT     = (230, 230, 230)   
COLOR_GREY_MID     = (180, 180, 180)   
COLOR_GREY_DEEP    = (130, 130, 130)   
COLOR_GREY_SOFT    = (160, 160, 160)
COLOR_CHARCOAL     = ( 30,  30,  30)
COLOR_OBSIDIAN     = ( 12,  12,  12)
COLOR_ASH          = ( 55,  55,  55)

GREY_HOT    = rgb(*COLOR_GREY_HOT)
GREY_MID    = rgb(*COLOR_GREY_MID)
GREY_DEEP   = rgb(*COLOR_GREY_DEEP)
GREY_SOFT   = rgb(*COLOR_GREY_SOFT)
CHARCOAL    = rgb(*COLOR_CHARCOAL)
OBSIDIAN    = rgb(*COLOR_OBSIDIAN)
ASH         = rgb(*COLOR_ASH)

ORANGE_HOT  = GREY_HOT
ORANGE_MID  = GREY_MID
ORANGE_DEEP = GREY_DEEP
AMBER       = GREY_MID

WHITE   = rgb(255, 255, 255)
SILVER  = rgb(200, 200, 200)
GRAY    = rgb(140, 140, 140)
MUTED   = rgb( 95,  95,  95)
GREEN   = rgb( 80, 220, 100)
RED     = rgb(240,  80,  80)

BORDER_P      = GREY_HOT
BORDER_T      = GREY_DEEP
ACCENT        = GREY_MID
DEEP_PURPLE   = GREY_DEEP
TEAL          = GREY_HOT
DARK_TEAL     = GREY_DEEP
PURPLE        = GREY_MID
DARK_CHARCOAL = rgb(20, 20, 20)
CYAN          = GREY_HOT

THEME_GRADIENT = [
    (12,  12,  12),   
    (40,  40,  40),   
    (90,  90,  90), 
    (140, 140, 140),  
    (190, 190, 190),  
    (230, 230, 230),  
    (255, 255, 255),  
]

P_GRAD = [GREY_HOT, GREY_MID, SILVER]

def clear_console():
    os.system('cls' if os.name == 'nt' else 'clear')

def clear():
    clear_console()

def get_term_width():
    try:
        cols = shutil.get_terminal_size().columns
        return max(40, cols)
    except:
        return 80