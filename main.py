import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

if hasattr(sys.stdout, 'reconfigure'):
    try: sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception: pass
if hasattr(sys.stderr, 'reconfigure'):
    try: sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception: pass
if os.name == 'nt':
    os.system('')

sys.stdout.write("\x1b]2;TraceX\x1b\\")
sys.stdout.flush()

from modules.colors import (
    RESET, BOLD, DIM, SHOW_CURSOR,
    CHARCOAL, WHITE, MUTED, GREEN, RED,
    clear_console, get_term_width
)
from modules.banner import print_banner, boot_sequence
from modules.proxy_manager import get_proxy_count

from modules.ip_lookup       import run_ip_lookup
from modules.discord_checker import run_discord_checker
from modules.web_scanner     import run_web_scanner
from modules.mc_lookup       import run_mc_lookup
from modules.proxy_scraper   import run_proxy_scraper
from modules.proxy_checker   import run_proxy_checker

GREY_HOT  = "\033[38;2;230;230;230m"
GREY_MID  = "\033[38;2;180;180;180m"
GREY_SOFT = "\033[38;2;160;160;160m"
WHITE_P   = "\033[38;2;255;255;255m"

def get_tokens_count():
    if not os.path.exists("tokens.txt"):
        return 0
    try:
        with open("tokens.txt", "r", encoding="utf-8") as f:
            return len([l for l in f if l.strip() and not l.strip().startswith("#")])
    except Exception:
        return 0

CMD_MAP = {
    "00": "cls",    "0": "cls",
    "01": "ip",     "1": "ip",
    "02": "token",  "2": "token",
    "03": "scan",   "3": "scan",
    "04": "mcip",   "4": "mcip",
    "05": "scrape", "5": "scrape",
    "06": "check",  "6": "check",
    "666": "exit",
}

def draw_divider():
    w = max(20, min(get_term_width() - 4, 71))
    sys.stdout.write(f"  {CHARCOAL}{'─' * w}{RESET}\n\n")

def main():
    boot_sequence()
    clear_console()
    print_banner(
        tokens_count=get_tokens_count(),
        active_proxies=get_proxy_count()
    )

    while True:
        try:
            prompt = f"  {GREY_HOT}Choice{RESET} {GREY_MID}❯{RESET} "
            raw = input(prompt).strip()

            if not raw:
                continue

            parts      = raw.split()
            cmd_raw    = parts[0].lower()
            target_cmd = CMD_MAP.get(cmd_raw, cmd_raw)

            if target_cmd in ("cls", "refresh", "clear"):
                print_banner(
                    tokens_count=get_tokens_count(),
                    active_proxies=get_proxy_count()
                )
                continue

            elif target_cmd in ("ip", "iplookup"):
                run_ip_lookup()

            elif target_cmd in ("token", "tokens", "discord"):
                run_discord_checker()

            elif target_cmd in ("scan", "portscan", "web"):
                run_web_scanner()

            elif target_cmd in ("mcip", "mc", "mclookup"):
                run_mc_lookup()

            elif target_cmd in ("scrape", "proxyscrape"):
                run_proxy_scraper()

            elif target_cmd in ("check", "checkproxy", "proxycheck"):
                run_proxy_checker()

            elif target_cmd in ("exit", "quit", "q"):
                sys.stdout.write(f"\n  {GREY_HOT} Goodbye ~ TraceX session ended. !{RESET}\n\n")
                sys.exit(0)

            else:
                sys.stdout.write(
                    f"  {GREY_MID}[?] Unknown command '{cmd_raw}'.{RESET} "
                    f"{MUTED}Type '00' to refresh the menu.{RESET}\n"
                )

            draw_divider()

        except (KeyboardInterrupt, EOFError):
            sys.stdout.write(SHOW_CURSOR)
            sys.stdout.write(f"\n\n  {GREY_HOT} Session interrupted Bye ! {RESET}\n\n")
            break
        except Exception as e:
            sys.stdout.write(SHOW_CURSOR)
            sys.stdout.write(f"\n  {RED}[!] Unhandled error: {e}{RESET}\n")
            draw_divider()

if __name__ == "__main__":
    main()