import os
import sys
import time
import json
import requests
import concurrent.futures
from datetime import datetime, timezone

from modules.colors import (
    RESET, BOLD, DIM, HIDE_CURSOR, SHOW_CURSOR, lerp, rgb,
    ORANGE_HOT, ORANGE_MID, ORANGE_DEEP, CHARCOAL, ASH, AMBER,
    WHITE, GRAY, MUTED, GREEN, RED, BORDER_P, BORDER_T,
    THEME_GRADIENT, lerp_multi, get_term_width
)

DISCORD_API   = "https://discord.com/api/v10/users/@me"
TOKENS_FILE   = "./tokens.txt"
OUTPUT_DIR    = "output"
OUT_VALID     = os.path.join(OUTPUT_DIR, "valid_tokens.txt")
OUT_INVALID   = os.path.join(OUTPUT_DIR, "invalid_tokens.txt")
MAX_WORKERS   = 20
SPINNER       = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

def check_token(token):
    token = token.strip()
    try:
        r = requests.get(
            DISCORD_API,
            headers={"Authorization": token, "Content-Type": "application/json"},
            timeout=8
        )
        if r.status_code == 200:
            data = r.json()
            created_ts = None
            try:
                uid    = int(data.get("id", 0))
                epoch  = ((uid >> 22) + 1420070400000) // 1000
                created_ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d")
            except Exception:
                pass
            return {
                "valid":     True,
                "token":     token,
                "username":  data.get("username","?") + "#" + data.get("discriminator","0"),
                "id":        data.get("id","?"),
                "email":     data.get("email","N/A"),
                "verified":  data.get("verified", False),
                "phone":     data.get("phone") or "N/A",
                "mfa":       data.get("mfa_enabled", False),
                "nitro":     data.get("premium_type", 0),
                "locale":    data.get("locale","N/A"),
                "created":   created_ts or "N/A",
                "status":    r.status_code,
            }
        return {"valid": False, "token": token, "status": r.status_code}
    except Exception as e:
        return {"valid": False, "token": token, "status": "ERR", "error": str(e)}

def run_discord_checker():
    sys.stdout.write(f"\n  {BORDER_P}┌───[ {WHITE}{BOLD}DISCORD TOKEN CHECKER{RESET}{BORDER_P} ]{'─'*49}┐{RESET}\n")

    if not os.path.exists(TOKENS_FILE):
        sys.stdout.write(
            f"  {BORDER_P}│{RESET}  {RED}[!] '{TOKENS_FILE}' not found.{RESET} "
            f"{MUTED}Create it and put one token per line.{RESET}\n"
        )
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    with open(TOKENS_FILE, "r", encoding="utf-8") as f:
        tokens = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]

    if not tokens:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {AMBER}[!] '{TOKENS_FILE}' is empty.{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Loaded {WHITE}{BOLD}{len(tokens)}{RESET}{ORANGE_HOT} tokens.{RESET}"
        f" {MUTED}Checking with {MAX_WORKERS} workers...{RESET}\n"
    )
    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}"
        f"{'#':<5}{'USERNAME':<28}{'STATUS':<10}{'NITRO':<8}MFA{RESET}\n"
    )
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ASH}{'─'*65}{RESET}\n")

    valid_results   = []
    invalid_results = []
    completed       = 0
    spin_idx        = 0

    sys.stdout.write(HIDE_CURSOR)
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_map = {executor.submit(check_token, tk): tk for tk in tokens}
        for future in concurrent.futures.as_completed(future_map):
            res = future.result()
            completed += 1

            if res["valid"]:
                valid_results.append(res)
                nitro_map = {0: "None", 1: "Classic", 2: "Nitro", 3: "Basic"}
                nitro_lbl = nitro_map.get(res.get("nitro", 0), "?")
                mfa_lbl   = f"{GREEN}YES{RESET}" if res.get("mfa") else f"{AMBER}NO{RESET}"
                sys.stdout.write(
                    f"  {BORDER_P}│{RESET}  "
                    f"{GREEN}{BOLD}{completed:<5}{RESET}"
                    f"{WHITE}{res['username']:<28}{RESET}"
                    f"{GREEN}VALID     {RESET}"
                    f"{AMBER}{nitro_lbl:<8}{RESET}"
                    f"{mfa_lbl}\n"
                )
            else:
                invalid_results.append(res)
                sp = SPINNER[spin_idx % len(SPINNER)]
                spin_idx += 1
                t_v = (completed / max(1, len(tokens)))
                r_c, g_c, b_c = lerp([255, 120, 20], [245, 158, 11], t_v)
                sys.stdout.write(
                    f"\r  {BORDER_P}│{RESET}  {rgb(r_c,g_c,b_c)}{sp}{RESET} "
                    f"{MUTED}Checking... ({completed}/{len(tokens)}) "
                    f"Valid: {GREEN}{len(valid_results)}{RESET}{MUTED}  "
                    f"Invalid: {RED}{len(invalid_results)}{RESET}  "
                )
                sys.stdout.flush()

    sys.stdout.write(SHOW_CURSOR)
    sys.stdout.write(f"\n  {BORDER_P}├{'─'*71}┤{RESET}\n")

    
    with open(OUT_VALID, "w", encoding="utf-8") as f:
        for r in valid_results:
            f.write(
                f"[{r.get('username','?')}] | ID: {r.get('id','?')} | "
                f"Email: {r.get('email','N/A')} | Phone: {r.get('phone','N/A')} | "
                f"Nitro: {r.get('nitro',0)} | MFA: {r.get('mfa',False)} | "
                f"Created: {r.get('created','?')} | Token: {r['token']}\n"
            )
    with open(OUT_INVALID, "w", encoding="utf-8") as f:
        for r in invalid_results:
            f.write(f"{r['token']} | HTTP {r.get('status','?')}\n")

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {WHITE}{BOLD}SCAN COMPLETE{RESET} — "
        f"{GREEN}{len(valid_results)} valid{RESET} / {RED}{len(invalid_results)} invalid{RESET}\n"
    )
    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {ORANGE_HOT}✦ Results saved: output/valid_tokens.txt & output/invalid_tokens.txt{RESET}\n"
    )
    sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")

if __name__ == "__main__":
    run_discord_checker()
