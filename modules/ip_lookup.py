import sys
import json
import time
import threading
import requests
from datetime import datetime

from modules.colors import (
    RESET, BOLD, DIM, HIDE_CURSOR, SHOW_CURSOR, lerp, lerp_multi, rgb,
    ORANGE_HOT, ORANGE_MID, ORANGE_DEEP, CHARCOAL, ASH, AMBER,
    WHITE, GRAY, MUTED, GREEN, RED, BORDER_P, BORDER_T,
    THEME_GRADIENT, get_term_width
)

SPINNER = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

def animated_lookup(ip_target):
    url = f"http://ip-api.com/json/{ip_target}?fields=66846719"
    result = [None]
    error  = [None]

    def fetch():
        try:
            r = requests.get(url, timeout=10)
            result[0] = r.json()
        except Exception as e:
            error[0] = str(e)

    t = threading.Thread(target=fetch, daemon=True)
    t.start()

    spin_idx = 0
    sys.stdout.write(HIDE_CURSOR)
    while t.is_alive():
        sp = SPINNER[spin_idx % len(SPINNER)]
        t_v = (spin_idx % 20) / 19.0
        r_c, g_c, b_c = lerp([255, 120, 20], [245, 158, 11], t_v)
        sys.stdout.write(
            f"\r  {BORDER_P}│{RESET}  {rgb(r_c,g_c,b_c)}{sp}{RESET} "
            f"{MUTED}Querying ip-api.com ...{RESET}  "
        )
        sys.stdout.flush()
        time.sleep(0.06)
        spin_idx += 1

    t.join()
    sys.stdout.write(SHOW_CURSOR)
    sys.stdout.write(f"\r{' ' * 60}\r")
    sys.stdout.flush()
    return result[0], error[0]

def run_ip_lookup():
    sys.stdout.write(f"\n  {BORDER_P}┌───[ {WHITE}{BOLD}IP GEOLOCATION & THREAT INTEL{RESET}{BORDER_P} ]{'─'*40}┐{RESET}\n")
    ip_in = input(
        f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter IP Address{RESET} {MUTED}(blank = your IP){RESET} {ORANGE_MID}❯{RESET} "
    ).strip()
    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")

    data, err = animated_lookup(ip_in)

    if err or not data or data.get("status") == "fail":
        msg = err or data.get("message","Unknown error") if data else "No response"
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] Lookup Failed: {msg}{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fields = [
        ("🌐  IP Address",      data.get("query","N/A")),
        ("📍  Country",         f"{data.get('country','N/A')} ({data.get('countryCode','')})"),
        ("🗺️   Region",           data.get("regionName","N/A")),
        ("🏙️   City",             data.get("city","N/A")),
        ("📮  ZIP",              data.get("zip","N/A")),
        ("📡  ISP",              data.get("isp","N/A")),
        ("🏢  Organisation",     data.get("org","N/A")),
        ("⚡  ASN",              data.get("as","N/A")),
        ("🕐  Timezone",         data.get("timezone","N/A")),
        ("📌  Lat / Lon",        f"{data.get('lat','N/A')} / {data.get('lon','N/A')}"),
        ("🔒  Proxy / VPN",      "YES" if data.get("proxy") else "NO"),
        ("🌀  Hosting / DC",     "YES" if data.get("hosting") else "NO"),
        ("📱  Mobile",           "YES" if data.get("mobile") else "NO"),
        ("🗓️   Timestamp",        ts),
    ]

    for label, val in fields:
        sys.stdout.write(
            f"  {BORDER_P}│{RESET}  {ORANGE_HOT}{label:<22}{RESET} : {WHITE}{BOLD}{val}{RESET}\n"
        )

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ASH}✦ TraceX IP Engine  │  {ts}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")

if __name__ == "__main__":
    run_ip_lookup()
