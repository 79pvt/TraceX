import os
import sys
import socket
import time
import concurrent.futures
import random
from datetime import datetime

try:
    import socks
    HAS_PYSOCKS = True
except ImportError:
    HAS_PYSOCKS = False

from modules.colors import (
    RESET, BOLD, HIDE_CURSOR, SHOW_CURSOR, lerp, rgb,
    CHARCOAL, TEAL, WHITE, MUTED, AMBER, GREEN, RED, BORDER_P,
)

CANDIDATE_INPUTS = ["proxies.txt", "proxies"]
THREADS          = 650
TIMEOUT          = 2.3
MAX_TO_CHECK     = 70000
SPINNER          = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

def find_existing(candidates):
    for name in candidates:
        if os.path.isfile(name):
            return name
    return None

def check_tcp(proxy_str):
    try:
        proxy_str = proxy_str.strip()
        if "@" in proxy_str:
            addr = proxy_str.split("@", 1)[1]
            ip, port_str = addr.rsplit(":", 1)
        else:
            ip, port_str = proxy_str.rsplit(":", 1)
        port = int(port_str)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        result = s.connect_ex((ip, port))
        s.close()
        return proxy_str if result == 0 else None
    except:
        return None

def detect_protocol(proxy_str):
    """Returns (proxy, protocol)"""
    try:
        if "@" in proxy_str:
            auth, addr = proxy_str.split("@", 1)
            user, password = auth.split(":", 1)
            ip, port_str = addr.rsplit(":", 1)
        else:
            user = password = None
            ip, port_str = proxy_str.rsplit(":", 1)
        port = int(port_str)

        if HAS_PYSOCKS:
            
            try:
                s = socks.socksocket()
                s.set_proxy(socks.SOCKS5, ip, port, username=user, password=password)
                s.settimeout(1.8)
                s.connect(("1.1.1.1", 80))
                s.close()
                return proxy_str, "socks5"
            except:
                pass

        
            try:
                s = socks.socksocket()
                s.set_proxy(socks.SOCKS4, ip, port)
                s.settimeout(1.8)
                s.connect(("1.1.1.1", 80))
                s.close()
                return proxy_str, "socks4"
            except:
                pass

        
        return proxy_str, "http"
    except:
        return proxy_str, "http"

def run_proxy_checker():
    sys.stdout.write(f"\n  {BORDER_P}┌───[ {WHITE}{BOLD}PROXY CHECKER — SPEED + SEPARATOR{RESET}{BORDER_P} ]{'─'*32}┐{RESET}\n")

    INPUT_FILE = find_existing(CANDIDATE_INPUTS)
    if not INPUT_FILE:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] No proxy file found{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    with open(INPUT_FILE, "r", encoding="utf-8", errors="ignore") as f:
        raw = [l.strip() for l in f if l.strip() and ":" in l]

    proxies = list(dict.fromkeys(raw))
    total_unique = len(proxies)

    if total_unique > MAX_TO_CHECK:
        half = MAX_TO_CHECK // 2
        keep = proxies[:half]
        rest = proxies[half:]
        random.shuffle(rest)
        proxies = keep + rest[:MAX_TO_CHECK - half]

    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {TEAL}Unique: {WHITE}{BOLD}{total_unique:,}{RESET}{TEAL} → Checking: {WHITE}{BOLD}{len(proxies):,}{RESET}{TEAL} | Threads: {THREADS}{RESET}\n"
    )
    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")

    
    sys.stdout.write(HIDE_CURSOR)
    alive = []
    completed = 0
    spin_idx = 0
    t0 = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = [executor.submit(check_tcp, p) for p in proxies]
        for future in concurrent.futures.as_completed(futures):
            completed += 1
            res = future.result()
            if res:
                alive.append(res)

            if completed % 12 == 0 or completed == len(proxies):
                sp = SPINNER[spin_idx % len(SPINNER)]
                spin_idx += 1
                pct = int(completed / len(proxies) * 100)
                bar_w = 26
                filled = int(completed / len(proxies) * bar_w)
                bar = "".join(
                    f"{rgb(*lerp([168,85,247],[45,212,191], b/max(1,bar_w)))}█{RESET}"
                    for b in range(filled)
                ) + f"{CHARCOAL}{'░'*(bar_w-filled)}{RESET}"
                sys.stdout.write(
                    f"\r  {BORDER_P}│{RESET}  {TEAL}{sp}{RESET} [{bar}] {WHITE}{BOLD}{pct:>3}%{RESET} "
                    f"{GREEN}Alive: {len(alive):<5}{RESET} {MUTED}{completed}/{len(proxies)}{RESET}  "
                )
                sys.stdout.flush()

    sys.stdout.write(SHOW_CURSOR)
    sys.stdout.write(f"\n  {BORDER_P}├{'─'*71}┤{RESET}\n")

    if not alive:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] Zero alive proxies.{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    sys.stdout.write(f"  {BORDER_P}│{RESET}  {TEAL}Detecting protocols on {len(alive)} alive proxies...{RESET}\n")
    sys.stdout.write(HIDE_CURSOR)

    http_list, https_list, socks4_list, socks5_list = [], [], [], []
    completed = 0
    spin_idx = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = [executor.submit(detect_protocol, p) for p in alive]
        for future in concurrent.futures.as_completed(futures):
            completed += 1
            proxy, proto = future.result()

            if proto == "socks5":
                socks5_list.append(proxy)
            elif proto == "socks4":
                socks4_list.append(proxy)
            else:
                try:
                    port = int(proxy.rsplit(":", 1)[1])
                    if port in (443, 8443, 9443, 10443):
                        https_list.append(proxy)
                    else:
                        http_list.append(proxy)
                except:
                    http_list.append(proxy)

            if completed % 10 == 0 or completed == len(alive):
                sp = SPINNER[spin_idx % len(SPINNER)]
                spin_idx += 1
                pct = int(completed / len(alive) * 100)
                bar_w = 26
                filled = int(completed / len(alive) * bar_w)
                bar = "".join(
                    f"{rgb(*lerp([168,85,247],[45,212,191], b/max(1,bar_w)))}█{RESET}"
                    for b in range(filled)
                ) + f"{CHARCOAL}{'░'*(bar_w-filled)}{RESET}"
                sys.stdout.write(
                    f"\r  {BORDER_P}│{RESET}  {TEAL}{sp}{RESET} [{bar}] {WHITE}{BOLD}{pct:>3}%{RESET} "
                    f"{MUTED}Classified: {completed}/{len(alive)}{RESET}  "
                )
                sys.stdout.flush()

    sys.stdout.write(SHOW_CURSOR)
    sys.stdout.write(f"\n  {BORDER_P}├{'─'*71}┤{RESET}\n")

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    folder = f"Alive_Proxies_{timestamp}"
    os.makedirs(folder, exist_ok=True)

    def save(name, data):
        with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
            f.write("\n".join(data) + ("\n" if data else ""))
        return len(data)

    c_http   = save("http.txt",   http_list)
    c_https  = save("https.txt",  https_list)
    c_socks4 = save("socks4.txt", socks4_list)
    c_socks5 = save("socks5.txt", socks5_list)
    c_all    = save("all.txt",    alive)

    for name in ["proxies_alive.txt", "proxies_alive"]:
        try:
            with open(name, "w", encoding="utf-8") as f:
                f.write("\n".join(alive) + "\n")
        except:
            pass

    elapsed = time.time() - t0
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {GREEN}✔ DONE in {elapsed:.1f}s{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {TEAL}Folder: {WHITE}{BOLD}{folder}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}http.txt    → {c_http}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}https.txt   → {c_https}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}socks4.txt  → {c_socks4}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}socks5.txt  → {c_socks5}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}all.txt     → {c_all}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")

if __name__ == "__main__":
    run_proxy_checker()