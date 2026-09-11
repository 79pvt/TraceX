import os
import sys
import socket
import urllib.parse
import concurrent.futures
import time
from datetime import datetime

from modules.colors import (
    RESET, BOLD, DIM, HIDE_CURSOR, SHOW_CURSOR, lerp, rgb,
    ORANGE_HOT, ORANGE_MID, ORANGE_DEEP, CHARCOAL, ASH, AMBER,
    WHITE, GRAY, MUTED, GREEN, RED, BORDER_P,
    get_term_width
)

COMMON_PORTS = {
    21:    "FTP",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    80:    "HTTP",
    110:   "POP3",
    143:   "IMAP",
    443:   "HTTPS",
    465:   "SMTPS",
    587:   "SMTP Submit",
    993:   "IMAPS",
    995:   "POP3S",
    1433:  "MSSQL",
    1521:  "Oracle DB",
    2082:  "cPanel HTTP",
    2083:  "cPanel HTTPS",
    3306:  "MySQL",
    3389:  "RDP",
    5432:  "PostgreSQL",
    5900:  "VNC",
    6379:  "Redis",
    8080:  "HTTP-Alt",
    8443:  "HTTPS-Alt",
    25565: "Minecraft",
}

def clean_url_to_domain(url_str):
    url_str = url_str.strip()
    if not url_str.startswith(("http://", "https://")):
        url_str = "http://" + url_str
    parsed = urllib.parse.urlparse(url_str)
    host = parsed.netloc or parsed.path
    if ":" in host and not host.startswith("["):
        host = host.split(":")[0]
    return host

def grab_banner(ip, port, timeout=1.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        if port in (80, 8080):
            s.sendall(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n")
        else:
            s.sendall(b"\r\n")
        data = s.recv(256)
        s.close()
        banner_str = data.decode("utf-8", errors="ignore").strip()
        banner_str = banner_str.split("\n")[0].strip()
        return banner_str[:40] if banner_str else "—"
    except Exception:
        return "—"

def check_port(ip, port, timeout=1.2):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        res = s.connect_ex((ip, port))
        s.close()
        if res == 0:
            srv    = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(ip, port)
            return port, srv, banner
    except Exception:
        pass
    return None

def run_web_scanner():
    sys.stdout.write(f"\n  {BORDER_P}┌───[ {WHITE}{BOLD}WEBSITE IP & PORT SCANNER{RESET}{BORDER_P} ]{'─'*45}┐{RESET}\n")
    target_in = input(
        f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Target URL or Domain{RESET} {ORANGE_MID}❯{RESET} "
    ).strip()

    if not target_in:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] Target cannot be empty.{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    domain = clean_url_to_domain(target_in)

    try:
        ip = socket.gethostbyname(domain)
    except Exception as e:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] DNS Resolution failed for '{domain}': {e}{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Target Host{RESET}  : {WHITE}{BOLD}{domain}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Resolved IP{RESET}   : {WHITE}{BOLD}{ip}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}Scanning {len(COMMON_PORTS)} ports with banner grabbing...{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}{'PORT':<8}{'SERVICE':<18}{'STATUS':<10}BANNER{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ASH}{'─'*65}{RESET}\n")

    open_ports = []
    t0 = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
        futures = {executor.submit(check_port, ip, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                port, srv, banner = res
                open_ports.append(res)
                sys.stdout.write(
                    f"  {BORDER_P}│{RESET}  "
                    f"{ORANGE_HOT}{BOLD}{port:<8}{RESET}"
                    f"{WHITE}{srv:<18}{RESET}"
                    f"{GREEN}OPEN      {RESET}"
                    f"{ASH}{banner}{RESET}\n"
                )

    elapsed = time.time() - t0

    if not open_ports:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}No open ports found.{RESET}\n")

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(
        f"  {BORDER_P}│{RESET}  {WHITE}{BOLD}SCAN COMPLETE{RESET}"
        f" — {GREEN}{len(open_ports)} open port(s){RESET} found"
        f" in {ORANGE_HOT}{elapsed:.2f}s{RESET}\n"
    )
    sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")

if __name__ == "__main__":
    run_web_scanner()
