import os
import sys
import json
import socket
import struct
import time
import re
import requests
from datetime import datetime

from modules.colors import (
    RESET, BOLD, DIM, HIDE_CURSOR, SHOW_CURSOR, lerp, rgb,
    ORANGE_HOT, ORANGE_MID, ORANGE_DEEP, CHARCOAL, ASH, AMBER,
    WHITE, GRAY, MUTED, GREEN, RED, BORDER_P,
    get_term_width
)

def resolve_mc_srv(domain):
    srv_name = f"_minecraft._tcp.{domain}"
    try:
        r = requests.get(
            f"https://cloudflare-dns.com/dns-query?name={srv_name}&type=SRV",
            headers={"Accept": "application/dns-json"},
            timeout=5
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("Answer"):
                srv_data = data["Answer"][0]["data"]
                parts = srv_data.split()
                if len(parts) >= 4:
                    return parts[3].rstrip("."), int(parts[2])
    except Exception:
        pass
    return domain, 25565

def pack_varint(val):
    total = b""
    while True:
        tobytes = val & 0x7F
        val >>= 7
        if val != 0:
            tobytes |= 0x80
        total += struct.pack("B", tobytes)
        if val == 0:
            break
    return total

def unpack_varint(sock):
    total, shift = 0, 0
    while True:
        data = sock.recv(1)
        if not data:
            return 0
        b = struct.unpack("B", data)[0]
        total |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return total

def clean_motd(motd_obj):
    if isinstance(motd_obj, str):
        motd_str = motd_obj
    elif isinstance(motd_obj, dict):
        text  = motd_obj.get("text", "")
        extra = motd_obj.get("extra", [])
        motd_str = text + "".join(e.get("text","") if isinstance(e,dict) else str(e) for e in extra)
    elif isinstance(motd_obj, list):
        motd_str = "".join(e.get("text","") if isinstance(e,dict) else str(e) for e in motd_obj)
    else:
        motd_str = str(motd_obj)
    return re.sub(r"§[0-9a-fk-or]", "", motd_str).strip()

def query_mc_status(host, port=25565, timeout=7.0):
    try:
        target_ip = socket.gethostbyname(host)
    except Exception as e:
        return {"success": False, "error": f"Cannot resolve '{host}': {e}"}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.connect((target_ip, port))
        latency = (time.time() - t0) * 1000
        host_bytes  = host.encode("utf-8")
        packet_data = (
            pack_varint(0x00) +
            pack_varint(47) +
            pack_varint(len(host_bytes)) + host_bytes +
            struct.pack(">H", port) +
            pack_varint(1)
        )
        s.sendall(pack_varint(len(packet_data)) + packet_data)
        s.sendall(pack_varint(1) + b"\x00")
        _length   = unpack_varint(s)
        packet_id = unpack_varint(s)
        if packet_id != 0x00:
            s.close()
            return {"success": False, "error": "Unexpected packet ID"}
        json_len   = unpack_varint(s)
        data_bytes = b""
        while len(data_bytes) < json_len:
            chunk = s.recv(min(4096, json_len - len(data_bytes)))
            if not chunk:
                break
            data_bytes += chunk
        s.close()
        return {"success": True, "ip": target_ip, "port": port, "latency": latency,
                "json": json.loads(data_bytes.decode("utf-8"))}
    except Exception as e:
        s.close()
        return {"success": False, "error": str(e)}

def run_mc_lookup():
    sys.stdout.write(f"\n  {BORDER_P}┌───[ {WHITE}{BOLD}MINECRAFT SERVER IP LOOKUP{RESET}{BORDER_P} ]{'─'*44}┐{RESET}\n")
    server_in = input(
        f"  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter MC Server Address{RESET} {MUTED}(e.g. play.hypixel.net){RESET} {ORANGE_MID}❯{RESET} "
    ).strip()

    if not server_in:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] Server address cannot be empty.{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    if ":" in server_in and not server_in.startswith("["):
        parts  = server_in.split(":")
        domain = parts[0]
        port   = int(parts[1]) if parts[1].isdigit() else 25565
    else:
        domain = server_in
        domain, port = resolve_mc_srv(domain)

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {MUTED}Resolving SRV record & pinging SLP protocol...{RESET}\n")

    res = query_mc_status(domain, port)
    if not res["success"]:
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {RED}[!] Ping Failed: {res['error']}{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")
        return

    data    = res["json"]
    ip_addr = res["ip"]
    lat_ms  = res["latency"]
    version = data.get("version", {})
    players = data.get("players", {})
    motd    = clean_motd(data.get("description", ""))
    sample  = players.get("sample", [])
    ts      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    fields = [
        ("🎮  Server Domain",    server_in),
        ("🌐  Resolved IP:Port", f"{ip_addr}:{res['port']}"),
        ("📦  MC Version",       f"{version.get('name','N/A')} (Protocol {version.get('protocol','N/A')})"),
        ("👥  Players Online",   f"{players.get('online',0):,} / {players.get('max',0):,}"),
        ("⚡  Ping Latency",     f"{lat_ms:.1f} ms"),
        ("📝  Server MOTD",      motd if motd else "N/A"),
        ("🖼️   Favicon",          "Yes" if data.get("favicon") else "No"),
    ]

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    for label, val in fields:
        sys.stdout.write(
            f"  {BORDER_P}│{RESET}  {ORANGE_HOT}{label:<22}{RESET} : {WHITE}{BOLD}{val}{RESET}\n"
        )

    if sample:
        sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
        sys.stdout.write(f"  {BORDER_P}│{RESET}  {ORANGE_MID}{BOLD}Player Sample ({len(sample)} shown):{RESET}\n")
        for p in sample[:8]:
            sys.stdout.write(
                f"  {BORDER_P}│{RESET}    {ASH}›{RESET} {WHITE}{p.get('name','Unknown'):<22}{RESET}"
                f" {MUTED}[{p.get('id','N/A')}]{RESET}\n"
            )

    sys.stdout.write(f"  {BORDER_P}├{'─'*71}┤{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}│{RESET}  {ASH}Developed By ϻᴀχ .  │  {ts}{RESET}\n")
    sys.stdout.write(f"  {BORDER_P}└{'─'*71}┘{RESET}\n\n")

if __name__ == "__main__":
    run_mc_lookup()
