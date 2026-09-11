import os

PROXY_FILE       = "proxies.txt"
ALIVE_PROXY_FILE = "proxies_alive.txt"

def load_proxies(filepath=PROXY_FILE):
    if not os.path.exists(filepath):
        return []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except Exception:
        return []

def get_proxy_count():
    return len(load_proxies())

def get_proxy_dict(proxy_str):
    if not proxy_str:
        return None
    proxy_str = proxy_str.strip()
    if proxy_str.startswith(("socks5://", "socks4://", "http://")):
        return {"http": proxy_str, "https": proxy_str}
    return {
        "http":  f"socks5://{proxy_str}",
        "https": f"socks5://{proxy_str}",
    }
