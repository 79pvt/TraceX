# ⚡ TRACEX

**TRACEX** is a Python-based terminal toolkit made for people who want several useful networking utilities in one place.

The project is especially focused on **large-scale proxy collection and fast proxy checking**, but that's not all it does. It also includes IP geolocation, Minecraft server lookup, web/host scanning, and a simple command-based terminal interface.

The idea is pretty straightforward: **keep the tools together, keep the interface clean, and make the network-heavy parts fast.**

---

## 🔥 Features

* 🚀 Large-scale proxy scraping
* ⚡ Fast concurrent proxy checking
* 🌐 HTTP / HTTPS / SOCKS4 / SOCKS5 support
* 🔄 Duplicate proxy removal
* 📁 Automatic proxy result organization
* 🌍 IP geolocation & network information
* 🔎 Web host & common-port scanning
* 🎮 Minecraft server lookup
* 📡 DNS/SRV resolution for Minecraft servers
* 🖥️ Clean terminal-based interface
* ⌨️ Number-based and command-based controls
* 📊 Live progress/output while operations are running

---

# 🧰 Commands

Everything is accessible from the main TRACEX menu.

```text
╔══════════════════════════════════════════════════════════════╗
║                         TRACEX                               ║
╠══════════════════════════════════════════════════════════════╣
║  COMMANDS       Show Commands                               ║
║  01 / IP        IP Geolocation & Lookup                     ║
║  02 / TOKEN     Discord Token Checker                       ║
║  03 / SCAN      Web Port & Host Scanner                     ║
║  04 / MCIP      Minecraft Server Lookup                     ║
║  05 / SCRAPE    Proxy Scraper                               ║
║  06 / CHECK     Proxy Checker                               ║
╚══════════════════════════════════════════════════════════════╝
```

You can use the numbered options or their command names.

For example:

```text
01
IP

03
SCAN

04
MCIP

05
SCRAPE

06
CHECK
```

---

# 🚀 01 / IP — IP Geolocation & Lookup

The IP module uses an external IP intelligence service to retrieve information about an IP address.

You can enter a specific IP, or leave the input blank to use the default lookup behavior.

### Information shown

* IP Address
* Country
* Country Code
* Region
* City
* ZIP / Postal Code
* ISP
* Organization
* ASN
* Timezone
* Latitude / Longitude
* Proxy / VPN detection
* Hosting / Data Center detection
* Mobile network detection
* Lookup timestamp

The result is displayed directly in the terminal with a small loading animation while the lookup is running.

---

# 🔐 02 / TOKEN — Discord Token Checker

TRACEX includes a Discord token-checking module.

The module reads entries from the local `tokens.txt` file and performs the configured account-status check.

Results are separated into valid and invalid categories and written to the `output` directory.

> **Note:** Only use this functionality with credentials/tokens you are authorized to test. Never use or distribute someone else's credentials.

---

# 🔎 03 / SCAN — Web Port & Host Scanner

The web scanner takes a domain or URL, resolves the hostname, and checks a collection of commonly used TCP ports.

It uses concurrent connections so the scan doesn't have to wait for every port to finish sequentially.

### Ports currently included

|  Port | Service      |
| ----: | ------------ |
|    21 | FTP          |
|    22 | SSH          |
|    23 | Telnet       |
|    25 | SMTP         |
|    53 | DNS          |
|    80 | HTTP         |
|   110 | POP3         |
|   143 | IMAP         |
|   443 | HTTPS        |
|   465 | SMTPS        |
|   587 | SMTP Submit  |
|   993 | IMAPS        |
|   995 | POP3S        |
|  1433 | MSSQL        |
|  1521 | Oracle DB    |
|  2082 | cPanel HTTP  |
|  2083 | cPanel HTTPS |
|  3306 | MySQL        |
|  3389 | RDP          |
|  5432 | PostgreSQL   |
|  5900 | VNC          |
|  6379 | Redis        |
|  8080 | HTTP-Alt     |
|  8443 | HTTPS-Alt    |
| 25565 | Minecraft    |

### Scanner features

* URL/domain input
* Hostname resolution
* IP resolution
* Concurrent port checking
* Open-port detection
* Service identification
* Basic banner grabbing
* Scan timing
* Final open-port count

The scanner currently checks **25 commonly used ports**.

Only scan hosts you own or are explicitly authorized to test.

---

# 🎮 04 / MCIP — Minecraft Server Lookup

The Minecraft module queries a Minecraft server and displays the information available from its status response.

### What it can show

* Server domain
* Resolved IP
* Server port
* Minecraft version
* Protocol version
* Players online
* Maximum player capacity
* Ping latency
* Server MOTD
* Favicon availability
* Player sample when provided

### SRV support

TRACEX also handles Minecraft SRV records.

If a server uses a custom domain with an `_minecraft._tcp` SRV record, the tool attempts to resolve it before connecting.

So instead of manually figuring out the backend port, TRACEX can resolve the configured Minecraft service automatically.

---

# 🌐 05 / SCRAPE — Proxy Scraper

This is one of the main features of TRACEX.

The scraper pulls proxies from a large collection of public proxy sources and combines everything into one list.

The current build contains **249 configured proxy sources**.

### Supported proxy types

```text
HTTP
HTTPS
SOCKS4
SOCKS5
```

The sources include different public lists and APIs, so the amount of proxies available can vary from run to run.

### Large-scale collection

With enough sources responding and enough proxies available, TRACEX can collect **around 200K proxies** in a run.

The exact number isn't fixed — it depends on:

* Source availability
* Source response size
* Network conditions
* Duplicate entries
* Changes to public proxy lists

### Automatic deduplication

All collected proxies are stored in a Python set while scraping.

That means duplicate entries from different sources are automatically removed before the final list is written.

### Live source progress

While scraping, TRACEX shows the progress for each source:

```text
[001/249] source.example ... ✔  1234 found
[002/249] source.example ... ✔   847 found
[003/249] source.example ... ✗ Failed
```

So you can see which sources responded successfully and which ones didn't.

### Output

Scraped proxies are saved under:

```text
proxies/
├── proxies.txt
└── proxies_HHMMSS.txt
```

`proxies.txt` is updated with the latest scraped list, while the timestamped file keeps a copy of that run.

---

# ⚡ 06 / CHECK — Proxy Checker

The proxy checker is built specifically for handling **large proxy lists quickly**.

Instead of checking proxies one at a time, it uses concurrent workers to test multiple connections at once.

### Current checker configuration

```text
Workers : 650
Timeout : 2.3 seconds
Limit   : 70,000 proxies per run
```

The checker first performs a TCP-level check and then attempts protocol detection for supported proxy types.

### Supported protocols

```text
HTTP
HTTPS
SOCKS4
SOCKS5
```

It can also handle proxy entries containing authentication information where supported by the checker.

### Input

The checker looks for the local proxy list, including:

```text
proxies.txt
proxies
```

The scraper's output can therefore be passed directly into the checking workflow.

### Output

Working proxies are organized into protocol-specific files:

```text
Alive_Proxies/
├── http.txt
├── https.txt
├── socks4.txt
├── socks5.txt
└── all.txt
```

A working-proxy list is also maintained as:

```text
proxies_alive.txt
```

---

# ⚡ Why the Proxy System is Fast

The proxy workflow is designed around concurrency.

Instead of doing:

```text
Proxy 1 → wait
Proxy 2 → wait
Proxy 3 → wait
Proxy 4 → wait
```

the checker can work on many connections at the same time.

The general workflow is:

```text
       PUBLIC SOURCES
             │
             ▼
      ┌──────────────┐
      │    SCRAPER   │
      └──────┬───────┘
             │
             ▼
       RAW PROXIES
             │
             ▼
       DEDUPLICATION
             │
             ▼
      ┌──────────────┐
      │    CHECKER   │
      │  650 workers │
      └──────┬───────┘
             │
             ▼
       PROTOCOL CHECK
             │
       ┌─────┼─────┐
       ▼     ▼     ▼
     HTTP  SOCKS4 SOCKS5
       │     │     │
       └─────┼─────┘
             ▼
          EXPORT
```

That's the main reason TRACEX is able to work with large proxy lists much more efficiently than a basic sequential checker.

---

# 📁 Project Structure

```text
TRACEX FREE VERSION/
│
├── main.py
├── requirements.txt
├── tokens.txt
│
└── modules/
    ├── __init__.py
    ├── banner.py
    ├── colors.py
    ├── discord_checker.py
    ├── ip_lookup.py
    ├── mc_lookup.py
    ├── proxy_checker.py
    ├── proxy_manager.py
    ├── proxy_scraper.py
    └── web_scanner.py
```

### Main files

| File                 | Purpose                             |
| -------------------- | ----------------------------------- |
| `main.py`            | Main application and command menu   |
| `banner.py`          | Startup screen and terminal UI      |
| `colors.py`          | Terminal colors and display helpers |
| `ip_lookup.py`       | IP geolocation/lookup               |
| `discord_checker.py` | Token checking module               |
| `web_scanner.py`     | Host and port scanning              |
| `mc_lookup.py`       | Minecraft server lookup             |
| `proxy_scraper.py`   | Multi-source proxy collection       |
| `proxy_checker.py`   | Concurrent proxy checking           |
| `proxy_manager.py`   | Proxy loading and management        |

---

# 💾 Output Files

Depending on which module you use, TRACEX creates or updates files such as:

```text
proxies/
├── proxies.txt
└── proxies_HHMMSS.txt
```

and:

```text
Alive_Proxies/
├── http.txt
├── https.txt
├── socks4.txt
├── socks5.txt
└── all.txt
```

The token module uses:

```text
output/
├── valid_tokens.txt
└── invalid_tokens.txt
```

Keep sensitive local files out of public repositories.

---

# 📦 Requirements

TRACEX currently requires:

* Python 3.x
* `requests`

Install the dependency with:

```bash
pip install -r requirements.txt
```

The included `requirements.txt` currently contains:

```text
requests
```

---

# ▶️ Installation

Clone or download the project and open the project directory:

```bash
cd "TRACEX FREE VERSION"
```

Install the dependency:

```bash
pip install -r requirements.txt
```

Then start the program:

```bash
python main.py
```

---

# 🖥️ Terminal Interface

TRACEX is designed to run directly in the terminal.

The UI includes:

* Startup animation
* ASCII/Braille-style branding
* Live progress indicators
* Colored status messages
* Success/error indicators
* Operation timers
* Clean result tables
* Interactive command prompt

You can also refresh the main interface using:

```text
00
0
```

and exit with:

```text
666
exit
quit
q
```

---

# 📊 Quick Overview

| Module   | What it does                         |
| -------- | ------------------------------------ |
| `IP`     | IP geolocation & network information |
| `TOKEN`  | Discord token status checking        |
| `SCAN`   | Web host & common-port scanner       |
| `MCIP`   | Minecraft server information         |
| `SCRAPE` | Large-scale proxy collection         |
| `CHECK`  | Fast concurrent proxy checking       |

---

# ⭐ Highlights

### 249 Sources

The scraper currently has **249 configured public proxy sources**.

### ~200K Proxy Collection

With sufficient source availability, a single scrape can reach **around 200,000 proxy entries** before deduplication.

### 650 Concurrent Checker Workers

The checker is configured for **650 concurrent workers**, making it suitable for large proxy lists.

### Multiple Proxy Protocols

HTTP, HTTPS, SOCKS4 and SOCKS5 are supported throughout the proxy workflow.

### Automatic Organization

Scraped and working proxies are automatically written into organized files instead of leaving everything in one huge list.

### All-in-One CLI

IP lookup, scanning, Minecraft lookup, proxy scraping and proxy checking are all available from the same terminal interface.

---

# ⚠️ Responsible Use

TRACEX is intended for legitimate networking, research, administration, debugging, and authorized security testing.

Only scan systems and services that you own or have explicit permission to test.

Public proxy lists can contain unreliable, unsafe, or short-lived proxies. Don't assume that a proxy is trustworthy simply because it responds successfully.

Never use credentials or tokens that you do not own or have authorization to test.

---

# 📜 License

Use TRACEX responsibly and in accordance with applicable laws, service terms, and the permissions you have for the systems or data you're working with.

---

<p align="center">
  <b>TRACEX</b><br>
  Fast. Simple. Built for the terminal.
</p>
