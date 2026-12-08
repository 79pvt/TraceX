# TRACEX

Keyboard-driven Rust terminal toolkit pairing high-concurrency proxy utilities with 20 API-key-free OSINT modules.

```text
                       ╔╦╗  ╦═╗  ╔═╗  ╔══  ╔══  ╦ ╦
                        ║   ╠╦╝  ╠═╣  ║    ╠══  ╚╦╝
                        ║   ╠╩╗  ║ ║  ║    ║    ╔╩╗
                        ╩   ╩ ╩  ╩ ╩  ╚══  ╚══  ╩ ╩

           ╔═◆════════════════════════════════════════════════════◆═╗
           ║─────────────────────── COMMANDS ───────────────────────║
           ║ COMMANDS       Show Commands                           ║
           ║ 01 / IP        IP Geolocation & Lookup                 ║
           ║ 02 / TOKEN     Discord Token Checker                   ║
           ║ 03 / SCAN      Web Port & Host Scanner                 ║
           ║ 04 / MCIP      Minecraft Server Lookup                 ║
           ║ 05 / SCRAPE    Proxy Scraper                           ║
           ║ 06 / CHECK     Proxy Checker                           ║
           ║ 07 / OSINT     OSINT Intelligence Module               ║
           ║ CLS            Clear screen / menu                     ║
           ║ EXIT           Disconnect                              ║
           ╚═◆════════════════════════════════════════════════════◆═╝
```

Built on `tokio` and `rustls` (`v0.9.9`). Navigate with arrow keys, numbered shortcuts, or command names (`TRACEX_ANIM_SPEED=fast|off` adjusts menu transitions).

## Quick start

Requires Rust (`rustc` and `cargo`).

```bash
cargo run --release
cargo test
```

## Main commands

| Command | Aliases | Function |
| :--- | :--- | :--- |
| `01 / IP` | `1`, `ip` | IP geolocation and network metadata (`ip-api.com`) |
| `02 / TOKEN` | `2`, `token` | Concurrent Discord token check (`tokens.txt` to `output/`) |
| `03 / SCAN` | `3`, `scan` | Concurrent 25-port TCP scanner and banner grabber |
| `04 / MCIP` | `4`, `mcip` | Minecraft `_minecraft._tcp` SRV lookup and SLP server ping |
| `05 / SCRAPE` | `5`, `scrape` | 249-source concurrent proxy scraper (`proxies/`) |
| `06 / CHECK` | `6`, `check` | 650-worker TCP reachability and SOCKS4/SOCKS5/HTTP/HTTPS classifier |
| `07 / OSINT` | `7`, `osint` | Opens the 20-module OSINT submenu |
| `CLS` | `00`, `0` | Redraws the main menu |
| `EXIT` | `666`, `quit`, `q` | Ends the session |

## OSINT submenu

Entered via `07` or `OSINT`. Inside the submenu, `DEPS` audits 43 optional CLI tools in `PATH`, `CLS` redraws, and `BACK` returns to the main menu. Missing external tools never block built-in Rust modules.

| Command | Module | Built-in Rust capability |
| :--- | :--- | :--- |
| `01 / USER` | Username intelligence | Concurrent public profile checks across 22 platforms |
| `02 / EMAIL` | Email intelligence | Syntax validation, MX/SPF/DMARC DNS, and public Gravatar check |
| `03 / DOMAIN` | Domain intelligence | RDAP registration, DNS summary, `crt.sh` CT logs, and Wayback sample |
| `04 / IP` | IP intelligence | RDAP, Team Cymru ASN, PTR, approximate GeoIP, and traceroute |
| `05 / DNS` | DNS records lookup | `hickory-resolver` A/AAAA/MX/NS/TXT/CNAME/SOA/PTR/DNSSEC/SPF/DMARC/DKIM |
| `06 / WHOIS` | WHOIS / RDAP lookup | TCP-43 WHOIS with IANA referral chasing and RDAP JSON |
| `07 / SUB` | Subdomain discovery | Passive `crt.sh`, HackerTarget, and AnubisDB with DNS verification |
| `08 / PHONE` | Phone intelligence | Offline E.164 and ITU-T calling-code and numbering-plan parser |
| `09 / META` | Metadata extractor | Offline SHA-256, magic signatures, EXIF, and PDF metadata |
| `10 / IMAGE` | Image analysis | Dimensions, EXIF/GPS decimal coordinates, entropy, LSB ratio, and EOF trailing-byte check |
| `11 / WEB` | Website intelligence | HTTP and security headers, tech fingerprinting, `robots.txt`, and `sitemap.xml` |
| `12 / SSL` | SSL certificate intelligence | `tokio-rustls` + `x509-parser` handshake inspection and `crt.sh` history |
| `13 / WAYBACK` | Website archive search | Wayback Machine CDX and Common Crawl public index queries |
| `14 / GITHUB` | GitHub intelligence | Public GitHub API user/repo lookup and redacted local repo scan |
| `15 / SECRET` | Secret detection | Offline regex secret and suspicious-file scanner with redaction |
| `16 / COMPANY` | Company intelligence | Corporate DNS, SEC EDGAR public tickers, and OpenCorporates search |
| `17 / CRAWL` | Website crawler | Depth- and rate-limited async BFS crawler respecting `robots.txt` |
| `18 / NETWORK` | Network diagnostics | Authorization-gated TCP/banner probe, RTT, and ping |
| `19 / FORENSICS` | Digital forensics | Read-only SHA-256 hashing, embedded signature carving, and ASCII IOC extraction |
| `20 / REPORT` | OSINT report generator | Exports redacted session findings and tool availability to JSON, TXT, and HTML |

## Project layout

```text
src/
├── main.rs                 Entrypoint and main command loop
├── banner.rs               Boot screen, ASCII wordmark, and main menu definition
├── colors.rs               Terminal palette, progress bars, and console helpers
├── menu_ui.rs              Animated menu renderer and keyboard input handler
├── commands/osint.rs       OSINT submenu and router
├── core/                   Config, safe command runner, results/redaction, validators
├── osint/                  20 native OSINT modules and report generator
└── ip_lookup.rs / discord_checker.rs / web_scanner.rs / mc_lookup.rs / proxy_*.rs
```

## Outputs

| Path | Created by | Contents |
| :--- | :--- | :--- |
| `proxies/` | `05 / SCRAPE` | `proxies.txt`, `proxies_<HHMMSS>.txt` |
| `Alive_Proxies_<timestamp>/` | `06 / CHECK` | `http.txt`, `https.txt`, `socks4.txt`, `socks5.txt`, `all.txt` (plus `proxies_alive.txt`) |
| `output/` | `02 / TOKEN`, `01 / USER` | `valid_tokens.txt`, `invalid_tokens.txt`, `osint_user_*.txt` |
| `output/osint_reports/` | `20 / REPORT` | `osint_report_<target>_<ts>.{json,txt,html}` |

## Responsible use

Use TRACEX only against systems, domains, accounts, and files you own or have explicit authorization to assess.

## License

Licensed under the MIT License. See [LICENSE](LICENSE).
