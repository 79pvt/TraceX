use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Local;
use crossterm::cursor::{Hide, MoveUp};
use crossterm::queue;
use crossterm::style::{Color, Print, ResetColor, SetForegroundColor};
use crossterm::terminal::{Clear, ClearType};
use futures::stream::{self, StreamExt};

use crate::colors::{
    build_progress_bar, format_commas, pad_box_line, truncate_ellipsis, CursorShowGuard, ASH,
    BOLD, BORDER_P, COLOR_ASH, GREEN, GREY_HOT, GREY_MID, MUTED, NEON_GREEN, PANEL_INNER, RED,
    RESET, SPINNER, WHITE,
};

pub const SOURCES: &[&str] = &[
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks4&timeout=10000&country=all",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all",
    "https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=http&timeout=10000&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=socks4&timeout=10000&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=socks5&timeout=10000&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks4&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=ipport&format=text",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=all&proxy_format=ipport&format=text",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks4.txt",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/proxy.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks4.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/master/proxy_files/http_proxies.txt",
    "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/master/proxy_files/socks4_proxies.txt",
    "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/master/proxy_files/socks5_proxies.txt",
    "https://raw.githubusercontent.com/r00tee/Proxy-List/main/Https.txt",
    "https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks4.txt",
    "https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks5.txt",
    "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/http.txt",
    "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/https.txt",
    "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/socks4.txt",
    "https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/main/socks5.txt",
    "https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/http.txt",
    "https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/http.txt",
    "https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/Ian-Lusule/Proxies/main/proxies/all_proxies.txt",
    "https://raw.githubusercontent.com/naravid19/checked-proxies/main/http.txt",
    "https://raw.githubusercontent.com/naravid19/checked-proxies/main/socks4.txt",
    "https://raw.githubusercontent.com/naravid19/checked-proxies/main/socks5.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_all.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/socks4_all.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/socks5_all.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/all_proxies.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/main/https.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/gproxynet/free-proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/https.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks4.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/http.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/socks4.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/checked_proxies/socks5.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/http.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/socks4.txt",
    "https://raw.githubusercontent.com/dinoz0rg/proxy-list/main/scraped_proxies/socks5.txt",
    "https://raw.githubusercontent.com/adasd223/mass-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/adasd223/mass-proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/adasd223/mass-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/stormsia/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/stormsia/proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/stormsia/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/stormsia/proxy-list/main/working_proxies.txt",
    "https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/https.txt",
    "https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/SoliSpirit/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/zevtyardt/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/zevtyardt/proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/zevtyardt/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/zevtyardt/proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks4/data.txt",
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
    "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/http.txt",
    "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/https.txt",
    "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/socks4.txt",
    "https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/socks5.txt",
    "https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-http.txt",
    "https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-socks4.txt",
    "https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-socks5.txt",
    "https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-all.txt",
    "https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/scraped-proxies.txt",
    "https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/http.txt",
    "https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks4.txt",
    "https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks5.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt",
    "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks4_proxies.txt",
    "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks5_proxies.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks4.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt",
    "https://raw.githubusercontent.com/ObcbO/getproxy/master/file/http.txt",
    "https://raw.githubusercontent.com/ObcbO/getproxy/master/file/https.txt",
    "https://raw.githubusercontent.com/ObcbO/getproxy/master/file/socks4.txt",
    "https://raw.githubusercontent.com/ObcbO/getproxy/master/file/socks5.txt",
    "https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/http.txt",
    "https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/socks4.txt",
    "https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/socks5.txt",
    "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks4.txt",
    "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks5.txt",
    "https://raw.githubusercontent.com/dpangestuw/Free-PROXY/main/socks5_proxies.txt",
    "https://raw.githubusercontent.com/ebrasha/abdal-proxy-hub/main/socks5-proxy-list-by-EbraSha.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/all.txt",
    "https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/http.txt",
    "https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/https.txt",
    "https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/socks4.txt",
    "https://raw.githubusercontent.com/Mohammedcha/ProxRipper/main/socks5.txt",
    "https://openproxylist.xyz/http.txt",
    "https://openproxylist.xyz/https.txt",
    "https://openproxylist.xyz/socks4.txt",
    "https://openproxylist.xyz/socks5.txt",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks4/data.txt",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    "https://cdn.jsdelivr.net/gh/ProxyScrape/free-proxy-list@main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/MrMarble/proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/noarche/proxylist-socks5-sock4-exported-updates/main/socks5-online.txt",
    "https://raw.githubusercontent.com/noarche/proxylist-socks5-sock4-exported-updates/main/socks4-online.txt",
    "https://raw.githubusercontent.com/noarche/proxylist-socks5-sock4-exported-updates/main/http-online.txt",
    "https://raw.githubusercontent.com/noarche/proxylist-socks5-sock4-exported-updates/main/mixed-online.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/protocol/http/http.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/protocol/socks4/socks4.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/protocol/socks5/socks5.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/socks4/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/socks5/data.txt",
    "https://raw.githubusercontent.com/AlphaBei254/free-proxies/master/files/http.json",
    "https://raw.githubusercontent.com/AlphaBei254/free-proxies/master/files/socks4.json",
    "https://raw.githubusercontent.com/AlphaBei254/free-proxies/master/files/socks5.json",
    "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/https.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks4.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/all.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/live.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/elite.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/anonymous.txt",
    "https://raw.githubusercontent.com/hproxy-com/free-proxy-list/main/fast.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_nossl.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_elite.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_anonymous.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_transparent.txt",
    "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl_elite.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/top-http.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/top-https.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/top-socks5.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/high-anon.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/anonymous.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/stable.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/fast-only.txt",
    "https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/main/proxies/top-trusted.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/protocol/https/https.txt",
    "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/anonymity/elite/elite.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/protocols/https/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/fast/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/stable/data.txt",
    "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/proxies/elite/data.txt",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "https://www.proxy-list.download/api/v1/get?type=https",
    "https://www.proxy-list.download/api/v1/get?type=socks4",
    "https://www.proxy-list.download/api/v1/get?type=socks5",
    "https://api.openproxylist.xyz/http.txt",
    "https://api.openproxylist.xyz/socks4.txt",
    "https://api.openproxylist.xyz/socks5.txt",
    "https://www.proxyscan.io/download?type=http",
    "https://www.proxyscan.io/download?type=https",
    "https://www.proxyscan.io/download?type=socks4",
    "https://www.proxyscan.io/download?type=socks5",
    "https://raw.githubusercontent.com/UserR3X/proxy-list/main/online/http.txt",
    "https://raw.githubusercontent.com/UserR3X/proxy-list/main/online/https.txt",
    "https://raw.githubusercontent.com/UserR3X/proxy-list/main/online/socks4.txt",
    "https://raw.githubusercontent.com/UserR3X/proxy-list/main/online/socks5.txt",
    "https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/RX4096/proxy-list/main/online/http.txt",
    "https://raw.githubusercontent.com/RX4096/proxy-list/main/online/socks4.txt",
    "https://raw.githubusercontent.com/RX4096/proxy-list/main/online/socks5.txt",
    "https://raw.githubusercontent.com/almroot/proxylist/master/list.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks4.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5.txt",
    "https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/http/http.txt",
    "https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/socks4/socks4.txt",
    "https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/socks5/socks5.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/im-razvan/proxy_list/main/http.txt",
    "https://raw.githubusercontent.com/im-razvan/proxy_list/main/socks4.txt",
    "https://raw.githubusercontent.com/im-razvan/proxy_list/main/socks5.txt",
    "https://raw.githubusercontent.com/yemixzy/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/yemixzy/proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/yemixzy/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks4.txt",
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
    "https://raw.githubusercontent.com/saisuiu/Lionkings-Http-Proxys-Proxies/main/free.txt",
    "https://raw.githubusercontent.com/saisuiu/Lionkings-Http-Proxys-Proxies/main/cnfree.txt",
];

async fn fetch_source(client: reqwest::Client, url: &'static str) -> Result<Vec<String>, String> {
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    let proxies = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.contains(':') && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    Ok(proxies)
}

const FEED_ROWS: usize = 5;
const LIVE_BLOCK_ROWS: u16 = 9;

#[derive(Clone)]
struct FeedEntry {
    ok: bool,
    source: String,
    detail: String,
}

fn short_source_label(url: &str, max_len: usize) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let mut parts = without_scheme.split('/');
    let host = parts.next().unwrap_or(without_scheme);
    let rest: Vec<&str> = parts.filter(|s| !s.is_empty()).collect();

    let compact = if host == "raw.githubusercontent.com" && rest.len() >= 2 {
        let owner = rest[0];
        let file = rest.last().copied().unwrap_or("");
        format!("{owner}/{file}")
    } else if !rest.is_empty() {
        let tail = rest.last().copied().unwrap_or("");
        if tail.len() > 24 || tail.contains('?') {
            host.to_string()
        } else {
            format!("{host}/{tail}")
        }
    } else {
        host.to_string()
    };

    truncate_ellipsis(&compact, max_len)
}

#[allow(clippy::too_many_arguments)]
fn render_live_block(
    out: &mut impl Write,
    move_up: bool,
    spin_idx: usize,
    done: usize,
    total: usize,
    ok_count: usize,
    err_count: usize,
    raw_count: usize,
    unique_count: usize,
    elapsed_secs: f64,
    feed: &VecDeque<FeedEntry>,
) {
    let active = done < total;
    let pct = if total == 0 {
        100.0
    } else {
        (done as f64 / total as f64) * 100.0
    };
    let spinner_str = if active {
        format!("{NEON_GREEN}{}{RESET}", SPINNER[spin_idx % SPINNER.len()])
    } else {
        format!("{NEON_GREEN}●{RESET}")
    };

    let bar_w = 28usize;
    let bar = build_progress_bar(done, total, bar_w, active);
    let counts_vis = format!("{pct:5.1}%  ({done:>3}/{total})");
    let elapsed_vis = format!("{elapsed_secs:>5.1}s");
    // "  X [bar]  counts   elapsed  " -> visible len = 2 + 1 + 1 + 1 + bar_w + 1 + 2 + counts_vis + 2 + elapsed_vis
    let row0_vis_len = 2 + 1 + 1 + 1 + bar_w + 1 + 2 + counts_vis.chars().count() + elapsed_vis.chars().count();
    let row0_gap = PANEL_INNER.saturating_sub(row0_vis_len + 2);
    let row0_inner = format!(
        "  {spinner_str} {ASH}[{RESET}{bar}{ASH}]{RESET}  {WHITE}{counts_vis}{RESET}{}{MUTED}{elapsed_vis}{RESET}  ",
        " ".repeat(row0_gap)
    );
    let row0 = pad_box_line(&row0_inner, row0_vis_len + row0_gap + 2);

    let uniq_s = format_commas(unique_count);
    let raw_s = format_commas(raw_count);
    let row1_vis = format!(
        "  Unique {uniq_s}   Raw {raw_s}   Sources {ok_count} ok · {err_count} err"
    );
    let row1_styled = format!(
        "  {MUTED}Unique{RESET} {NEON_GREEN}{BOLD}{uniq_s}{RESET}   {MUTED}Raw{RESET} {GREY_MID}{raw_s}{RESET}   {MUTED}Sources{RESET} {WHITE}{ok_count} ok{RESET} {ASH}·{RESET} {err_color}{err_count} err{RESET}",
        err_color = if err_count > 0 { RED } else { MUTED }
    );
    let row1 = pad_box_line(&row1_styled, row1_vis.chars().count());

    let sep = format!("  {BORDER_P}├{}┤{RESET}", "─".repeat(PANEL_INNER));
    let bot = format!("  {BORDER_P}└{}┘{RESET}", "─".repeat(PANEL_INNER));

    if move_up {
        let _ = queue!(out, MoveUp(LIVE_BLOCK_ROWS));
    }

    let lines_to_draw = [row0, row1, sep];
    for line in &lines_to_draw {
        let _ = queue!(out, Clear(ClearType::CurrentLine), Print(line), Print("\r\n"));
    }

    for idx in 0..FEED_ROWS {
        let feed_line = if let Some(entry) = feed.get(idx) {
            let dot = if entry.ok {
                format!("{NEON_GREEN}●{RESET}")
            } else {
                format!("{RED}○{RESET}")
            };
            let detail_color = if entry.ok { GREY_HOT } else { RED };
            let vis = format!("  ● {:<34}  {:>28}", entry.source, entry.detail);
            let styled = format!(
                "  {dot} {GREY_MID}{:<34}{RESET}  {detail_color}{:>28}{RESET}",
                entry.source, entry.detail
            );
            pad_box_line(&styled, vis.chars().count())
        } else {
            let vis = "  · awaiting source";
            if idx == 0 && feed.is_empty() {
                pad_box_line(&format!("  {MUTED}· awaiting source{RESET}"), vis.chars().count())
            } else {
                pad_box_line("", 0)
            }
        };
        let _ = queue!(
            out,
            Clear(ClearType::CurrentLine),
            Print(feed_line),
            Print("\r\n")
        );
    }

    let _ = queue!(out, Clear(ClearType::CurrentLine), Print(bot), Print("\r\n"));
    let _ = out.flush();
}

pub async fn run_proxy_scraper() {
    let total = SOURCES.len();
    let mut all_proxies: HashSet<String> = HashSet::new();
    let interactive = io::stdout().is_terminal();

    let title = "Proxy scraper";
    let header_dashes = PANEL_INNER.saturating_sub(6 + title.len() + 2);
    let top_border = format!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}{title}{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(header_dashes)
    );
    let sub_vis = format!("  {total} public sources · 16 concurrent fetches");
    let sub_line = pad_box_line(
        &format!("  {GREY_MID}{total} public sources{RESET} {ASH}·{RESET} {MUTED}16 concurrent fetches{RESET}"),
        sub_vis.chars().count(),
    );
    let mid_sep = format!("  {BORDER_P}├{}┤{RESET}", "─".repeat(PANEL_INNER));

    {
        let mut out = io::stdout().lock();
        if interactive {
            let _ = queue!(
                out,
                Hide,
                Print(&top_border),
                Print("\r\n"),
                Print(&sub_line),
                Print("\r\n"),
                Print(&mid_sep),
                Print("\r\n")
            );
            let _ = out.flush();
        } else {
            let _ = writeln!(out, "{top_border}\n{sub_line}\n{mid_sep}");
            let _ = out.flush();
        }
    }

    let _cursor_guard = CursorShowGuard {
        active: interactive,
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        .build()
        .expect("reqwest client");

    let mut stream = stream::iter(SOURCES.iter().enumerate().map(|(idx, &url)| {
        let c = client.clone();
        async move { (idx + 1, url, fetch_source(c, url).await) }
    }))
    .buffer_unordered(16);

    let started = Instant::now();
    let mut done = 0usize;
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut raw_count = 0usize;
    let mut spin_idx = 0usize;
    let mut feed: VecDeque<FeedEntry> = VecDeque::with_capacity(FEED_ROWS);

    if interactive {
        let mut out = io::stdout().lock();
        render_live_block(
            &mut out,
            false,
            spin_idx,
            done,
            total,
            ok_count,
            err_count,
            raw_count,
            all_proxies.len(),
            0.0,
            &feed,
        );
    }

    let mut tick = tokio::time::interval(Duration::from_millis(80));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_item = stream.next() => {
                match maybe_item {
                    Some((_i, url, res)) => {
                        done += 1;
                        let src_label = short_source_label(url, 34);
                        let entry = match res {
                            Ok(proxies) => {
                                ok_count += 1;
                                let count = proxies.len();
                                raw_count += count;
                                all_proxies.extend(proxies);
                                FeedEntry {
                                    ok: true,
                                    source: src_label,
                                    detail: format!("+{} proxies", format_commas(count)),
                                }
                            }
                            Err(e) => {
                                err_count += 1;
                                let short_err: String = e.chars().take(28).collect();
                                FeedEntry {
                                    ok: false,
                                    source: src_label,
                                    detail: short_err,
                                }
                            }
                        };
                        if feed.len() == FEED_ROWS {
                            feed.pop_front();
                        }
                        feed.push_back(entry);

                        if interactive {
                            let mut out = io::stdout().lock();
                            render_live_block(
                                &mut out,
                                true,
                                spin_idx,
                                done,
                                total,
                                ok_count,
                                err_count,
                                raw_count,
                                all_proxies.len(),
                                started.elapsed().as_secs_f64(),
                                &feed,
                            );
                        } else if done % 50 == 0 || done == total {
                            println!(
                                "{}",
                                pad_box_line(
                                    &format!(
                                        "  {MUTED}[{done:>3}/{total}]{RESET} {WHITE}{} unique{RESET}  {MUTED}({ok_count} ok, {err_count} err){RESET}",
                                        format_commas(all_proxies.len())
                                    ),
                                    format!("  [{done:>3}/{total}] {} unique  ({ok_count} ok, {err_count} err)", format_commas(all_proxies.len())).chars().count()
                                )
                            );
                        }
                    }
                    None => break,
                }
            }
            _ = tick.tick() => {
                if interactive {
                    spin_idx = spin_idx.wrapping_add(1);
                    let mut out = io::stdout().lock();
                    render_live_block(
                        &mut out,
                        true,
                        spin_idx,
                        done,
                        total,
                        ok_count,
                        err_count,
                        raw_count,
                        all_proxies.len(),
                        started.elapsed().as_secs_f64(),
                        &feed,
                    );
                }
            }
        }
    }

    if interactive {
        let mut out = io::stdout().lock();
        render_live_block(
            &mut out,
            true,
            spin_idx,
            done,
            total,
            ok_count,
            err_count,
            raw_count,
            all_proxies.len(),
            started.elapsed().as_secs_f64(),
            &feed,
        );
        // Replace bottom border with a divider before printing final output files.
        let _ = queue!(
            out,
            MoveUp(1),
            Clear(ClearType::CurrentLine),
            SetForegroundColor(Color::Rgb {
                r: COLOR_ASH[0],
                g: COLOR_ASH[1],
                b: COLOR_ASH[2]
            }),
            Print(&mid_sep),
            ResetColor,
            Print("\r\n")
        );
        let _ = out.flush();
    } else {
        println!("{mid_sep}");
    }

    if !all_proxies.is_empty() {
        let timestamp = Local::now().format("%H%M%S").to_string();
        let mut sorted: Vec<String> = all_proxies.into_iter().collect();
        sorted.sort();
        let total_unique = sorted.len();
        let content = format!("{}\n", sorted.join("\n"));

        let save_dir = Path::new("proxies");
        if let Err(e) = fs::create_dir_all(save_dir) {
            let msg = format!("  Failed to create proxies/: {e}");
            println!(
                "{}",
                pad_box_line(&format!("  {RED}Failed to create proxies/: {e}{RESET}"), msg.chars().count())
            );
            println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
            return;
        }

        let output_file = save_dir.join(format!("proxies_{timestamp}.txt"));
        let latest_file = save_dir.join("proxies.txt");

        match fs::write(&output_file, &content).and_then(|_| fs::write(&latest_file, &content)) {
            Ok(()) => {
                let unique_fmt = format_commas(total_unique);
                let out_disp = output_file.display().to_string();
                let s_vis = format!("  Saved {unique_fmt} unique proxies → {out_disp}");
                println!(
                    "{}",
                    pad_box_line(
                        &format!("  {NEON_GREEN}Saved{RESET} {WHITE}{BOLD}{unique_fmt}{RESET} {GREEN}unique proxies{RESET} {MUTED}→{RESET} {WHITE}{out_disp}{RESET}"),
                        s_vis.chars().count()
                    )
                );
                let u_vis = "  Updated proxies/proxies.txt · run 06 / CHECK to verify";
                println!(
                    "{}",
                    pad_box_line(
                        &format!("  {MUTED}Updated proxies/proxies.txt · run{RESET} {GREY_HOT}06 / CHECK{RESET} {MUTED}to verify{RESET}"),
                        u_vis.chars().count()
                    )
                );
            }
            Err(e) => {
                let e_vis = format!("  Failed to write proxies: {e}");
                println!(
                    "{}",
                    pad_box_line(&format!("  {RED}Failed to write proxies: {e}{RESET}"), e_vis.chars().count())
                );
            }
        }
    } else {
        let n_vis = "  No proxies found across sources";
        println!(
            "{}",
            pad_box_line(&format!("  {RED}No proxies found across sources{RESET}"), n_vis.chars().count())
        );
    }

    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(PANEL_INNER));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_source_label_and_bar() {
        assert_eq!(
            short_source_label("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", 34),
            "TheSpeedX/http.txt"
        );
        assert_eq!(
            short_source_label("https://api.proxyscrape.com/v2/?request=getproxies", 34),
            "api.proxyscrape.com"
        );
        let bar = build_progress_bar(5, 10, 10, true);
        assert!(bar.contains('█'));
        assert!(bar.contains('▓'));
        assert!(bar.contains('░'));
    }
}
