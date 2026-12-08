use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls_pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::colors::{
    read_prompt, BORDER_P, GREEN, GREY_MID, MUTED, ORANGE_HOT, ORANGE_MID, RED, RESET,
};
use crate::core::config::SourceClassification;
use crate::core::executor::{is_tool_installed, print_missing_tool_notice, run_external_tool};
use crate::core::results::{Confidence, OsintResult, OsintSession};
use crate::core::validation::validate_domain;
use crate::osint::{print_kv, print_module_footer, print_module_header};

pub async fn run(session: &mut OsintSession) {
    print_module_header(
        "SSL CERTIFICATE INTELLIGENCE (SSL)",
        SourceClassification::ApiKeyFree,
        "Native Rust TLS/X.509 handshake + crt.sh CT history + SSLyze/testssl.sh",
    );

    let prompt = format!(
        "  {BORDER_P}│{RESET}  {ORANGE_HOT}Enter Domain{RESET} {MUTED}(port 443 default, or host:port){RESET} {ORANGE_MID}❯{RESET} "
    );
    let raw = match read_prompt(&prompt) {
        Ok(Some(v)) => v,
        _ => return,
    };

    let (domain_raw, port) = if let Some((h, p)) = raw.trim().rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h, port_num)
        } else {
            (raw.trim(), 443)
        }
    } else {
        (raw.trim(), 443)
    };

    let domain = match validate_domain(domain_raw) {
        Ok(d) => d,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    let t0 = Instant::now();

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let sni = match ServerName::try_from(domain.clone()) {
        Ok(s) => s,
        Err(e) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] Invalid SNI server name: {e}{RESET}");
            print_module_footer();
            return;
        }
    };

    let handshake_fut = async {
        let tcp = TcpStream::connect((domain.as_str(), port))
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        let (_, conn) = tls.get_ref();
        let proto = conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "Unknown".to_string());
        let cipher = conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "Unknown".to_string());
        let certs: Vec<Vec<u8>> = conn
            .peer_certificates()
            .map(|c| c.iter().map(|cert| cert.as_ref().to_vec()).collect())
            .unwrap_or_default();
        Ok::<(String, String, Vec<Vec<u8>>), String>((proto, cipher, certs))
    };

    match tokio::time::timeout(Duration::from_secs(8), handshake_fut).await {
        Ok(Ok((proto, cipher, certs))) => {
            print_kv("TLS Protocol", &proto);
            print_kv("Cipher Suite", &cipher);
            print_kv("Chain Length", &certs.len().to_string());

            if let Some(leaf_der) = certs.first() {
                if let Ok((_, cert)) = X509Certificate::from_der(leaf_der) {
                    let subject = cert.subject().to_string();
                    let issuer = cert.issuer().to_string();
                    let not_before = cert.validity().not_before.to_string();
                    let not_after = cert.validity().not_after.to_string();
                    let days_left = cert
                        .validity()
                        .time_to_expiration()
                        .map(|d| format!("{} days", d.whole_days()))
                        .unwrap_or_else(|| "Expired".to_string());
                    let serial = cert.raw_serial_as_string();
                    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();

                    let mut sans = Vec::new();
                    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
                        for name in &san_ext.value.general_names {
                            if let GeneralName::DNSName(dns) = name {
                                sans.push((*dns).to_string());
                            }
                        }
                    }

                    print_kv("Subject", &subject);
                    print_kv("Issuer", &issuer);
                    print_kv("Valid From", &not_before);
                    print_kv("Valid Until", &format!("{not_after} ({days_left})"));
                    print_kv("Serial", &serial);
                    print_kv("Sig Algorithm OID", &sig_alg);
                    print_kv(
                        "SANs",
                        &format!(
                            "{} entries ({})",
                            sans.len(),
                            sans.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    );

                    session.push(OsintResult::new(
                        format!("{domain}:{port}"),
                        "SSL",
                        "Native/TLS+X509",
                        SourceClassification::ApiKeyFree,
                        "VERIFIED",
                        format!("{proto} {cipher} | Issuer: {issuer} | Expires: {not_after} ({days_left}) | SANs: {}", sans.len()),
                        format!("https://{domain}:{port}"),
                        t0.elapsed().as_millis() as u64,
                        Confidence::Verified,
                    ));
                }
            }
        }
        Ok(Err(e)) => {
            println!("  {BORDER_P}│{RESET}  {RED}[!] {e}{RESET}");
            session.push(
                OsintResult::new(
                    format!("{domain}:{port}"),
                    "SSL",
                    "Native/TLS",
                    SourceClassification::InternetRequired,
                    "FAILED",
                    e.clone(),
                    format!("https://{domain}:{port}"),
                    t0.elapsed().as_millis() as u64,
                    Confidence::Error,
                )
                .with_error(e),
            );
        }
        Err(_) => println!("  {BORDER_P}│{RESET}  {RED}[!] TLS handshake timed out.{RESET}"),
    }

    // crt.sh CT log history
    let t_ct = Instant::now();
    let crt_url = format!("https://crt.sh/?q={domain}&output=json");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("TraceX-OSINT/0.9.9")
        .build()
        .expect("client");

    if let Ok(r) = client.get(&crt_url).send().await {
        if r.status().is_success() {
            if let Ok(entries) = r.json::<Vec<Value>>().await {
                print_kv("CT History (crt.sh)", &format!("{} logged certificates", entries.len()));
                for item in entries.iter().take(4) {
                    let issuer = item.get("issuer_name").and_then(|v| v.as_str()).unwrap_or("?");
                    let nb = item.get("not_before").and_then(|v| v.as_str()).unwrap_or("?");
                    println!("  {BORDER_P}│{RESET}    {MUTED}{nb} │ {issuer}{RESET}");
                }
                session.push(OsintResult::new(
                    domain.clone(),
                    "SSL",
                    "Native/crt.sh",
                    SourceClassification::ApiKeyFree,
                    "FOUND",
                    format!("{} certificate transparency records", entries.len()),
                    crt_url,
                    t_ct.elapsed().as_millis() as u64,
                    Confidence::Verified,
                ));
            }
        }
    }

    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));
    for (tool, args) in [
        ("sslyze", vec![domain.as_str()]),
        ("testssl", vec!["--quiet", domain.as_str()]),
    ] {
        if is_tool_installed(tool).is_some() {
            println!("  {BORDER_P}│{RESET}  {GREEN}[+] Running {tool}...{RESET}");
            if let Ok(out) = run_external_tool(tool, &args, 25).await {
                for line in out.stdout.lines().take(8) {
                    println!("  {BORDER_P}│{RESET}      {GREY_MID}{line}{RESET}");
                }
            }
        } else {
            print_missing_tool_notice(tool);
        }
    }

    print_module_footer();
}
