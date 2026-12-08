#![allow(dead_code)]

use std::fmt;

use chrono::Local;
use serde::Serialize;

use crate::core::config::SourceClassification;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Confidence {
    Verified,
    UnverifiedObservation,
    AbsentNotProof,
    Error,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Verified => "VERIFIED",
            Self::UnverifiedObservation => "UNVERIFIED",
            Self::AbsentNotProof => "ABSENT_NOT_PROOF",
            Self::Error => "ERROR",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OsintResult {
    pub target: String,
    pub module_name: String,
    pub tool_name: String,
    pub classification: SourceClassification,
    pub status: String,
    pub finding: String,
    pub source_url: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub error_details: Option<String>,
    pub confidence: Confidence,
    pub evidence: Option<String>,
}

impl OsintResult {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target: impl Into<String>,
        module_name: impl Into<String>,
        tool_name: impl Into<String>,
        classification: SourceClassification,
        status: impl Into<String>,
        finding: impl Into<String>,
        source_url: impl Into<String>,
        duration_ms: u64,
        confidence: Confidence,
    ) -> Self {
        Self {
            target: target.into(),
            module_name: module_name.into(),
            tool_name: tool_name.into(),
            classification,
            status: status.into(),
            finding: redact_sensitive(&finding.into()),
            source_url: source_url.into(),
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms,
            error_details: None,
            confidence,
            evidence: None,
        }
    }

    pub fn with_error(mut self, err: impl Into<String>) -> Self {
        self.error_details = Some(redact_sensitive(&err.into()));
        self
    }

    pub fn with_evidence(mut self, ev: impl Into<String>) -> Self {
        self.evidence = Some(redact_sensitive(&ev.into()));
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolAvailabilitySnapshot {
    pub id: String,
    pub installed: bool,
    pub resolved_path: Option<String>,
    pub purpose: String,
    pub classification: SourceClassification,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct OsintSession {
    pub results: Vec<OsintResult>,
    pub executed_modules: Vec<String>,
    pub limitations: Vec<String>,
}

impl OsintSession {
    pub fn new() -> Self {
        Self {
            results: Vec::new(),
            executed_modules: Vec::new(),
            limitations: vec![
                "Missing external CLI dependencies do not prevent native Rust modules from running."
                    .to_string(),
                "Absent findings (e.g. username or archive misses) are not proof of non-existence."
                    .to_string(),
                "IP geolocation is approximate and never identifies a person's physical location."
                    .to_string(),
                "Phone metadata reflects public numbering plans and does not identify individuals."
                    .to_string(),
            ],
        }
    }

    pub fn record_module(&mut self, module_name: &str) {
        if !self.executed_modules.iter().any(|m| m == module_name) {
            self.executed_modules.push(module_name.to_string());
        }
    }

    pub fn push(&mut self, result: OsintResult) {
        self.record_module(&result.module_name);
        self.results.push(result);
    }

    pub fn extend(&mut self, items: Vec<OsintResult>) {
        for item in items {
            self.push(item);
        }
    }
}

/// Redacts tokens, API keys, passwords, and private key blocks before display or export.
pub fn redact_sensitive(input: &str) -> String {
    let mut out = input.to_string();
    let prefixes = [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "AKIA", "ASIA", "sk_live_",
        "sk_test_", "xoxb-", "xoxp-", "xoxa-", "AIza", "glpat-", "npm_", "SG.",
    ];

    for p in prefixes {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let Some(rel_idx) = out[search_from..].find(p) else {
                break;
            };
            let idx = search_from + rel_idx;
            let end = out[idx..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == ';')
                .map(|rel| idx + rel)
                .unwrap_or(out.len());
            let token_len = end - idx;
            let keep = p.len().min(6);
            let replacement = if token_len > keep + 2 {
                format!("{}***REDACTED***", &out[idx..idx + keep])
            } else {
                "***REDACTED***".to_string()
            };
            out.replace_range(idx..end, &replacement);
            search_from = idx + replacement.len();
        }
    }

    if out.contains("BEGIN") && out.contains("PRIVATE KEY") {
        out = "[REDACTED PRIVATE KEY MATERIAL]".to_string();
    }

    out
}

pub fn mask_secret_value(secret: &str) -> String {
    let trimmed = secret.trim();
    let count = trimmed.chars().count();
    if count <= 8 {
        return "*".repeat(count.max(4));
    }
    let head: String = trimmed.chars().take(4).collect();
    let tail: String = trimmed.chars().skip(count.saturating_sub(3)).collect();
    format!("{head}***REDACTED***{tail}")
}
