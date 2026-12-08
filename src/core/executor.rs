#![allow(dead_code)]

use std::env;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::process::Command;

use crate::colors::{ASH, BOLD, BORDER_P, GREEN, GREY_MID, MUTED, RESET, WHITE};
use crate::core::config::{ExternalToolSpec, EXTERNAL_TOOLS};
use crate::core::results::ToolAvailabilitySnapshot;

#[derive(Debug, Clone)]
pub struct ToolCheckStatus {
    pub spec: &'static ExternalToolSpec,
    pub installed: bool,
    pub resolved_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub tool_id: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

pub fn find_binary(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let paths: Vec<PathBuf> = env::split_paths(&path_var).collect();

    #[cfg(windows)]
    let exts: Vec<String> = env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    for dir in &paths {
        for &name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                for ext in &exts {
                    let with_ext = dir.join(format!("{name}{ext}"));
                    if with_ext.is_file() {
                        return Some(with_ext);
                    }
                    let lower_ext = dir.join(format!("{name}{}", ext.to_lowercase()));
                    if lower_ext.is_file() {
                        return Some(lower_ext);
                    }
                }
            }
        }
    }
    None
}

pub fn check_all_tools() -> Vec<ToolCheckStatus> {
    EXTERNAL_TOOLS
        .iter()
        .map(|spec| {
            let resolved_path = find_binary(spec.binary_names);
            ToolCheckStatus {
                spec,
                installed: resolved_path.is_some(),
                resolved_path,
            }
        })
        .collect()
}

pub fn snapshot_tools() -> Vec<ToolAvailabilitySnapshot> {
    check_all_tools()
        .into_iter()
        .map(|t| ToolAvailabilitySnapshot {
            id: t.spec.id.to_string(),
            installed: t.installed,
            resolved_path: t.resolved_path.map(|p| p.display().to_string()),
            purpose: t.spec.purpose.to_string(),
            classification: t.spec.classification,
        })
        .collect()
}

pub fn is_tool_installed(id: &str) -> Option<PathBuf> {
    EXTERNAL_TOOLS
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(id))
        .and_then(|spec| find_binary(spec.binary_names))
}

pub fn install_hint_for_current_os(spec: &ExternalToolSpec) -> &'static str {
    if cfg!(target_os = "windows") {
        spec.install_windows
    } else if cfg!(target_os = "macos") {
        spec.install_macos
    } else {
        spec.install_linux
    }
}

pub fn print_missing_tool_notice(id: &str) {
    if let Some(spec) = EXTERNAL_TOOLS.iter().find(|t| t.id.eq_ignore_ascii_case(id)) {
        let hint = install_hint_for_current_os(spec);
        println!(
            "  {BORDER_P}│{RESET}  {MUTED}○{RESET} {WHITE}{:<12}{RESET} {MUTED}{} ({}, {}){RESET}",
            spec.id, spec.purpose, spec.classification, spec.supported_os
        );
        println!(
            "  {BORDER_P}│{RESET}      {ASH}Install:{RESET} {GREY_MID}{hint}{RESET}"
        );
    }
}

pub fn print_dependency_report() {
    let statuses = check_all_tools();
    let installed_count = statuses.iter().filter(|s| s.installed).count();
    let total = statuses.len();

    println!(
        "\n  {BORDER_P}┌───[ {WHITE}{BOLD}External tool status{RESET}{BORDER_P} ]{}┐{RESET}",
        "─".repeat(48)
    );
    println!(
        "  {BORDER_P}│{RESET}  {GREY_MID}{installed_count}/{total} external tools in PATH{RESET}  {MUTED}(20 built-in modules require none){RESET}"
    );
    println!("  {BORDER_P}├{}┤{RESET}", "─".repeat(71));

    for st in &statuses {
        if st.installed {
            let path_str = st
                .resolved_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            println!(
                "  {BORDER_P}│{RESET}  {GREEN}●{RESET} {WHITE}{:<14}{RESET} {MUTED}{} ({}){RESET}",
                st.spec.id, st.spec.purpose, path_str
            );
        } else {
            let opt_tag = if st.spec.optional {
                "optional"
            } else {
                "required"
            };
            println!(
                "  {BORDER_P}│{RESET}  {MUTED}○{RESET} {GREY_MID}{:<14}{RESET} {MUTED}{opt_tag} · {}{RESET}",
                st.spec.id, st.spec.purpose
            );
            println!(
                "  {BORDER_P}│{RESET}      {ASH}OS:{RESET} {MUTED}{}{RESET}  {ASH}Class:{RESET} {MUTED}{}{RESET}",
                st.spec.supported_os, st.spec.classification
            );
            println!(
                "  {BORDER_P}│{RESET}      {ASH}Install:{RESET} {GREY_MID}{}{RESET}",
                install_hint_for_current_os(st.spec)
            );
        }
    }
    println!("  {BORDER_P}└{}┘{RESET}\n", "─".repeat(71));
}

/// Safe argument-array execution with timeout. Never invokes a shell with untrusted input.
pub async fn run_external_tool(
    tool_id: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<ExecOutput, String> {
    let bin = is_tool_installed(tool_id)
        .ok_or_else(|| format!("External tool '{tool_id}' is not installed in PATH"))?;

    let t0 = Instant::now();
    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{tool_id}': {e}"))?;

    match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(ExecOutput {
            tool_id: tool_id.to_string(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            duration_ms: t0.elapsed().as_millis() as u64,
            timed_out: false,
        }),
        Ok(Err(e)) => Err(format!("Execution error for '{tool_id}': {e}")),
        Err(_) => Ok(ExecOutput {
            tool_id: tool_id.to_string(),
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Timed out after {timeout_secs}s"),
            duration_ms: t0.elapsed().as_millis() as u64,
            timed_out: true,
        }),
    }
}
