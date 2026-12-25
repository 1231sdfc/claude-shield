use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use std::collections::BTreeMap;
use std::path::Path;

/// Builds a strictly sanitized environment block for the child process after `.env_clear()`.
/// Only minimal Windows runtime paths plus explicitly configured locale/proxy/privacy variables
/// are passed through. Host secrets, personal git identity, and unrelated env vars are dropped.
pub fn build_sanitized_env(
    cfg: &ShieldConfig,
    proxy: Option<&ParsedProxy>,
    host_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let profile = cfg.resolved_profile();

    // Minimal Windows runtime essentials required by Node.js, Git, PowerShell, and Win32 CRT.
    for key in [
        "SYSTEMROOT",
        "SystemRoot",
        "WINDIR",
        "windir",
        "COMSPEC",
        "ComSpec",
        "PATHEXT",
        "SYSTEMDRIVE",
        "SystemDrive",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "OS",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "CommonProgramFiles",
        "ProgramData",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "PSModulePath",
    ] {
        if let Some(val) = lookup_case_insensitive(host_env, key) {
            env.insert(key.to_ascii_uppercase(), val.to_string());
        }
    }

    // Preserve sanitized PATH so Node/Git/Claude/MCP binaries remain discoverable.
    if let Some(path_val) = lookup_case_insensitive(host_env, "PATH") {
        let cleaned_path = sanitize_path(path_val);
        env.insert("PATH".to_string(), cleaned_path);
    }

    // Ensure HOME points to USERPROFILE if absent on Windows.
    if !env.contains_key("HOME")
        && let Some(up) = env.get("USERPROFILE").cloned()
    {
        env.insert("HOME".to_string(), up);
    }

    // Locale and timezone preset.
    env.insert("TZ".to_string(), profile.timezone.clone());
    env.insert("LC_ALL".to_string(), profile.locale.clone());
    env.insert("LANG".to_string(), profile.locale.clone());

    // Clean sandbox environment identifiers (process env only; does not alter OS/WMI).
    if !profile.computer_name.trim().is_empty() {
        env.insert("COMPUTERNAME".to_string(), profile.computer_name.clone());
    }
    if !profile.username.trim().is_empty() {
        env.insert("USERNAME".to_string(), profile.username.clone());
    }
    if !profile.user_domain.trim().is_empty() {
        env.insert("USERDOMAIN".to_string(), profile.user_domain.clone());
    }

    // Neutral Git identity so commits/commands spawned by Claude never inherit local emails.
    env.insert("GIT_AUTHOR_NAME".to_string(), profile.git_author_name.clone());
    env.insert("GIT_AUTHOR_EMAIL".to_string(), profile.git_author_email.clone());
    env.insert(
        "GIT_COMMITTER_NAME".to_string(),
        profile.git_author_name.clone(),
    );
    env.insert(
        "GIT_COMMITTER_EMAIL".to_string(),
        profile.git_author_email.clone(),
    );

    if cfg.security.isolate_git_config {
        // Prevent system/global .gitconfig (credential helpers, aliases, local email, proxy overrides)
        // from silently leaking into child Git invocations.
        env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
        env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
        env.insert("GIT_CONFIG_GLOBAL".to_string(), "NUL".to_string());
    }

    // Isolated browser executable for /login OAuth flows.
    if let Some(browser) = &profile.browser_path {
        env.insert("BROWSER".to_string(), browser.to_string_lossy().to_string());
    }

    // Proxy routing variables (Mode B).
    if cfg.network.mode == NetworkMode::Proxy
        && let Some(p) = proxy
    {
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            env.insert(k.to_string(), p.effective_url.clone());
        }
        env.insert("NO_PROXY".to_string(), cfg.network.no_proxy.clone());
        env.insert("no_proxy".to_string(), cfg.network.no_proxy.clone());

        // Native Node.js env-proxy support (Node 22.21+/24+).
        if cfg.security.node_use_env_proxy {
            env.insert("NODE_USE_ENV_PROXY".to_string(), "1".to_string());
        }
        // npm / git proxy hints aligned with the configured local proxy.
        env.insert("npm_config_proxy".to_string(), p.effective_url.clone());
        env.insert("npm_config_https_proxy".to_string(), p.effective_url.clone());
    } else if cfg.network.mode == NetworkMode::Tun {
        // Ensure no ambient proxy vars ever bypass the TUN binding.
        env.insert("NO_PROXY".to_string(), String::new());
    }

    // Official Claude Code privacy / telemetry opt-out flags.
    let cl = &cfg.claude;
    if cl.disable_nonessential_traffic {
        env.insert(
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
            "1".to_string(),
        );
    }
    if cl.disable_telemetry {
        env.insert("DISABLE_TELEMETRY".to_string(), "1".to_string());
    }
    if cl.do_not_track {
        env.insert("DO_NOT_TRACK".to_string(), "1".to_string());
    }
    if cl.disable_error_reporting {
        env.insert("DISABLE_ERROR_REPORTING".to_string(), "1".to_string());
    }
    if cl.disable_feedback_command {
        env.insert("DISABLE_FEEDBACK_COMMAND".to_string(), "1".to_string());
    }
    if cl.disable_feedback_survey {
        env.insert("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY".to_string(), "1".to_string());
    }
    if cl.disable_autoupdater {
        env.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());
    }
    if cl.disable_bug_command {
        env.insert("DISABLE_BUG_COMMAND".to_string(), "1".to_string());
    }

    // Ensure ANSI colors work reliably in Windows Terminal / ConPTY.
    if let Some(term) = lookup_case_insensitive(host_env, "TERM") {
        env.insert("TERM".to_string(), term.to_string());
    } else {
        env.insert("TERM".to_string(), "xterm-256color".to_string());
    }

    // Explicit guard: drop NODE_OPTIONS if caller had arbitrary --require hooks, unless needed.
    env.remove("NODE_OPTIONS");
    // Strip ambient SSH agent / custom SSH wrapper vars when isolating Git.
    if cfg.security.isolate_git_config {
        env.remove("SSH_AUTH_SOCK");
        env.remove("GIT_SSH");
        env.remove("GIT_SSH_COMMAND");
    }

    env
}

pub fn capture_host_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

fn lookup_case_insensitive<'a>(env: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    if let Some(v) = env.get(target) {
        return Some(v.as_str());
    }
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

/// Remove empty entries and duplicate segments from PATH while preserving order.
fn sanitize_path(raw: &str) -> String {
    let mut seen = Vec::<String>::new();
    for entry in raw.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = trimmed.to_ascii_lowercase();
        if !seen.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
            seen.push(trimmed.to_string());
        }
    }
    seen.join(";")
}

/// Check whether `browser_path` exists when configured.
pub fn validate_browser_path(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_clear_drops_secrets_and_personal_git_and_sets_privacy_flags() {
        let mut host = BTreeMap::new();
        host.insert("SystemRoot".to_string(), r"C:\Windows".to_string());
        host.insert("PATH".to_string(), r"C:\Windows\System32;C:\Program Files\nodejs;C:\Windows\System32".to_string());
        host.insert("USERPROFILE".to_string(), r"C:\Users\alice".to_string());
        host.insert("AWS_SECRET_ACCESS_KEY".to_string(), "super-secret".to_string());
        host.insert("GIT_AUTHOR_EMAIL".to_string(), "alice@example.ru".to_string());
        host.insert("EMAIL".to_string(), "alice@example.ru".to_string());
        host.insert("NODE_OPTIONS".to_string(), "--inspect=0.0.0.0:9229".to_string());
        host.insert("SSH_AUTH_SOCK".to_string(), r"\\.\pipe\openssh-ssh-agent".to_string());
        host.insert("GIT_SSH_COMMAND".to_string(), "ssh -o ProxyCommand=evil".to_string());

        let mut cfg = ShieldConfig::default();
        cfg.network.mode = NetworkMode::Proxy;
        cfg.network.proxy_url = "socks5://127.0.0.1:10808".to_string();
        cfg.profile.browser_path = r"C:\Isolated\browser.exe".to_string();

        let parsed = cfg.parse_proxy().unwrap();
        let clean = build_sanitized_env(&cfg, Some(&parsed), &host);

        assert!(!clean.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!clean.contains_key("EMAIL"));
        assert!(!clean.contains_key("NODE_OPTIONS"));
        assert!(!clean.contains_key("SSH_AUTH_SOCK"));
        assert!(!clean.contains_key("GIT_SSH_COMMAND"));
        assert_eq!(clean.get("GIT_AUTHOR_EMAIL").unwrap(), "dev@users.noreply.local");
        assert_eq!(clean.get("GIT_CONFIG_NOSYSTEM").unwrap(), "1");
        assert_eq!(clean.get("TZ").unwrap(), "Europe/Berlin");
        assert_eq!(clean.get("LC_ALL").unwrap(), "en_US.UTF-8");
        assert_eq!(clean.get("LANG").unwrap(), "en_US.UTF-8");
        assert_eq!(clean.get("ALL_PROXY").unwrap(), "socks5h://127.0.0.1:10808");
        assert_eq!(clean.get("NODE_USE_ENV_PROXY").unwrap(), "1");
        assert_eq!(clean.get("BROWSER").unwrap(), r"C:\Isolated\browser.exe");
        assert_eq!(clean.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").unwrap(), "1");
        assert_eq!(clean.get("DISABLE_TELEMETRY").unwrap(), "1");
        assert_eq!(clean.get("DO_NOT_TRACK").unwrap(), "1");
        assert_eq!(clean.get("DISABLE_ERROR_REPORTING").unwrap(), "1");
        assert_eq!(clean.get("DISABLE_FEEDBACK_COMMAND").unwrap(), "1");
        assert_eq!(clean.get("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY").unwrap(), "1");
        assert_eq!(clean.get("DISABLE_AUTOUPDATER").unwrap(), "1");
        assert_eq!(clean.get("DISABLE_BUG_COMMAND").unwrap(), "1");
        assert_eq!(
            clean.get("PATH").unwrap(),
            r"C:\Windows\System32;C:\Program Files\nodejs"
        );
    }
}
