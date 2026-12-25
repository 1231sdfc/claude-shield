use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocationPreset {
    EuropeBerlin,
    EuropeAmsterdam,
    AmericaNewYork,
    Custom,
}

impl LocationPreset {
    pub const ALL: &'static [LocationPreset] = &[
        LocationPreset::EuropeBerlin,
        LocationPreset::EuropeAmsterdam,
        LocationPreset::AmericaNewYork,
        LocationPreset::Custom,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            LocationPreset::EuropeBerlin => "Europe/Berlin (DE)",
            LocationPreset::EuropeAmsterdam => "Europe/Amsterdam (NL)",
            LocationPreset::AmericaNewYork => "America/New_York (US)",
            LocationPreset::Custom => "Custom",
        }
    }

    pub fn timezone(self) -> &'static str {
        match self {
            LocationPreset::EuropeBerlin => "Europe/Berlin",
            LocationPreset::EuropeAmsterdam => "Europe/Amsterdam",
            LocationPreset::AmericaNewYork => "America/New_York",
            LocationPreset::Custom => "UTC",
        }
    }

    pub fn country_code(self) -> &'static str {
        match self {
            LocationPreset::EuropeBerlin => "DE",
            LocationPreset::EuropeAmsterdam => "NL",
            LocationPreset::AmericaNewYork => "US",
            LocationPreset::Custom => "US",
        }
    }

    pub fn locale(self) -> &'static str {
        "en_US.UTF-8"
    }

    pub fn time_format(self) -> &'static str {
        match self {
            LocationPreset::AmericaNewYork => "12-hour",
            _ => "24-hour",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

impl fmt::Display for LocationPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    pub preset: LocationPreset,
    pub timezone: String,
    pub locale: String,
    pub country_code: String,
    pub time_format: String,
    pub computer_name: String,
    pub username: String,
    pub user_domain: String,
    pub git_author_name: String,
    pub git_author_email: String,
    pub browser_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Tun,
    Proxy,
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkMode::Tun => f.write_str("TUN / VPN Interface"),
            NetworkMode::Proxy => f.write_str("Local Proxy (SOCKS5/HTTP)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub preset: LocationPreset,
    pub profile: ProfileConfig,
    pub claude: ClaudeConfig,
    pub network: NetworkConfig,
    pub security: SecurityConfig,
    pub desktop: DesktopConfig,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            preset: LocationPreset::EuropeBerlin,
            profile: ProfileConfig::default(),
            claude: ClaudeConfig::default(),
            network: NetworkConfig::default(),
            security: SecurityConfig::default(),
            desktop: DesktopConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopConfig {
    /// Discover and protect Claude Desktop (MSIX/Store + Squirrel + helper EXEs + AppContainer SID).
    pub protect_claude_desktop: bool,
    /// MSIX Package Family Names to protect via FWPM_CONDITION_ALE_PACKAGE_ID.
    pub package_families: Vec<String>,
    /// Extra directories or EXE files containing Claude Desktop helpers/MCP runtimes.
    pub extra_desktop_dirs: Vec<String>,
    /// Background daemon interval (seconds) for scanning newly spawned Claude child processes.
    pub daemon_scan_secs: u64,
    /// Background daemon retry interval (seconds) while waiting for VPN/pre-flight recovery.
    pub daemon_retry_secs: u64,
    /// When false (recommended for 24/7 daemon), only locks Claude Desktop, its MSIX Package SID,
    /// helper binaries, native claude.exe, and extra_locked_executables (avoids blocking unrelated
    /// cmd/powershell/git/python/node traffic across the whole PC).
    pub lock_global_toolchain_in_daemon: bool,
    /// Pass --disable-quic when launching Claude Desktop via --launch-desktop.
    pub electron_disable_quic: bool,
    /// Pass --force-webrtc-ip-handling-policy=disable_non_proxied_udp via --launch-desktop.
    pub electron_disable_webrtc_udp: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            protect_claude_desktop: true,
            package_families: vec!["Claude_pzs8sxrjxfjjc".to_string()],
            extra_desktop_dirs: Vec::new(),
            daemon_scan_secs: 5,
            daemon_retry_secs: 5,
            lock_global_toolchain_in_daemon: false,
            electron_disable_quic: true,
            electron_disable_webrtc_udp: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub country_code: Option<String>,
    pub time_format: Option<String>,
    pub computer_name: String,
    pub username: String,
    pub user_domain: String,
    pub git_author_name: String,
    pub git_author_email: String,
    pub browser_path: String,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            timezone: None,
            locale: None,
            country_code: None,
            time_format: None,
            computer_name: "WORKSTATION".to_string(),
            username: "dev".to_string(),
            user_domain: "WORKGROUP".to_string(),
            git_author_name: "Developer".to_string(),
            git_author_email: "dev@users.noreply.local".to_string(),
            browser_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClaudeConfig {
    pub executable: String,
    pub extra_args: Vec<String>,
    pub auto_patch_settings: bool,
    pub settings_path: Option<String>,
    pub skip_web_fetch_preflight: bool,
    pub disable_nonessential_traffic: bool,
    pub disable_telemetry: bool,
    pub do_not_track: bool,
    pub disable_error_reporting: bool,
    pub disable_feedback_command: bool,
    pub disable_feedback_survey: bool,
    pub disable_autoupdater: bool,
    pub disable_bug_command: bool,
}

impl Default for ClaudeConfig {
    fn default() -> Self {
        Self {
            executable: "claude".to_string(),
            extra_args: Vec::new(),
            auto_patch_settings: true,
            settings_path: None,
            skip_web_fetch_preflight: true,
            disable_nonessential_traffic: true,
            disable_telemetry: true,
            do_not_track: true,
            disable_error_reporting: true,
            disable_feedback_command: true,
            disable_feedback_survey: true,
            disable_autoupdater: true,
            disable_bug_command: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    pub adapter_match: String,
    pub allowed_dns: Vec<String>,
    pub tunnel_supports_ipv6: bool,
    pub proxy_url: String,
    pub force_remote_dns_socks: bool,
    pub no_proxy: String,
    pub extra_locked_executables: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Tun,
            adapter_match: "WireGuard".to_string(),
            allowed_dns: Vec::new(),
            tunnel_supports_ipv6: false,
            proxy_url: "socks5h://127.0.0.1:10808".to_string(),
            force_remote_dns_socks: true,
            no_proxy: "localhost,127.0.0.1,::1".to_string(),
            extra_locked_executables: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub blocked_countries: Vec<String>,
    pub geoip_dir: String,
    pub require_geoip_zones: bool,
    pub max_wfp_geo_filters: usize,
    pub require_country_match: bool,
    pub allow_datacenter_ip: bool,
    pub preflight_timeout_secs: u64,
    pub min_preflight_consensus: usize,
    pub block_quic_udp_443: bool,
    pub block_dot_853: bool,
    pub block_doh_known_ips: bool,
    pub block_stun_webrtc: bool,
    pub block_local_discovery: bool,
    pub block_ipv6_when_ipv4_only: bool,
    pub block_icmp_leaks: bool,
    pub block_ssh_in_proxy_mode: bool,
    pub extra_blocked_ports: Vec<u16>,
    pub kill_on_interface_change: bool,
    pub watchdog_poll_ms: u64,
    pub node_use_env_proxy: bool,
    pub isolate_git_config: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            blocked_countries: vec!["RU".to_string(), "BY".to_string()],
            geoip_dir: "geoip".to_string(),
            require_geoip_zones: false,
            max_wfp_geo_filters: 12_000,
            require_country_match: true,
            allow_datacenter_ip: true,
            preflight_timeout_secs: 10,
            min_preflight_consensus: 2,
            block_quic_udp_443: true,
            block_dot_853: true,
            block_doh_known_ips: true,
            block_stun_webrtc: true,
            block_local_discovery: true,
            block_ipv6_when_ipv4_only: true,
            block_icmp_leaks: true,
            block_ssh_in_proxy_mode: true,
            extra_blocked_ports: Vec::new(),
            kill_on_interface_change: true,
            watchdog_poll_ms: 2_000,
            node_use_env_proxy: true,
            isolate_git_config: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxy {
    pub scheme: String,
    pub effective_url: String,
    pub socket_addr: SocketAddr,
    pub is_loopback: bool,
    pub upgraded_to_socks5h: bool,
}

impl ShieldConfig {
    pub fn load_or_default(path: &Path) -> Result<(Self, bool)> {
        if !path.exists() {
            return Ok((Self::default(), false));
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok((cfg, true))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create config directory {}", parent.display())
            })?;
        }
        let rendered = toml::to_string_pretty(self).context("failed to serialize config")?;
        std::fs::write(path, rendered)
            .with_context(|| format!("failed to write config file {}", path.display()))?;
        Ok(())
    }

    pub fn resolved_profile(&self) -> ResolvedProfile {
        let tz = self
            .profile
            .timezone
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.preset.timezone())
            .to_string();
        let locale = self
            .profile
            .locale
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.preset.locale())
            .to_string();
        let country_code = self
            .profile
            .country_code
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.preset.country_code())
            .to_ascii_uppercase();
        let time_format = self
            .profile
            .time_format
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.preset.time_format())
            .to_string();
        let browser_path = if self.profile.browser_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.profile.browser_path.trim()))
        };

        ResolvedProfile {
            preset: self.preset,
            timezone: tz,
            locale,
            country_code,
            time_format,
            computer_name: self.profile.computer_name.clone(),
            username: self.profile.username.clone(),
            user_domain: self.profile.user_domain.clone(),
            git_author_name: self.profile.git_author_name.clone(),
            git_author_email: self.profile.git_author_email.clone(),
            browser_path,
        }
    }

    pub fn normalized_blocked_countries(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .security
            .blocked_countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn parse_proxy(&self) -> Result<ParsedProxy> {
        let raw = self.network.proxy_url.trim();
        let (scheme, rest) = raw
            .split_once("://")
            .with_context(|| format!("invalid proxy_url (missing scheme://): {raw}"))?;
        let scheme_lower = scheme.to_ascii_lowercase();
        let allowed = matches!(
            scheme_lower.as_str(),
            "socks5" | "socks5h" | "http" | "https"
        );
        if !allowed {
            bail!("unsupported proxy scheme '{scheme_lower}' (expected socks5, socks5h, http, https)");
        }

        // Strip any path/query suffix and optional userinfo when extracting host:port.
        let authority = rest.split('/').next().unwrap_or(rest);
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let socket_addr: SocketAddr = host_port.parse().with_context(|| {
            format!(
                "proxy_url must use a literal IP:port (got '{host_port}') so WFP can bind strictly without DNS resolution"
            )
        })?;

        let upgraded = scheme_lower == "socks5" && self.network.force_remote_dns_socks;
        let effective_scheme = if upgraded {
            "socks5h".to_string()
        } else {
            scheme_lower.clone()
        };
        let effective_url = if upgraded {
            format!("{effective_scheme}://{rest}")
        } else {
            raw.to_string()
        };

        Ok(ParsedProxy {
            scheme: effective_scheme,
            effective_url,
            socket_addr,
            is_loopback: socket_addr.ip().is_loopback(),
            upgraded_to_socks5h: upgraded,
        })
    }

    pub fn settings_path(&self) -> Result<PathBuf> {
        if let Some(ref custom) = self.claude.settings_path
            && !custom.trim().is_empty()
        {
            return Ok(PathBuf::from(custom.trim()));
        }
        let home = dirs::home_dir().context("could not determine user home directory")?;
        Ok(home.join(".claude").join("settings.json"))
    }

    pub fn validate(&self) -> Result<()> {
        let profile = self.resolved_profile();
        if profile.country_code.len() != 2
            || !profile.country_code.chars().all(|c| c.is_ascii_alphabetic())
        {
            bail!(
                "invalid country_code '{}' (expected ISO 3166-1 alpha-2)",
                profile.country_code
            );
        }
        let blocked = self.normalized_blocked_countries();
        if blocked.contains(&profile.country_code) {
            bail!(
                "target country_code '{}' cannot also be in blocked_countries",
                profile.country_code
            );
        }
        if self.claude.executable.trim().is_empty() {
            bail!("claude.executable cannot be empty");
        }
        if self.security.preflight_timeout_secs == 0 {
            bail!("security.preflight_timeout_secs must be > 0");
        }
        if self.security.min_preflight_consensus == 0 || self.security.min_preflight_consensus > 3 {
            bail!("security.min_preflight_consensus must be between 1 and 3");
        }
        match self.network.mode {
            NetworkMode::Tun => {
                if self.network.adapter_match.trim().is_empty() {
                    bail!("network.adapter_match cannot be empty in TUN mode");
                }
                for dns in &self.network.allowed_dns {
                    dns.parse::<std::net::IpAddr>()
                        .with_context(|| format!("invalid IP in network.allowed_dns: '{dns}'"))?;
                }
            }
            NetworkMode::Proxy => {
                let parsed = self.parse_proxy()?;
                if !parsed.is_loopback {
                    bail!(
                        "Mode B (proxy) requires a loopback proxy address (127.0.0.1 / ::1); got {}",
                        parsed.socket_addr
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = ShieldConfig::default();
        assert!(cfg.validate().is_ok());
        let profile = cfg.resolved_profile();
        assert_eq!(profile.timezone, "Europe/Berlin");
        assert_eq!(profile.country_code, "DE");
        assert_eq!(profile.time_format, "24-hour");
    }

    #[test]
    fn socks5_upgrades_to_socks5h_when_enabled() {
        let mut cfg = ShieldConfig::default();
        cfg.network.mode = NetworkMode::Proxy;
        cfg.network.proxy_url = "socks5://127.0.0.1:10808".to_string();
        cfg.network.force_remote_dns_socks = true;
        let parsed = cfg.parse_proxy().unwrap();
        assert!(parsed.upgraded_to_socks5h);
        assert_eq!(parsed.effective_url, "socks5h://127.0.0.1:10808");
        assert!(parsed.is_loopback);
    }

    #[test]
    fn proxy_rejects_non_loopback() {
        let mut cfg = ShieldConfig::default();
        cfg.network.mode = NetworkMode::Proxy;
        cfg.network.proxy_url = "socks5h://192.0.2.5:10808".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn preset_cannot_match_blocked_country() {
        let mut cfg = ShieldConfig::default();
        cfg.preset = LocationPreset::Custom;
        cfg.profile.country_code = Some("RU".to_string());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn example_config_parses_and_validates() {
        let text = include_str!("../config.example.toml");
        let cfg: ShieldConfig = toml::from_str(text).expect("config.example.toml should parse");
        cfg.validate().expect("config.example.toml should validate");
    }
}
