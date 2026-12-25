use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use crate::geoip::GeoBlockList;
use anyhow::{Context, Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Known public DNS-over-HTTPS (DoH) resolver IPv4 endpoints blocked on port 443
/// to prevent encrypted DNS bypass outside the configured resolver / proxy.
pub const KNOWN_DOH_V4: &[&str] = &[
    "1.1.1.1/32",
    "1.0.0.1/32",
    "8.8.8.8/32",
    "8.8.4.4/32",
    "9.9.9.9/32",
    "149.112.112.112/32",
    "208.67.222.222/32",
    "208.67.220.220/32",
    "94.140.14.14/32",
    "94.140.15.15/32",
    "76.76.2.0/32",
    "76.76.10.0/32",
];

pub const KNOWN_DOH_V6: &[&str] = &[
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
    "2620:fe::fe/128",
    "2620:fe::9/128",
    "2620:119:35::35/128",
    "2620:119:53::53/128",
    "2a10:50c0::ad1:ff/128",
    "2a10:50c0::ad2:ff/128",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleLayer {
    AuthConnectV4,
    AuthConnectV6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProtocol {
    Any,
    Tcp,
    Udp,
    IcmpV4,
    IcmpV6,
}

impl RuleProtocol {
    pub fn ip_proto(self) -> Option<u8> {
        match self {
            RuleProtocol::Any => None,
            RuleProtocol::Tcp => Some(6),
            RuleProtocol::Udp => Some(17),
            RuleProtocol::IcmpV4 => Some(1),
            RuleProtocol::IcmpV6 => Some(58),
        }
    }
}

#[derive(Debug, Clone)]
pub enum PortMatch {
    Any,
    Exact(u16),
    Range(u16, u16),
}

#[derive(Debug, Clone)]
pub enum RemoteMatch {
    Any,
    V4(Ipv4Net),
    V6(Ipv6Net),
}

#[derive(Debug, Clone)]
pub struct FilterSpec {
    pub name: String,
    pub layer: RuleLayer,
    pub weight: u8, // 0..=15 (FWP_UINT8) within our dedicated sublayer
    pub action: RuleAction,
    pub protocol: RuleProtocol,
    pub remote_port: PortMatch,
    pub remote_addr: RemoteMatch,
    pub local_interface_luid: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct WfpPolicyPlan {
    pub mode: NetworkMode,
    pub vpn_luid: Option<u64>,
    pub proxy: Option<ParsedProxy>,
    pub allowed_dns: Vec<IpAddr>,
    pub app_paths: Vec<PathBuf>,
    pub package_families: Vec<String>,
    pub specs: Vec<FilterSpec>,
    pub truncated_geo_filters: usize,
}

impl WfpPolicyPlan {
    pub fn summarize(&self) -> String {
        let permits = self
            .specs
            .iter()
            .filter(|s| s.action == RuleAction::Permit)
            .count();
        let blocks = self
            .specs
            .iter()
            .filter(|s| s.action == RuleAction::Block)
            .count();
        let mut lines = vec![format!(
            "WFP Dynamic Policy Plan | mode={} | apps={} | pkg_families={} | rules_per_target={} (permit={permits}, block={blocks}) | total_filters={}",
            self.mode,
            self.app_paths.len(),
            self.package_families.len(),
            self.specs.len(),
            (self.app_paths.len() + self.package_families.len()) * self.specs.len(),
        )];
        if let Some(luid) = self.vpn_luid {
            lines.push(format!("  Bound Interface LUID: 0x{luid:016x}"));
        }
        if let Some(p) = &self.proxy {
            lines.push(format!("  Bound Loopback Proxy: {} ({})", p.socket_addr, p.effective_url));
        }
        if !self.allowed_dns.is_empty() {
            lines.push(format!(
                "  Allowed DNS (port 53): {}",
                self.allowed_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.truncated_geo_filters > 0 {
            lines.push(format!(
                "  [WARN] {} GeoIP prefix(es) exceeded max_wfp_geo_filters cap",
                self.truncated_geo_filters
            ));
        }
        lines.push("  Locked Executables:".into());
        for p in &self.app_paths {
            lines.push(format!("    - {}", p.display()));
        }
        if !self.package_families.is_empty() {
            lines.push("  Locked MSIX Package Families (FWPM_CONDITION_ALE_PACKAGE_ID):".into());
            for pfn in &self.package_families {
                lines.push(format!("    - {pfn}"));
            }
        }
        lines.push("  Rule Summary (highest weight wins inside claude-shield sublayer):".into());
        // Group geo-block rules for concise display.
        let mut geo_v4 = 0usize;
        let mut geo_v6 = 0usize;
        for s in &self.specs {
            if s.name.starts_with("geo-block-v4") {
                geo_v4 += 1;
                continue;
            }
            if s.name.starts_with("geo-block-v6") {
                geo_v6 += 1;
                continue;
            }
            let act = match s.action {
                RuleAction::Permit => "PERMIT",
                RuleAction::Block => "BLOCK ",
            };
            let lyr = match s.layer {
                RuleLayer::AuthConnectV4 => "V4",
                RuleLayer::AuthConnectV6 => "V6",
            };
            let proto = match s.protocol {
                RuleProtocol::Any => "ANY",
                RuleProtocol::Tcp => "TCP",
                RuleProtocol::Udp => "UDP",
                RuleProtocol::IcmpV4 => "ICMP",
                RuleProtocol::IcmpV6 => "ICMP6",
            };
            let port = match s.remote_port {
                PortMatch::Any => "*".into(),
                PortMatch::Exact(p) => p.to_string(),
                PortMatch::Range(lo, hi) => format!("{lo}-{hi}"),
            };
            let addr = match s.remote_addr {
                RemoteMatch::Any => "*".into(),
                RemoteMatch::V4(n) => n.to_string(),
                RemoteMatch::V6(n) => n.to_string(),
            };
            let iface = s
                .local_interface_luid
                .map(|l| format!(" if=0x{l:x}"))
                .unwrap_or_default();
            lines.push(format!(
                "    w={:2} {act} {lyr} {proto:3} dst={addr} port={port}{iface}  ({})",
                s.weight, s.name
            ));
        }
        if geo_v4 > 0 || geo_v6 > 0 {
            lines.push(format!(
                "    w=15 BLOCK  V4/V6 ANY (geo-block CIDRs: {geo_v4} IPv4, {geo_v6} IPv6)"
            ));
        }
        lines.join("\n")
    }
}

/// Build the deterministic WFP filter specification shared between dry-run inspection,
/// unit tests, and live dynamic BFE installation.
///
/// Weight layout (inside ONE dedicated dynamic sublayer):
///   15: Hard Geo-Block (`RU`/`BY` CIDRs) [and dynamic kill-switch override]
///   14: Explicit allowed DNS (port 53) PERMIT
///   13: All other port 53 (DNS) BLOCK (V4 & V6)
///   12: Phase 2 protocol leak blocks (QUIC UDP/443, DoT 853, DoH IPs, STUN/WebRTC,
///       LLMNR/mDNS/NetBIOS/SMB, extra_blocked_ports)
///   11: Mode A loopback PERMIT (127.0.0.0/8, ::1/128) | Mode B exact loopback proxy TCP PERMIT
///   10: IPv6 egress BLOCK when Mode B or (!tunnel_supports_ipv6 && block_ipv6_when_ipv4_only)
///    9: Mode A interface PERMIT (`FWPM_CONDITION_IP_LOCAL_INTERFACE == vpn_luid`)
///    1: Default BLOCK ALL outbound V4 & V6 for every locked executable
pub fn build_policy_plan(
    cfg: &ShieldConfig,
    vpn_luid: Option<u64>,
    allowed_dns: Vec<IpAddr>,
    proxy: Option<ParsedProxy>,
    app_paths: Vec<PathBuf>,
    package_families: Vec<String>,
    geo: &GeoBlockList,
) -> Result<WfpPolicyPlan> {
    match cfg.network.mode {
        NetworkMode::Tun if vpn_luid.is_none() => {
            bail!("Mode A (TUN) policy plan requires a resolved vpn_luid")
        }
        NetworkMode::Proxy if proxy.is_none() => {
            bail!("Mode B (Proxy) policy plan requires a parsed loopback proxy")
        }
        _ => {}
    }

    let mut specs = Vec::new();
    let mut truncated_geo_filters = 0usize;

    // w=15: Hard geo-block CIDR rules
    let cap = cfg.security.max_wfp_geo_filters;
    let mut geo_added = 0usize;
    for (idx, net) in geo.v4.iter().enumerate() {
        if geo_added >= cap {
            truncated_geo_filters += 1;
            continue;
        }
        specs.push(FilterSpec {
            name: format!("geo-block-v4-{idx}"),
            layer: RuleLayer::AuthConnectV4,
            weight: 15,
            action: RuleAction::Block,
            protocol: RuleProtocol::Any,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::V4(*net),
            local_interface_luid: None,
        });
        geo_added += 1;
    }
    for (idx, net) in geo.v6.iter().enumerate() {
        if geo_added >= cap {
            truncated_geo_filters += 1;
            continue;
        }
        specs.push(FilterSpec {
            name: format!("geo-block-v6-{idx}"),
            layer: RuleLayer::AuthConnectV6,
            weight: 15,
            action: RuleAction::Block,
            protocol: RuleProtocol::Any,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::V6(*net),
            local_interface_luid: None,
        });
        geo_added += 1;
    }

    // w=14: Anti-DNS Leak — explicit PERMIT only to configured/adapter DNS IPs or loopback.
    for dns_ip in &allowed_dns {
        let iface = if dns_ip.is_loopback() {
            None
        } else {
            vpn_luid
        };
        if cfg.network.mode == NetworkMode::Proxy && !dns_ip.is_loopback() {
            continue;
        }
        let (layer, addr) = match dns_ip {
            IpAddr::V4(v4) => (RuleLayer::AuthConnectV4, RemoteMatch::V4(Ipv4Net::from(*v4))),
            IpAddr::V6(v6) => (RuleLayer::AuthConnectV6, RemoteMatch::V6(Ipv6Net::from(*v6))),
        };
        for proto in [RuleProtocol::Udp, RuleProtocol::Tcp] {
            specs.push(FilterSpec {
                name: format!("dns-allow-{dns_ip}-{proto:?}"),
                layer,
                weight: 14,
                action: RuleAction::Permit,
                protocol: proto,
                remote_port: PortMatch::Exact(53),
                remote_addr: addr.clone(),
                local_interface_luid: iface,
            });
        }
    }

    // In Proxy mode, permit DNS to 127.0.0.1 / ::1 only if user explicitly listed loopback in allowed_dns
    // (remote DNS resolution via socks5h:// / HTTP CONNECT avoids local DNS completely).
    // w=13: Block ALL other outbound UDP/TCP port 53 (V4 & V6).
    for (layer, label) in [
        (RuleLayer::AuthConnectV4, "v4"),
        (RuleLayer::AuthConnectV6, "v6"),
    ] {
        for (proto, plabel) in [(RuleProtocol::Udp, "udp"), (RuleProtocol::Tcp, "tcp")] {
            specs.push(FilterSpec {
                name: format!("dns-block-{label}-{plabel}-53"),
                layer,
                weight: 13,
                action: RuleAction::Block,
                protocol: proto,
                remote_port: PortMatch::Exact(53),
                remote_addr: RemoteMatch::Any,
                local_interface_luid: None,
            });
        }
    }

    // w=12: Phase 2 protocol leak blocks.
    fn push_both_layers(specs: &mut Vec<FilterSpec>, name: &str, proto: RuleProtocol, port: PortMatch) {
        for (layer, l) in [
            (RuleLayer::AuthConnectV4, "v4"),
            (RuleLayer::AuthConnectV6, "v6"),
        ] {
            specs.push(FilterSpec {
                name: format!("{name}-{l}"),
                layer,
                weight: 12,
                action: RuleAction::Block,
                protocol: proto,
                remote_port: port.clone(),
                remote_addr: RemoteMatch::Any,
                local_interface_luid: None,
            });
        }
    }

    if cfg.security.block_quic_udp_443 {
        push_both_layers(&mut specs, "block-quic-udp-443", RuleProtocol::Udp, PortMatch::Exact(443));
    }
    if cfg.security.block_dot_853 {
        push_both_layers(&mut specs, "block-dot-tcp-853", RuleProtocol::Tcp, PortMatch::Exact(853));
        push_both_layers(&mut specs, "block-dot-udp-853", RuleProtocol::Udp, PortMatch::Exact(853));
    }
    if cfg.security.block_doh_known_ips {
        for raw in KNOWN_DOH_V4 {
            let net: Ipv4Net = raw.parse().expect("static DoH v4 CIDR valid");
            for proto in [RuleProtocol::Tcp, RuleProtocol::Udp] {
                specs.push(FilterSpec {
                    name: format!("block-doh-{raw}-{proto:?}"),
                    layer: RuleLayer::AuthConnectV4,
                    weight: 12,
                    action: RuleAction::Block,
                    protocol: proto,
                    remote_port: PortMatch::Exact(443),
                    remote_addr: RemoteMatch::V4(net),
                    local_interface_luid: None,
                });
            }
        }
        for raw in KNOWN_DOH_V6 {
            let net: Ipv6Net = raw.parse().expect("static DoH v6 CIDR valid");
            for proto in [RuleProtocol::Tcp, RuleProtocol::Udp] {
                specs.push(FilterSpec {
                    name: format!("block-doh-{raw}-{proto:?}"),
                    layer: RuleLayer::AuthConnectV6,
                    weight: 12,
                    action: RuleAction::Block,
                    protocol: proto,
                    remote_port: PortMatch::Exact(443),
                    remote_addr: RemoteMatch::V6(net),
                    local_interface_luid: None,
                });
            }
        }
    }
    if cfg.security.block_stun_webrtc {
        push_both_layers(&mut specs, "block-stun-3478", RuleProtocol::Udp, PortMatch::Exact(3478));
        push_both_layers(&mut specs, "block-stun-5349", RuleProtocol::Udp, PortMatch::Exact(5349));
        push_both_layers(
            &mut specs,
            "block-stun-webrtc-19302-19309",
            RuleProtocol::Udp,
            PortMatch::Range(19302, 19309),
        );
    }
    if cfg.security.block_local_discovery {
        push_both_layers(&mut specs, "block-mdns-5353", RuleProtocol::Udp, PortMatch::Exact(5353));
        push_both_layers(&mut specs, "block-llmnr-5355", RuleProtocol::Udp, PortMatch::Exact(5355));
        push_both_layers(
            &mut specs,
            "block-netbios-137-139",
            RuleProtocol::Any,
            PortMatch::Range(137, 139),
        );
        push_both_layers(&mut specs, "block-smb-445", RuleProtocol::Tcp, PortMatch::Exact(445));
    }
    if cfg.security.block_icmp_leaks {
        specs.push(FilterSpec {
            name: "block-icmp-v4".into(),
            layer: RuleLayer::AuthConnectV4,
            weight: 12,
            action: RuleAction::Block,
            protocol: RuleProtocol::IcmpV4,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::Any,
            local_interface_luid: None,
        });
        specs.push(FilterSpec {
            name: "block-icmp-v6".into(),
            layer: RuleLayer::AuthConnectV6,
            weight: 12,
            action: RuleAction::Block,
            protocol: RuleProtocol::IcmpV6,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::Any,
            local_interface_luid: None,
        });
    }
    if cfg.network.mode == NetworkMode::Proxy && cfg.security.block_ssh_in_proxy_mode {
        push_both_layers(&mut specs, "block-ssh-22-proxy-mode", RuleProtocol::Tcp, PortMatch::Exact(22));
    }
    for &port in &cfg.security.extra_blocked_ports {
        push_both_layers(
            &mut specs,
            &format!("block-extra-port-{port}"),
            RuleProtocol::Any,
            PortMatch::Exact(port),
        );
    }

    // w=11: Loopback permit (Mode A: full loopback IPC for local MCP servers;
    // Mode B: STRICTLY the configured loopback proxy IP:port over TCP).
    match cfg.network.mode {
        NetworkMode::Tun => {
            specs.push(FilterSpec {
                name: "tun-allow-loopback-v4".into(),
                layer: RuleLayer::AuthConnectV4,
                weight: 11,
                action: RuleAction::Permit,
                protocol: RuleProtocol::Any,
                remote_port: PortMatch::Any,
                remote_addr: RemoteMatch::V4(Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap()),
                local_interface_luid: None,
            });
            specs.push(FilterSpec {
                name: "tun-allow-loopback-v6".into(),
                layer: RuleLayer::AuthConnectV6,
                weight: 11,
                action: RuleAction::Permit,
                protocol: RuleProtocol::Any,
                remote_port: PortMatch::Any,
                remote_addr: RemoteMatch::V6(Ipv6Net::from(Ipv6Addr::LOCALHOST)),
                local_interface_luid: None,
            });
        }
        NetworkMode::Proxy => {
            let p = proxy.as_ref().expect("checked above");
            let (layer, addr) = match p.socket_addr.ip() {
                IpAddr::V4(v4) => (RuleLayer::AuthConnectV4, RemoteMatch::V4(Ipv4Net::from(v4))),
                IpAddr::V6(v6) => (RuleLayer::AuthConnectV6, RemoteMatch::V6(Ipv6Net::from(v6))),
            };
            specs.push(FilterSpec {
                name: format!("proxy-allow-{}", p.socket_addr),
                layer,
                weight: 11,
                action: RuleAction::Permit,
                protocol: RuleProtocol::Tcp,
                remote_port: PortMatch::Exact(p.socket_addr.port()),
                remote_addr: addr,
                local_interface_luid: None,
            });
        }
    }

    // w=10: IPv6 leak block when running Proxy mode or IPv4-only TUN.
    if cfg.network.mode == NetworkMode::Proxy
        || (!cfg.network.tunnel_supports_ipv6 && cfg.security.block_ipv6_when_ipv4_only)
    {
        specs.push(FilterSpec {
            name: "block-ipv6-leak".into(),
            layer: RuleLayer::AuthConnectV6,
            weight: 10,
            action: RuleAction::Block,
            protocol: RuleProtocol::Any,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::Any,
            local_interface_luid: None,
        });
    }

    // w=9: Mode A VPN interface permit.
    if cfg.network.mode == NetworkMode::Tun {
        let luid = vpn_luid.expect("checked above");
        specs.push(FilterSpec {
            name: "tun-allow-vpn-v4".into(),
            layer: RuleLayer::AuthConnectV4,
            weight: 9,
            action: RuleAction::Permit,
            protocol: RuleProtocol::Any,
            remote_port: PortMatch::Any,
            remote_addr: RemoteMatch::Any,
            local_interface_luid: Some(luid),
        });
        if cfg.network.tunnel_supports_ipv6 {
            specs.push(FilterSpec {
                name: "tun-allow-vpn-v6".into(),
                layer: RuleLayer::AuthConnectV6,
                weight: 9,
                action: RuleAction::Permit,
                protocol: RuleProtocol::Any,
                remote_port: PortMatch::Any,
                remote_addr: RemoteMatch::Any,
                local_interface_luid: Some(luid),
            });
        }
    }

    // w=1: Default deny-all fallback for every locked executable on IPv4 & IPv6.
    specs.push(FilterSpec {
        name: "default-deny-v4".into(),
        layer: RuleLayer::AuthConnectV4,
        weight: 1,
        action: RuleAction::Block,
        protocol: RuleProtocol::Any,
        remote_port: PortMatch::Any,
        remote_addr: RemoteMatch::Any,
        local_interface_luid: None,
    });
    specs.push(FilterSpec {
        name: "default-deny-v6".into(),
        layer: RuleLayer::AuthConnectV6,
        weight: 1,
        action: RuleAction::Block,
        protocol: RuleProtocol::Any,
        remote_port: PortMatch::Any,
        remote_addr: RemoteMatch::Any,
        local_interface_luid: None,
    });

    Ok(WfpPolicyPlan {
        mode: cfg.network.mode,
        vpn_luid,
        proxy,
        allowed_dns,
        app_paths,
        package_families,
        specs,
        truncated_geo_filters,
    })
}

/// Resolve the baseline list of executables locked in WFP before spawning Claude.
pub fn discover_baseline_executables(primary: &Path, extras: &[String]) -> Vec<PathBuf> {
    let mut list = Vec::<PathBuf>::new();
    let mut push_unique = |p: PathBuf| {
        if !p.is_file() || crate::claude_desktop::is_app_execution_alias(&p) {
            return;
        }
        let canon = std::fs::canonicalize(&p).unwrap_or(p);
        // Strip \\?\ extended-length prefix for FwpmGetAppIdFromFileName0 compatibility.
        let s = canon.to_string_lossy();
        let cleaned = PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s));
        let lower = cleaned.to_string_lossy().to_ascii_lowercase();
        if !list
            .iter()
            .any(|existing| existing.to_string_lossy().to_ascii_lowercase() == lower)
        {
            list.push(cleaned);
        }
    };

    push_unique(primary.to_path_buf());

    // Lock standard toolchain & shell executables that Claude Code commonly spawns as children.
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let common_names = [
        "node.exe",
        "git.exe",
        "git-remote-https.exe",
        "git-remote-http.exe",
        "ssh.exe",
        "curl.exe",
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "python.exe",
        "python3.exe",
        "uv.exe",
        "bun.exe",
        "deno.exe",
        "wget.exe",
    ];
    for dir in std::env::split_paths(&path_var) {
        for name in common_names {
            push_unique(dir.join(name));
        }
    }

    // Standard System32 & Git for Windows locations even if not in trimmed PATH.
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let sys32 = Path::new(&sysroot).join("System32");
        for name in [
            "cmd.exe",
            "curl.exe",
            r"OpenSSH\ssh.exe",
            r"WindowsPowerShell\v1.0\powershell.exe",
        ] {
            push_unique(sys32.join(name));
        }
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let git_base = Path::new(&pf).join("Git");
        for rel in [
            r"cmd\git.exe",
            r"mingw64\bin\git.exe",
            r"mingw64\libexec\git-core\git-remote-https.exe",
            r"mingw64\libexec\git-core\git-remote-http.exe",
            r"usr\bin\ssh.exe",
            r"usr\bin\curl.exe",
            r"usr\bin\bash.exe",
        ] {
            push_unique(git_base.join(rel));
        }
    }

    for extra in extras {
        let p = PathBuf::from(extra);
        if p.is_file() {
            push_unique(p);
        } else {
            for dir in std::env::split_paths(&path_var) {
                push_unique(dir.join(extra));
            }
        }
    }

    list
}

#[cfg(windows)]
pub mod live {
    use super::*;
    use std::collections::HashSet;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_MATCH_EQUAL, FWP_MATCH_RANGE,
        FWP_RANGE_TYPE, FWP_RANGE0, FWP_SID, FWP_UINT8, FWP_UINT16, FWP_UINT64,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
        FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0,
        FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0,
    };
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    use windows_sys::Win32::Security::{FreeSid, PSID};
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
    use windows_sys::core::GUID;

    fn uuid_to_guid(u: uuid::Uuid) -> GUID {
        let (d1, d2, d3, d4) = u.as_fields();
        GUID {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: *d4,
        }
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Dynamic WFP firewall session. When dropped (or if the process crashes),
    /// Windows BFE automatically removes the sublayer and every installed filter.
    enum TargetIdentity {
        AppId(*mut FWP_BYTE_BLOB),
        PackageSid(PSID),
    }

    pub struct WfpSession {
        engine: HANDLE,
        sublayer_key: GUID,
        specs: Vec<FilterSpec>,
        locked_paths: HashSet<String>,
        permit_filter_ids: Vec<u64>,
        kill_switch_engaged: bool,
        pub package_sids_locked: usize,
        pub total_filters_installed: usize,
    }

    unsafe impl Send for WfpSession {}

    impl WfpSession {
        pub fn install(plan: &WfpPolicyPlan) -> Result<Self> {
            Self::install_inner(plan, false)
        }

        /// Install only BLOCK rules (fail-closed lock while VPN/proxy route is unavailable).
        pub fn install_block_only(plan: &WfpPolicyPlan) -> Result<Self> {
            Self::install_inner(plan, true)
        }

        fn install_inner(plan: &WfpPolicyPlan, block_only: bool) -> Result<Self> {
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let session_name = wide_nul("claude-shield dynamic WFP session");
            session.displayData.name = session_name.as_ptr() as *mut u16;
            session.txnWaitTimeoutInMSec = 5_000;

            let mut engine: HANDLE = ptr::null_mut();
            let rc = unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    ptr::null(),
                    &session,
                    &mut engine,
                )
            };
            if rc != ERROR_SUCCESS {
                bail!(
                    "FwpmEngineOpen0 failed (Win32 0x{rc:08x}). Ensure claude-shield is running as Administrator and BFE service is active."
                );
            }

            let sublayer_key = uuid_to_guid(uuid::Uuid::new_v4());
            let mut this = Self {
                engine,
                sublayer_key,
                specs: plan.specs.clone(),
                locked_paths: HashSet::new(),
                permit_filter_ids: Vec::new(),
                kill_switch_engaged: block_only,
                package_sids_locked: 0,
                total_filters_installed: 0,
            };

            // Atomic transaction: either sublayer + baseline filters install, or nothing does.
            let tx_rc = unsafe { FwpmTransactionBegin0(this.engine, 0) };
            if tx_rc != ERROR_SUCCESS {
                bail!("FwpmTransactionBegin0 failed: 0x{tx_rc:08x}");
            }

            let result = (|| -> Result<()> {
                let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
                sublayer.subLayerKey = this.sublayer_key;
                let sub_name = wide_nul("claude-shield-isolation");
                let sub_desc = wide_nul("Dynamic network isolation sublayer for Claude Desktop & Code");
                sublayer.displayData.name = sub_name.as_ptr() as *mut u16;
                sublayer.displayData.description = sub_desc.as_ptr() as *mut u16;
                sublayer.weight = 0xFF00;

                let sl_rc = unsafe { FwpmSubLayerAdd0(this.engine, &sublayer, ptr::null_mut()) };
                if sl_rc != ERROR_SUCCESS {
                    bail!("FwpmSubLayerAdd0 failed: 0x{sl_rc:08x}");
                }

                let mut app_errors = Vec::new();
                for path in &plan.app_paths {
                    if let Err(e) = this.add_rules_for_app_in_tx(path) {
                        app_errors.push(format!("{}: {e:#}", path.display()));
                    }
                }
                for pfn in &plan.package_families {
                    if let Err(e) = this.add_rules_for_package_family_in_tx(pfn) {
                        app_errors.push(format!("PFN {pfn}: {e:#}"));
                    }
                }
                if this.locked_paths.is_empty() && this.package_sids_locked == 0 {
                    bail!(
                        "failed to lock any executable or MSIX package family:\n{}",
                        app_errors.join("\n")
                    );
                }
                Ok(())
            })();

            match result {
                Ok(()) => {
                    let c_rc = unsafe { FwpmTransactionCommit0(this.engine) };
                    if c_rc != ERROR_SUCCESS {
                        unsafe { FwpmTransactionAbort0(this.engine) };
                        bail!("FwpmTransactionCommit0 failed: 0x{c_rc:08x}");
                    }
                    Ok(this)
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(this.engine) };
                    Err(e)
                }
            }
        }

        pub fn locked_app_count(&self) -> usize {
            self.locked_paths.len()
        }

        pub fn is_path_locked(&self, path: &Path) -> bool {
            let key = normalize_app_key(path);
            self.locked_paths.contains(&key)
        }

        /// Dynamically adds WFP filters for a newly spawned executable inside the Job Object.
        pub fn lock_executable(&mut self, path: &Path) -> Result<bool> {
            let key = normalize_app_key(path);
            if self.locked_paths.contains(&key) {
                return Ok(false);
            }
            if !path.is_file() {
                return Ok(false);
            }
            let tx_rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if tx_rc != ERROR_SUCCESS {
                bail!("FwpmTransactionBegin0 failed: 0x{tx_rc:08x}");
            }
            match self.add_rules_for_app_in_tx(path) {
                Ok(()) => {
                    let c_rc = unsafe { FwpmTransactionCommit0(self.engine) };
                    if c_rc != ERROR_SUCCESS {
                        unsafe { FwpmTransactionAbort0(self.engine) };
                        bail!("FwpmTransactionCommit0 failed: 0x{c_rc:08x}");
                    }
                    Ok(true)
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.engine) };
                    Err(e)
                }
            }
        }

        /// Atomically deletes all PERMIT filters in our sublayer so only BLOCK rules remain.
        pub fn engage_kill_switch(&mut self) -> Result<usize> {
            if self.kill_switch_engaged {
                return Ok(0);
            }
            let tx_rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if tx_rc != ERROR_SUCCESS {
                bail!("FwpmTransactionBegin0 (kill switch) failed: 0x{tx_rc:08x}");
            }
            let mut removed = 0usize;
            for id in self.permit_filter_ids.drain(..) {
                let rc = unsafe { FwpmFilterDeleteById0(self.engine, id) };
                if rc == ERROR_SUCCESS {
                    removed += 1;
                }
            }
            let c_rc = unsafe { FwpmTransactionCommit0(self.engine) };
            if c_rc != ERROR_SUCCESS {
                unsafe { FwpmTransactionAbort0(self.engine) };
                bail!("FwpmTransactionCommit0 (kill switch) failed: 0x{c_rc:08x}");
            }
            self.kill_switch_engaged = true;
            Ok(removed)
        }

        fn add_rules_for_app_in_tx(&mut self, path: &Path) -> Result<()> {
            if crate::claude_desktop::is_app_execution_alias(path) {
                return Ok(());
            }
            let clean_path = strip_extended_prefix(path);
            let path_w = wide_nul(&clean_path);
            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            let rc = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut app_id) };
            if rc != ERROR_SUCCESS || app_id.is_null() {
                bail!("FwpmGetAppIdFromFileName0 failed for '{clean_path}' (0x{rc:08x})");
            }

            let res = self.apply_specs_for_target(TargetIdentity::AppId(app_id), &clean_path);
            unsafe { FwpmFreeMemory0(&mut (app_id as *mut core::ffi::c_void)) };
            res?;
            self.locked_paths.insert(normalize_app_key(path));
            Ok(())
        }

        fn add_rules_for_package_family_in_tx(&mut self, pfn: &str) -> Result<()> {
            let pfn_w = wide_nul(pfn);
            let mut sid: PSID = ptr::null_mut();
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(pfn_w.as_ptr(), &mut sid) };
            if hr != 0 || sid.is_null() {
                bail!("DeriveAppContainerSidFromAppContainerName('{pfn}') failed: HRESULT 0x{hr:08x}");
            }
            let res = self.apply_specs_for_target(TargetIdentity::PackageSid(sid), pfn);
            unsafe {
                FreeSid(sid);
            }
            res?;
            self.package_sids_locked += 1;
            Ok(())
        }

        fn apply_specs_for_target(&mut self, target: TargetIdentity, label: &str) -> Result<()> {
            let mut added_here = 0usize;
            for spec in &self.specs {
                // When kill switch is already engaged, never add PERMIT filters for late children.
                if self.kill_switch_engaged && spec.action == RuleAction::Permit {
                    continue;
                }
                let id = unsafe {
                    add_single_filter(self.engine, self.sublayer_key, &target, spec)
                        .with_context(|| format!("filter '{}' for '{label}'", spec.name))?
                };
                if spec.action == RuleAction::Permit {
                    self.permit_filter_ids.push(id);
                }
                added_here += 1;
            }
            self.total_filters_installed += added_here;
            Ok(())
        }
    }

    impl Drop for WfpSession {
        fn drop(&mut self) {
            if !self.engine.is_null() {
                unsafe { FwpmEngineClose0(self.engine) };
                self.engine = ptr::null_mut();
            }
        }
    }

    unsafe fn add_single_filter(
        engine: HANDLE,
        sublayer_key: GUID,
        target: &TargetIdentity,
        spec: &FilterSpec,
    ) -> Result<u64> {
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(5);
        // Backing storage kept alive until FwpmFilterAdd0 returns.
        let mut v4_mask_box: Option<Box<FWP_V4_ADDR_AND_MASK>> = None;
        let mut v6_mask_box: Option<Box<FWP_V6_ADDR_AND_MASK>> = None;
        let mut luid_box: Option<Box<u64>> = None;
        let mut range_box: Option<Box<FWP_RANGE0>> = None;

        // Condition 1: application ID (Win32 EXE path) OR MSIX Package Family SID
        let mut c_app: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        match *target {
            TargetIdentity::AppId(app_id) => {
                c_app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                c_app.matchType = FWP_MATCH_EQUAL;
                c_app.conditionValue.r#type = windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE;
                c_app.conditionValue.Anonymous.byteBlob = app_id;
            }
            TargetIdentity::PackageSid(sid) => {
                c_app.fieldKey = FWPM_CONDITION_ALE_PACKAGE_ID;
                c_app.matchType = FWP_MATCH_EQUAL;
                c_app.conditionValue.r#type = FWP_SID;
                c_app.conditionValue.Anonymous.sid =
                    sid as *mut windows_sys::Win32::Security::SID;
            }
        }
        conds.push(c_app);

        // Condition 2: protocol
        if let Some(proto) = spec.protocol.ip_proto() {
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT8;
            c.conditionValue.Anonymous.uint8 = proto;
            conds.push(c);
        }

        // Condition 3: remote port
        match spec.remote_port {
            PortMatch::Any => {}
            PortMatch::Exact(port) => {
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_UINT16;
                c.conditionValue.Anonymous.uint16 = port;
                conds.push(c);
            }
            PortMatch::Range(lo, hi) => {
                let mut r: FWP_RANGE0 = unsafe { std::mem::zeroed() };
                r.valueLow.r#type = FWP_UINT16;
                r.valueLow.Anonymous.uint16 = lo;
                r.valueHigh.r#type = FWP_UINT16;
                r.valueHigh.Anonymous.uint16 = hi;
                let b = Box::new(r);
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                c.matchType = FWP_MATCH_RANGE;
                c.conditionValue.r#type = FWP_RANGE_TYPE;
                c.conditionValue.Anonymous.rangeValue = &*b as *const FWP_RANGE0 as *mut FWP_RANGE0;
                range_box = Some(b);
                conds.push(c);
            }
        }

        // Condition 4: remote IP address / CIDR
        match spec.remote_addr {
            RemoteMatch::Any => {}
            RemoteMatch::V4(net) => {
                // WFP expects host-byte-order u32 for FWP_V4_ADDR_AND_MASK.
                let b = Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(net.network()),
                    mask: u32::from(net.netmask()),
                });
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_V4_ADDR_MASK;
                c.conditionValue.Anonymous.v4AddrMask =
                    &*b as *const FWP_V4_ADDR_AND_MASK as *mut FWP_V4_ADDR_AND_MASK;
                v4_mask_box = Some(b);
                conds.push(c);
            }
            RemoteMatch::V6(net) => {
                let b = Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: net.network().octets(),
                    prefixLength: net.prefix_len(),
                });
                let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_V6_ADDR_MASK;
                c.conditionValue.Anonymous.v6AddrMask =
                    &*b as *const FWP_V6_ADDR_AND_MASK as *mut FWP_V6_ADDR_AND_MASK;
                v6_mask_box = Some(b);
                conds.push(c);
            }
        }

        // Condition 5: local interface LUID (Mode A)
        if let Some(luid) = spec.local_interface_luid {
            let b = Box::new(luid);
            let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = &*b as *const u64 as *mut u64;
            luid_box = Some(b);
            conds.push(c);
        }

        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.filterKey = uuid_to_guid(uuid::Uuid::new_v4());
        let fname = wide_nul(&spec.name);
        filter.displayData.name = fname.as_ptr() as *mut u16;
        filter.layerKey = match spec.layer {
            RuleLayer::AuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            RuleLayer::AuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        };
        filter.subLayerKey = sublayer_key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = spec.weight.min(15);
        filter.action.r#type = match spec.action {
            RuleAction::Permit => FWP_ACTION_PERMIT,
            RuleAction::Block => FWP_ACTION_BLOCK,
        };
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = conds.as_mut_ptr();

        let mut filter_id = 0u64;
        let rc = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id) };

        // Explicitly hold backing boxes until after FwpmFilterAdd0 completes.
        drop((v4_mask_box, v6_mask_box, luid_box, range_box));

        if rc != ERROR_SUCCESS {
            bail!("FwpmFilterAdd0 failed with Win32 0x{rc:08x}");
        }
        Ok(filter_id)
    }

    fn strip_extended_prefix(p: &Path) -> String {
        let s = p.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }

    fn normalize_app_key(p: &Path) -> String {
        strip_extended_prefix(p).to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geoip::parse_zone_text;

    #[test]
    fn tun_plan_has_correct_weight_hierarchy_and_ipv6_block() {
        let cfg = ShieldConfig::default();
        let (v4, v6) = parse_zone_text("198.51.100.0/24\n2001:db8::/32\n").unwrap();
        let geo = GeoBlockList {
            v4,
            v6,
            ..Default::default()
        };
        let plan = build_policy_plan(
            &cfg,
            Some(0x0006_0000_0000_0001),
            vec!["10.8.0.1".parse().unwrap()],
            None,
            vec![PathBuf::from(r"C:\Program Files\nodejs\node.exe")],
            vec!["Claude_pzs8sxrjxfjjc".to_string()],
            &geo,
        )
        .unwrap();

        assert!(plan.specs.iter().any(|s| s.name == "geo-block-v4-0" && s.weight == 15));
        assert!(plan.specs.iter().any(|s| s.name == "geo-block-v6-0" && s.weight == 15));
        assert!(
            plan.specs
                .iter()
                .any(|s| s.name.starts_with("dns-allow-10.8.0.1") && s.weight == 14)
        );
        assert!(plan.specs.iter().any(|s| s.name == "dns-block-v4-udp-53" && s.weight == 13));
        assert!(plan.specs.iter().any(|s| s.name == "block-quic-udp-443-v4" && s.weight == 12));
        assert!(plan.specs.iter().any(|s| s.name == "block-dot-tcp-853-v4" && s.weight == 12));
        assert!(plan.specs.iter().any(|s| s.name == "block-icmp-v4" && s.weight == 12));
        assert!(plan.specs.iter().any(|s| s.name == "block-icmp-v6" && s.weight == 12));
        assert!(plan.specs.iter().any(|s| s.name == "block-ipv6-leak" && s.weight == 10));
        assert!(plan.specs.iter().any(|s| s.name == "tun-allow-vpn-v4" && s.weight == 9));
        assert!(!plan.specs.iter().any(|s| s.name == "tun-allow-vpn-v6"));
        assert!(plan.specs.iter().any(|s| s.name == "default-deny-v4" && s.weight == 1));
        assert!(plan.specs.iter().any(|s| s.name == "default-deny-v6" && s.weight == 1));
    }

    #[test]
    fn proxy_plan_allows_only_exact_loopback_proxy_tcp() {
        let mut cfg = ShieldConfig::default();
        cfg.network.mode = NetworkMode::Proxy;
        cfg.network.proxy_url = "socks5h://127.0.0.1:10808".into();
        let parsed = cfg.parse_proxy().unwrap();
        let plan = build_policy_plan(
            &cfg,
            None,
            Vec::new(),
            Some(parsed),
            vec![PathBuf::from(r"C:\claude.exe")],
            Vec::new(),
            &GeoBlockList::default(),
        )
        .unwrap();

        let permits: Vec<&FilterSpec> = plan
            .specs
            .iter()
            .filter(|s| s.action == RuleAction::Permit)
            .collect();
        assert_eq!(permits.len(), 1);
        assert_eq!(permits[0].name, "proxy-allow-127.0.0.1:10808");
        assert_eq!(permits[0].protocol, RuleProtocol::Tcp);
        assert!(plan.specs.iter().any(|s| s.name == "block-ssh-22-proxy-mode-v4"));
    }
}
