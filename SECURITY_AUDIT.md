# Security & Network Leak Audit (`claude-shield`)

This document records the additional Windows OS, Node.js, Git, WFP, and official telemetry leak vectors identified during Phase 2 research, along with the concrete defenses implemented in `claude-shield` and known architectural limits.

> **Scope note:** This audit covers defensive network isolation, OS/process leak prevention, and official Claude Code privacy configuration. It intentionally excludes anti-fraud/anti-bot evasion, Win32 API hook DLL injection, and device-fingerprint rotation.

---

## 1. Additional Vulnerabilities Identified & Implemented Hardening

### A. Windows `Dnscache` (`svchost.exe`) & Smart Multi-Homed Name Resolution (SMHNR)
- **Risk:** On Windows, standard `getaddrinfo()` calls do **not** send UDP/53 packets directly from `claude.exe` or `node.exe`. They go over RPC/ALPC to the OS `Dnscache` service (`svchost.exe`). With SMHNR enabled (default on Windows 10/11), `Dnscache` broadcasts DNS lookups across *all* active adapters in parallel and accepts the fastest answer, leaking DNS queries to physical ISP DNS servers even when a VPN is connected.
- **Mitigations implemented:**
  - Per-process WFP rules block outbound UDP/TCP port `53` for locked executables except explicitly allowed VPN/loopback DNS IPs (`w=14` permit, `w=13` block-all).
  - Mode B (Proxy) automatically upgrades `socks5://` to `socks5h://` (`force_remote_dns_socks = true`) so HTTP/SOCKS clients perform hostname resolution remotely at the proxy instead of locally via `Dnscache`.
  - Read-only `os_audit.rs` inspects `DisableSmartNameResolution`, `DisableParallelAandAAAA`, `EnableMulticast` (LLMNR), `DisableWPAD`, and `Tcpip6\Parameters\DisabledComponents` and reports actionable remediation without silently modifying `HKLM`.

### B. QUIC (UDP/443), DoT (853), DoH Resolver IPs, and STUN/WebRTC UDP Bypasses
- **Risk:** Explicit HTTP/HTTPS proxies (`HTTP_PROXY`/`HTTPS_PROXY`) only tunnel TCP. Applications or libraries negotiating HTTP/3 (QUIC over UDP/443), encrypted DNS (DoT port 853 or hardcoded DoH HTTPS endpoints), or WebRTC/STUN probes (UDP 3478, 5349, 19302–19309) can bypass TCP proxies or DNS rules.
- **Mitigations implemented (`w=12` in `src/wfp.rs`):**
  - Blocks outbound UDP port `443` (QUIC / HTTP/3) on both IPv4 and IPv6.
  - Blocks outbound TCP & UDP port `853` (DNS-over-TLS / DoQ).
  - Blocks TCP & UDP port `443` to well-known public DoH resolver IPs (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`, `208.67.220.220`, `94.140.14.14`, `94.140.15.15`, `76.76.2.0`, `76.76.10.0` plus IPv6 equivalents).
  - Blocks UDP `3478`, `5349`, and `19302–19309` (STUN/TURN/WebRTC).

### C. Local Multicast Discovery & SMB/NetBIOS Exposure
- **Risk:** Short or mistyped hostnames cause Windows name resolution fallbacks to mDNS (`UDP/5353`), LLMNR (`UDP/5355`), and NetBIOS (`137–139`), exposing lookups on the local LAN and risking LLMNR/NTLM credential relay attacks.
- **Mitigations implemented (`w=12`):**
  - Blocks mDNS (`UDP/5353`), LLMNR (`UDP/5355`), NetBIOS (`137–139`), and SMB (`TCP/445`) on both IPv4 and IPv6 for supervised executables.

### D. IPv6 Dual-Stack & Legacy Transition Tunnel Leaks
- **Risk:** Windows prefers IPv6 over IPv4. If a VPN tunnel only assigns IPv4 (or in Proxy mode where the proxy is loopback IPv4), Happy Eyeballs in Node.js (`dns.lookup()` family `0`) can send unproxied IPv6 traffic out the physical adapter.
- **Mitigations implemented:**
  - `block_ipv6_when_ipv4_only = true` installs a `w=10` `FWPM_LAYER_ALE_AUTH_CONNECT_V6` block-all rule whenever running Mode B or an IPv4-only TUN interface.
  - `os_audit.rs` checks `Tcpip6\Parameters\DisabledComponents` for Teredo/ISATAP/6to4 exposure.

### E. ICMP Side-Channel Leaks Around Port-Based Rules
- **Risk:** WFP rules keyed on TCP/UDP ports do not match ICMPv4 (IP protocol `1`) or ICMPv6 (IP protocol `58`).
- **Mitigations implemented (`block_icmp_leaks = true`):**
  - Adds explicit `w=12` `BLOCK` rules for IP protocol `1` (`AUTH_CONNECT_V4`) and protocol `58` (`AUTH_CONNECT_V6`).

### F. Git & SSH Proxy-Bypass / Agent / Config Leakage
- **Risk:** Child `git` invocations inherit `~/.gitconfig` (personal emails, credential helpers, `http.proxy` overrides) and ambient `SSH_AUTH_SOCK`/`GIT_SSH_COMMAND`. Furthermore, `git` over `ssh://` (`TCP/22`) bypasses `HTTP_PROXY`/`HTTPS_PROXY` completely in Proxy mode.
- **Mitigations implemented:**
  - `env_sanitize.rs` sets `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`, `GIT_TERMINAL_PROMPT=0`, and neutral `GIT_AUTHOR_*` / `GIT_COMMITTER_*`.
  - Strips `SSH_AUTH_SOCK`, `GIT_SSH`, and `GIT_SSH_COMMAND` when `isolate_git_config = true`.
  - `block_ssh_in_proxy_mode = true` blocks outbound `TCP/22` in Mode B.

### G. Node.js Proxy & Runtime Hygiene
- **Risk:** Historically, Node.js `fetch()` (undici) and `node:http`/`node:https` ignored `HTTP_PROXY`/`HTTPS_PROXY` unless explicitly opted in. Also, inherited `NODE_OPTIONS` can inject `--inspect` listeners or unintended `--require` hooks.
- **Mitigations implemented:**
  - Sets `NODE_USE_ENV_PROXY=1` and `npm_config_proxy`/`npm_config_https_proxy` in Mode B, and sets both uppercase and lowercase `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`.
  - Explicitly removes `NODE_OPTIONS` from the sanitized child environment.
- **Host environment finding:** Node.js `v22.20.0` was detected on this machine during build verification. Native `NODE_USE_ENV_PROXY=1` support landed in **Node.js v22.21.0+** and **v24.0.0+**. Upgrade Node.js to `>= 22.21.0` (or `24.x`) if relying on `NODE_USE_ENV_PROXY=1` inside Proxy mode (WFP still blocks direct WAN egress either way).

### H. Official Claude Code Telemetry & Feature-Flag Coupling
- **Research finding:** Setting `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` is the official master opt-out switch disabling telemetry (usage metrics), error reporting, auto-updates, release notes checks, `/feedback` / `/bug`, and remote feature-flag evaluation. Public GitHub issues (`#34178`, `#47558`, `#58383`) note that disabling non-essential traffic also disables remote GrowthBook feature-flag fetches, which can cause some experimental or staged features to fall back to defaults.
- **Mitigations implemented:** Individual boolean toggles are exposed in `config.toml` (`disable_nonessential_traffic`, `disable_telemetry`, `do_not_track`, `disable_error_reporting`, `disable_feedback_command`, `disable_feedback_survey`, `disable_autoupdater`, `disable_bug_command`) and mirrored into both the sanitized environment and `~/.claude/settings.json` (`env` block).

---

## 2. Known Architectural Limits (Honest Residual Risks)

1. **Dynamic child-image WFP race window:** Windows WFP `FWPM_CONDITION_ALE_APP_ID` matches exact executable paths rather than process tree inheritance. `claude-shield` pre-registers the baseline toolchain (`claude`, `node.exe`, `git.exe`, `git-remote-https.exe`, `ssh.exe`, `curl.exe`, `powershell.exe`, `pwsh.exe`, `cmd.exe`, `python.exe`, `bun.exe`, `deno.exe`, `wget.exe`, plus `extra_locked_executables`), locks the root process while `CREATE_SUSPENDED`, and subscribes to `JOB_OBJECT_MSG_NEW_PROCESS` via IOCP to lock unexpected child binaries dynamically. However, an *unknown* child executable not in the baseline list could attempt a brief packet before the IOCP message is processed. True zero-window confinement for arbitrary unknown executables requires a kernel-mode callout driver or AppContainer/VM isolation.
2. **Raw sockets / lower WFP layers:** `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` covers standard sockets and ICMPv4/v6 connections, but does not inspect raw packet injection below ALE. That requires a signed kernel callout driver (`FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` / `IPPACKET`).
3. **Host OS DNS cache:** Blocked or attempted OS `getaddrinfo()` lookups can still leave entries in the Windows DNS Client cache (`ipconfig /displaydns`). Use `socks5h://` Proxy mode or harden SMHNR/LLMNR at the OS policy level.
4. **Hard Geo-Block requires zone files:** `blocked_countries = ["RU", "BY"]` is always enforced by the pre-flight IP/country gate. Kernel-level WFP CIDR blocking activates when zone files exist in `geoip/` (run `claude-shield --update-geoip` or supply aggregated `.zone` files). Set `require_geoip_zones = true` to fail closed when zone files are absent.
5. **Dual-event watchdog behavior:** `NotifyIpInterfaceChange` and `NotifyAddrChange` wake the watchdog immediately upon OS network events (`<5ms` notification path), triggering atomic deletion of all WFP `PERMIT` filters and `TerminateJobObject`. Note that a physical packet already enqueued in the NIC ring buffer before notification fires cannot be recalled from user mode.
