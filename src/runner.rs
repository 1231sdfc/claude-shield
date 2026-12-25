use crate::adapters::{AdapterInfo, resolve_adapter};
use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use crate::env_sanitize::{build_sanitized_env, capture_host_env, validate_browser_path};
use crate::geoip::GeoBlockList;
use crate::os_audit::{OsAuditReport, run_os_audit};
use crate::preflight::{
    PreflightReport, ensure_preflight_passed, format_preflight, run_preflight,
};
use crate::settings_patch::patch_settings;
use crate::watchdog::{spawn_interface_watchdog, verify_adapter_up};
use crate::wfp::{WfpPolicyPlan, build_policy_plan, discover_baseline_executables};
use anyhow::{Context, Result, bail};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct LaunchTarget {
    pub executable: PathBuf,
    pub prefix_args: Vec<String>,
    pub display_note: String,
}

#[derive(Debug, Clone)]
pub struct PreparedSession {
    pub adapter: Option<AdapterInfo>,
    pub proxy: Option<ParsedProxy>,
    pub local_bind_ip: Option<IpAddr>,
    pub allowed_dns: Vec<IpAddr>,
    pub geo: GeoBlockList,
    pub audit: OsAuditReport,
    pub launch_target: Option<LaunchTarget>,
    pub plan: WfpPolicyPlan,
    pub warnings: Vec<String>,
}

/// Resolve an executable name via PATH/PATHEXT. If it resolves to a `.cmd`/`.bat` shim
/// (common for npm-installed CLIs on Windows), wrap execution through `cmd.exe /c`.
pub fn resolve_launch_target(spec: &str) -> Result<LaunchTarget> {
    let raw = PathBuf::from(spec.trim());
    let found = if raw.is_file() {
        raw
    } else {
        find_in_path(spec.trim()).with_context(|| {
            format!("could not locate executable '{spec}' on PATH (configure claude.executable in config.toml)")
        })?
    };

    let ext = found
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "cmd" || ext == "bat" {
        let cmd_exe = std::env::var("COMSPEC")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        return Ok(LaunchTarget {
            executable: cmd_exe,
            prefix_args: vec!["/c".into(), found.to_string_lossy().into_owned()],
            display_note: format!("cmd shim -> {}", found.display()),
        });
    }

    Ok(LaunchTarget {
        executable: found.clone(),
        prefix_args: Vec::new(),
        display_note: found.display().to_string(),
    })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let has_ext = Path::new(name).extension().is_some();
    let pathext: Vec<String> = if has_ext {
        vec![String::new()]
    } else {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    };

    for dir in std::env::split_paths(&path_var) {
        for ext in &pathext {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn prepare_session(cfg: &ShieldConfig, require_target_exe: bool) -> Result<PreparedSession> {
    cfg.validate()?;
    let mut warnings = Vec::new();
    let audit = run_os_audit();

    let (adapter, proxy, local_bind_ip, allowed_dns) = match cfg.network.mode {
        NetworkMode::Tun => {
            let ad = resolve_adapter(&cfg.network.adapter_match)?;
            verify_adapter_up(&ad).with_context(|| {
                format!("Connect your VPN adapter '{}' before launching.", ad.friendly_name)
            })?;
            let bind_ip = ad.primary_ipv4().or_else(|| {
                if cfg.network.tunnel_supports_ipv6 {
                    ad.primary_ipv6()
                } else {
                    None
                }
            });
            if bind_ip.is_none() {
                bail!(
                    "matched adapter '{}' has no usable IP address for pre-flight binding",
                    ad.friendly_name
                );
            }
            let dns: Vec<IpAddr> = if !cfg.network.allowed_dns.is_empty() {
                cfg.network
                    .allowed_dns
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect()
            } else {
                ad.dns_servers.clone()
            };
            if dns.is_empty() {
                warnings.push(
                    "no explicit or adapter-advertised DNS servers found; all outbound port 53 traffic will be blocked for locked executables".into(),
                );
            }
            (Some(ad), None, bind_ip, dns)
        }
        NetworkMode::Proxy => {
            let p = cfg.parse_proxy()?;
            if p.upgraded_to_socks5h {
                warnings.push(format!(
                    "upgraded proxy URL from socks5:// to {} to prevent local DNS leaks",
                    p.effective_url
                ));
            }
            let dns: Vec<IpAddr> = cfg
                .network
                .allowed_dns
                .iter()
                .filter_map(|s| s.parse().ok())
                .filter(|ip: &IpAddr| ip.is_loopback())
                .collect();
            (None, Some(p), None, dns)
        }
    };

    let blocked_countries = cfg.normalized_blocked_countries();
    let geo = GeoBlockList::load_from_dir(Path::new(&cfg.security.geoip_dir), &blocked_countries)?;
    if !geo.missing_countries.is_empty() {
        let msg = format!(
            "GeoIP zone files missing for [{}] in '{}'; run `claude-shield --update-geoip` or place <cc>-aggregated.zone files there (pre-flight country gate still active)",
            geo.missing_countries.join(", "),
            cfg.security.geoip_dir
        );
        if cfg.security.require_geoip_zones {
            bail!("{msg} (require_geoip_zones = true)");
        }
        warnings.push(msg);
    }

    let profile = cfg.resolved_profile();
    if let Some(browser) = &profile.browser_path
        && !validate_browser_path(browser)
    {
        warnings.push(format!(
            "configured profile.browser_path does not exist: {}",
            browser.display()
        ));
    }

    let launch_target = match resolve_launch_target(&cfg.claude.executable) {
        Ok(t) => Some(t),
        Err(e) if !require_target_exe => {
            warnings.push(format!("target executable not resolved yet: {e}"));
            None
        }
        Err(e) => return Err(e),
    };

    let primary_path = launch_target
        .as_ref()
        .map(|t| t.executable.as_path())
        .unwrap_or_else(|| Path::new("claude.exe"));
    let mut app_paths = discover_baseline_executables(primary_path, &cfg.network.extra_locked_executables);
    let mut package_families = Vec::new();
    if cfg.desktop.protect_claude_desktop {
        let disc = crate::claude_desktop::discover_claude_desktop(cfg);
        package_families = disc.package_families;
        for extra in disc.executables {
            let lower = extra.to_string_lossy().to_ascii_lowercase();
            if !app_paths
                .iter()
                .any(|p| p.to_string_lossy().to_ascii_lowercase() == lower)
            {
                app_paths.push(extra);
            }
        }
    }
    let plan = build_policy_plan(
        cfg,
        adapter.as_ref().map(|a| a.luid),
        allowed_dns.clone(),
        proxy.clone(),
        app_paths,
        package_families,
        &geo,
    )?;

    Ok(PreparedSession {
        adapter,
        proxy,
        local_bind_ip,
        allowed_dns,
        geo,
        audit,
        launch_target,
        plan,
        warnings,
    })
}

pub async fn run_check_only(cfg: &ShieldConfig) -> Result<bool> {
    let prep = prepare_session(cfg, false)?;
    println!("=== claude-shield Check-Only ===");
    println!("OS Elevation: {}", if prep.audit.is_elevated { "ADMIN (OK)" } else { "NOT ELEVATED (WFP requires Admin)" });
    println!("{}", crate::os_audit::format_audit(&prep.audit));
    println!();
    for w in &prep.warnings {
        println!("[WARN] {w}");
    }
    println!();
    println!("{}", prep.plan.summarize());
    println!();
    let report: PreflightReport =
        run_preflight(cfg, prep.local_bind_ip, prep.proxy.as_ref()).await?;
    println!("{}", format_preflight(&report));
    Ok(report.passed)
}

#[cfg(windows)]
pub async fn run_supervised(cfg: &ShieldConfig, extra_cli_args: &[String]) -> Result<u32> {
    use crate::job::{JobEvent, JobSupervisor};
    use crate::wfp::live::WfpSession;

    let prep = prepare_session(cfg, true)?;
    if !prep.audit.is_elevated {
        bail!(
            "Administrator privileges are required to open a dynamic WFP session.\nRestart your terminal as Administrator and retry."
        );
    }
    for w in &prep.warnings {
        eprintln!("[claude-shield][WARN] {w}");
    }

    // 1. Pre-flight egress security gate strictly routed through VPN/Proxy.
    eprintln!("[claude-shield] Running pre-flight IP/ASN verification...");
    let preflight = run_preflight(cfg, prep.local_bind_ip, prep.proxy.as_ref()).await?;
    eprintln!("{}", format_preflight(&preflight));
    ensure_preflight_passed(&preflight)?;
    if let Some(exit_ip) = preflight.observed_ip
        && prep.geo.is_blocked(exit_ip)
    {
        bail!(
            "pre-flight observed exit IP {exit_ip} falls inside a loaded blocked-country CIDR range!"
        );
    }
    if preflight.datacenter_detected {
        eprintln!(
            "[claude-shield][ALERT] Exit IP appears to belong to a commercial datacenter/hosting ASN!"
        );
    }

    // 2. Patch ~/.claude/settings.json safely (backup written first).
    if cfg.claude.auto_patch_settings {
        let patch = patch_settings(cfg)?;
        eprintln!(
            "[claude-shield] Patched {} ({} keys){}",
            patch.settings_path.display(),
            patch.updated_keys.len(),
            patch
                .backup_path
                .as_ref()
                .map(|b| format!("; backup: {}", b.display()))
                .unwrap_or_default()
        );
    }

    // 3. Install dynamic WFP session atomically BEFORE spawning any child process.
    let mut wfp = WfpSession::install(&prep.plan)?;
    eprintln!(
        "[claude-shield] Dynamic WFP session active ({} filters, {} executables, {} allowed DNS IPs, {} geo prefixes).",
        wfp.total_filters_installed,
        prep.plan.app_paths.len(),
        prep.allowed_dns.len(),
        prep.geo.total_prefixes(),
    );

    // 4. Build sanitized environment (.env_clear equivalent in CreateProcessW).
    let host_env = capture_host_env();
    let clean_env = build_sanitized_env(cfg, prep.proxy.as_ref(), &host_env);

    // 5. Create Windows Job Object with KILL_ON_JOB_CLOSE + IOCP monitoring.
    let mut job = JobSupervisor::new()?;

    // 6. Start real-time Win32 interface watchdog (Mode A).
    let stop_watchdog = Arc::new(AtomicBool::new(false));
    let mut watchdog_rx = if let Some(ad) = &prep.adapter {
        Some(spawn_interface_watchdog(
            ad.luid,
            ad.ipv4_addrs.clone(),
            ad.ipv6_addrs.clone(),
            cfg.security.watchdog_poll_ms,
            stop_watchdog.clone(),
        ))
    } else {
        None
    };

    // 7. Spawn claude suspended -> assign to Job -> verify WFP locks executable -> resume.
    let target = prep.launch_target.expect("require_target_exe=true");
    let mut args = target.prefix_args.clone();
    args.extend(cfg.claude.extra_args.clone());
    args.extend(extra_cli_args.iter().cloned());
    let cwd = std::env::current_dir().ok();

    eprintln!("[claude-shield] Launching {} inside Job Object...", target.display_note);
    let root_pid = job.spawn_and_supervise(&target.executable, &args, cwd.as_deref(), &clean_env, |exe, pid| {
        if !wfp.is_path_locked(exe) {
            wfp.lock_executable(exe)?;
        }
        eprintln!("[claude-shield] PID {pid} locked in WFP & Job Object; resuming.");
        Ok(())
    })?;

    // 8. Monitor loop: Ctrl+C, watchdog trips, child process image discovery, root exit.
    let mut ctrl_c = Box::pin(tokio::signal::ctrl_c());
    let exit_code: u32 = loop {
        // Drain IOCP events without blocking long.
        while let Some(ev) = job.poll_event(0) {
            match ev {
                JobEvent::NewProcess {
                    pid,
                    image_path: Some(img),
                } => {
                    if !wfp.is_path_locked(&img) {
                        match wfp.lock_executable(&img) {
                            Ok(true) => {
                                eprintln!(
                                    "[claude-shield] Dynamically locked new child PID {pid}: {}",
                                    img.display()
                                );
                            }
                            Ok(false) => {}
                            Err(e) => {
                                eprintln!(
                                    "[claude-shield][ALERT] Failed to lock child PID {pid} ({}): {e:#}; triggering kill switch!",
                                    img.display()
                                );
                                let _ = wfp.engage_kill_switch();
                                job.terminate_all(2);
                            }
                        }
                    }
                }
                JobEvent::ExitProcess { pid } => {
                    if pid == root_pid {
                        eprintln!("[claude-shield] Root PID {pid} exited.");
                    }
                }
                JobEvent::AbnormalExit { pid } => {
                    eprintln!("[claude-shield][WARN] Supervised PID {pid} exited abnormally.");
                }
                JobEvent::ActiveProcessZero => {
                    break;
                }
                JobEvent::NewProcess {
                    pid: _,
                    image_path: None,
                } => {}
            }
        }

        if let Some(code) = job.try_wait_root() {
            eprintln!("[claude-shield] Root PID {root_pid} exited with code {code}.");
            break code;
        }

        if let Some(rx) = watchdog_rx.as_mut() {
            tokio::select! {
                _ = &mut ctrl_c => {
                    eprintln!("\n[claude-shield] Ctrl+C received; terminating Job Object tree...");
                    let _ = wfp.engage_kill_switch();
                    job.terminate_all(130);
                    break 130;
                }
                trip = rx.recv() => {
                    if let Some(t) = trip {
                        eprintln!(
                            "\n[claude-shield][KILL SWITCH] {} ({})",
                            t.reason, t.latency_note
                        );
                        if cfg.security.kill_on_interface_change {
                            let removed = wfp.engage_kill_switch().unwrap_or(0);
                            job.terminate_all(3);
                            eprintln!(
                                "[claude-shield][KILL SWITCH] Revoked {removed} WFP permit filters and terminated process tree."
                            );
                            break 3;
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        } else {
            tokio::select! {
                _ = &mut ctrl_c => {
                    eprintln!("\n[claude-shield] Ctrl+C received; terminating Job Object tree...");
                    let _ = wfp.engage_kill_switch();
                    job.terminate_all(130);
                    break 130;
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    };

    stop_watchdog.store(true, Ordering::Release);
    // Drop order: job terminates any remaining children first, then wfp closes dynamic session.
    drop(job);
    drop(wfp);
    Ok(exit_code)
}

#[cfg(not(windows))]
pub async fn run_supervised(_cfg: &ShieldConfig, _extra_cli_args: &[String]) -> Result<u32> {
    bail!("supervised WFP launching is only supported on Windows")
}
