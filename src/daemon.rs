use crate::adapters::{AdapterInfo, resolve_adapter};
use crate::claude_desktop::{discover_claude_desktop, discover_running_claude_tree_exes};
use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use crate::geoip::GeoBlockList;
use crate::os_audit::is_process_elevated;
use crate::preflight::run_preflight;
use crate::settings_patch::patch_settings;
use crate::watchdog::spawn_interface_watchdog;
use crate::wfp::{build_policy_plan, discover_baseline_executables};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const TASK_NAME: &str = "ClaudeShieldDaemon";
const DAEMON_MUTEX_NAME: &str = r"Local\ClaudeShieldDaemon_v1";
const STOP_EVENT_NAME: &str = r"Local\ClaudeShieldDaemonStop_v1";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub running: bool,
    pub state: String, // "starting" | "protecting" | "kill-switch" | "stopping"
    pub mode: String,
    pub config_path: String,
    pub adapter: Option<String>,
    pub proxy: Option<String>,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub datacenter_detected: bool,
    pub protected_executables: usize,
    pub package_sids_locked: usize,
    pub filters_installed: usize,
    pub last_event: String,
    pub updated_at: String,
}

pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("claude-shield")
}

pub fn log_path() -> PathBuf {
    state_dir().join("daemon.log")
}

pub fn status_path() -> PathBuf {
    state_dir().join("daemon.status.json")
}

pub fn append_log(msg: &str) {
    let dir = state_dir();
    let _ = fs::create_dir_all(&dir);
    let path = log_path();
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() > MAX_LOG_BYTES
    {
        let rotated = dir.join("daemon.log.prev");
        let _ = fs::rename(&path, rotated);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn write_status(status: &DaemonStatus) {
    let dir = state_dir();
    let _ = fs::create_dir_all(&dir);
    if let Ok(json) = serde_json::to_string_pretty(status) {
        let _ = fs::write(status_path(), json);
    }
}

pub fn read_status() -> Option<DaemonStatus> {
    let raw = fs::read_to_string(status_path()).ok()?;
    let mut s: DaemonStatus = serde_json::from_str(&raw).ok()?;
    s.running = is_daemon_running();
    Some(s)
}

#[cfg(windows)]
pub fn is_daemon_running() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = DAEMON_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            return false;
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        CloseHandle(h);
        exists
    }
}

#[cfg(not(windows))]
pub fn is_daemon_running() -> bool {
    false
}

#[cfg(windows)]
pub fn signal_stop_daemon() -> Result<()> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent};
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    let name: Vec<u16> = STOP_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if h.is_null() {
            bail!("daemon stop event not found (is claude-shield-daemon running?)");
        }
        let ok = SetEvent(h);
        CloseHandle(h);
        if ok == 0 {
            bail!("SetEvent failed: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn signal_stop_daemon() -> Result<()> {
    bail!("daemon control is only supported on Windows")
}

/// Register a hidden Windows Scheduled Task at user logon with highest privileges (no UAC popup on login).
#[cfg(windows)]
pub fn install_autostart(daemon_exe: &Path, config_path: &Path, start_now: bool) -> Result<()> {
    if !is_process_elevated() {
        bail!("Administrator privileges are required to register the elevated logon task '{TASK_NAME}'.");
    }
    if !daemon_exe.is_file() {
        bail!("daemon binary not found at {}", daemon_exe.display());
    }
    let abs_exe = fs::canonicalize(daemon_exe).unwrap_or_else(|_| daemon_exe.to_path_buf());
    let abs_cfg = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let work_dir = abs_exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_string_lossy()
        .replace('\'', "''");
    let exe_str = strip_extended(&abs_exe).replace('\'', "''");
    let cfg_str = strip_extended(&abs_cfg).replace('\'', "''");

    let script = format!(
        "$ErrorActionPreference = 'Stop';\n\
         $action = New-ScheduledTaskAction -Execute '{exe_str}' -Argument '--config \"{cfg_str}\"' -WorkingDirectory '{work_dir}';\n\
         $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME;\n\
         $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew;\n\
         $principal = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Highest;\n\
         Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Background WFP network-isolation guard for Claude Desktop and Claude Code' -Force | Out-Null;\n\
         {start_cmd}",
        start_cmd = if start_now {
            format!("Start-ScheduledTask -TaskName '{TASK_NAME}';")
        } else {
            String::new()
        }
    );

    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to execute PowerShell to register Scheduled Task")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("Register-ScheduledTask failed: {stderr}");
    }
    append_log(&format!(
        "Installed Scheduled Task '{TASK_NAME}' -> {exe_str} --config \"{cfg_str}\" (start_now={start_now})"
    ));
    Ok(())
}

#[cfg(not(windows))]
pub fn install_autostart(_daemon_exe: &Path, _config_path: &Path, _start_now: bool) -> Result<()> {
    bail!("autostart is only supported on Windows")
}

#[cfg(windows)]
pub fn uninstall_autostart() -> Result<()> {
    let _ = signal_stop_daemon();
    let script = format!(
        "$ErrorActionPreference = 'SilentlyContinue';\n\
         Stop-ScheduledTask -TaskName '{TASK_NAME}';\n\
         Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false;"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to execute PowerShell to remove Scheduled Task")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("Unregister-ScheduledTask failed: {stderr}");
    }
    append_log(&format!("Uninstalled Scheduled Task '{TASK_NAME}'"));
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_autostart() -> Result<()> {
    bail!("autostart is only supported on Windows")
}

fn strip_extended(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Collect target executables for 24/7 daemon mode.
/// By default locks only Claude Desktop (MSIX/Squirrel + helpers), native CLI, Package SID,
/// and `extra_locked_executables` so unrelated system-wide shells/git/python/node keep working.
fn gather_protected_apps(cfg: &ShieldConfig) -> (Vec<PathBuf>, Vec<String>) {
    let disc = discover_claude_desktop(cfg);
    let mut apps: Vec<PathBuf> = if cfg.desktop.lock_global_toolchain_in_daemon {
        let primary = disc
            .primary_desktop_exe
            .as_deref()
            .or(disc.embedded_cli_exe.as_deref())
            .unwrap_or_else(|| Path::new("claude.exe"));
        discover_baseline_executables(primary, &cfg.network.extra_locked_executables)
    } else {
        cfg.network
            .extra_locked_executables
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file() && !crate::claude_desktop::is_app_execution_alias(p))
            .collect()
    };
    for extra in disc.executables {
        let lower = extra.to_string_lossy().to_ascii_lowercase();
        if !apps
            .iter()
            .any(|p| p.to_string_lossy().to_ascii_lowercase() == lower)
        {
            apps.push(extra);
        }
    }
    (apps, disc.package_families)
}

/// Persistent headless background supervisor for Claude Desktop & Claude Code.
/// Keeps a dynamic WFP session alive continuously with fail-closed boot/drop protection
/// and automatic permit restoration once the VPN/proxy passes pre-flight verification.
#[cfg(windows)]
pub async fn run_daemon(config_path: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::{CreateEventW, CreateMutexW};

    // Single-instance guard.
    let mutex_w: Vec<u16> = DAEMON_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, mutex_w.as_ptr()) };
    if mutex.is_null() {
        bail!("CreateMutexW failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(mutex) };
        append_log("Another claude-shield-daemon instance is already running; exiting.");
        return Ok(());
    }

    let stop_w: Vec<u16> = STOP_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let stop_evt = unsafe { CreateEventW(std::ptr::null(), 1, 0, stop_w.as_ptr()) };

    let pid = std::process::id();
    let res = daemon_loop(config_path, pid, stop_evt).await;

    unsafe {
        if !stop_evt.is_null() {
            CloseHandle(stop_evt);
        }
        CloseHandle(mutex);
    }

    if let Err(e) = &res {
        append_log(&format!("FATAL daemon exit: {e:#}"));
    }
    res
}

#[cfg(windows)]
async fn daemon_loop(
    config_path: &Path,
    pid: u32,
    stop_evt: windows_sys::Win32::Foundation::HANDLE,
) -> Result<()> {
    use crate::wfp::live::WfpSession;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let (mut cfg, loaded) = ShieldConfig::load_or_default(config_path)?;
    let mut cfg_mtime = fs::metadata(config_path).and_then(|m| m.modified()).ok();
    append_log(&format!(
        "Daemon started (pid={pid}, config={}, loaded={loaded}, elevated={}, mode={}, preset={})",
        config_path.display(),
        is_process_elevated(),
        cfg.network.mode,
        cfg.preset
    ));
    if !is_process_elevated() {
        bail!("Administrator privileges are required for background WFP protection.");
    }

    if cfg.claude.auto_patch_settings {
        match patch_settings(&cfg) {
            Ok(p) => append_log(&format!(
                "Patched {} ({} keys)",
                p.settings_path.display(),
                p.updated_keys.len()
            )),
            Err(e) => append_log(&format!("WARN: settings.json patch failed: {e:#}")),
        }
    }

    let mut geo = GeoBlockList::load_from_dir(
        Path::new(&cfg.security.geoip_dir),
        &cfg.normalized_blocked_countries(),
    )?;
    if !geo.missing_countries.is_empty() {
        append_log(&format!(
            "WARN: GeoIP zone files missing for [{}]; pre-flight country check remains active",
            geo.missing_countries.join(", ")
        ));
    }

    let (mut app_paths, package_families) = gather_protected_apps(&cfg);
    append_log(&format!(
        "Discovered {} protected executable(s) and {} MSIX package family/ies: {:?}",
        app_paths.len(),
        package_families.len(),
        package_families
    ));

    let stop_check = || {
        !stop_evt.is_null() && unsafe { WaitForSingleObject(stop_evt, 0) } == WAIT_OBJECT_0
    };

    let mut status = DaemonStatus {
        pid,
        running: true,
        state: "starting".into(),
        mode: cfg.network.mode.to_string(),
        config_path: config_path.display().to_string(),
        adapter: None,
        proxy: None,
        exit_ip: None,
        exit_country: None,
        datacenter_detected: false,
        protected_executables: app_paths.len(),
        package_sids_locked: 0,
        filters_installed: 0,
        last_event: "initializing WFP".into(),
        updated_at: Utc::now().to_rfc3339(),
    };
    write_status(&status);

    // Install fail-closed block-only baseline immediately so nothing leaks before VPN/preflight succeeds.
    let mut active_wfp: Option<WfpSession> = None;
    let initial_dummy_luid = if cfg.network.mode == NetworkMode::Tun {
        Some(0u64)
    } else {
        None
    };
    let initial_proxy = if cfg.network.mode == NetworkMode::Proxy {
        cfg.parse_proxy().ok()
    } else {
        None
    };
    if let Ok(lock_plan) = build_policy_plan(
        &cfg,
        initial_dummy_luid,
        Vec::new(),
        initial_proxy,
        app_paths.clone(),
        package_families.clone(),
        &geo,
    ) {
        match WfpSession::install_block_only(&lock_plan) {
            Ok(session) => {
                status.state = "kill-switch".into();
                status.package_sids_locked = session.package_sids_locked;
                status.filters_installed = session.total_filters_installed;
                status.last_event = "fail-closed lock active; awaiting healthy route".into();
                status.updated_at = Utc::now().to_rfc3339();
                write_status(&status);
                active_wfp = Some(session);
                append_log(&format!(
                    "Installed initial fail-closed WFP lock ({} filters, {} pkg SIDs).",
                    status.filters_installed, status.package_sids_locked
                ));
            }
            Err(e) => append_log(&format!("WARN: initial fail-closed WFP install failed: {e:#}")),
        }
    }

    let mut last_wait_log = String::new();

    while !stop_check() {
        // Hot-reload config.toml if modified on disk (e.g., user changed preset/adapter in TUI).
        if maybe_reload_config(config_path, &mut cfg_mtime, &mut cfg, &mut geo) {
            last_wait_log.clear();
            status.mode = cfg.network.mode.to_string();
            status.last_event = format!("reloaded config.toml (preset={})", cfg.preset);
            status.updated_at = Utc::now().to_rfc3339();
            write_status(&status);
        }

        let retry = Duration::from_secs(cfg.desktop.daemon_retry_secs.max(2));
        let scan = Duration::from_secs(cfg.desktop.daemon_scan_secs.max(2));

        // Phase A: Acquire healthy route (adapter UP / proxy valid) and pass pre-flight gate.
        let route = resolve_active_route(&cfg);
        let (adapter_opt, proxy_opt, bind_ip, dns) = match route {
            Ok(r) => r,
            Err(reason) => {
                let msg = format!("Waiting for route: {reason}");
                status.state = "kill-switch".into();
                status.last_event = format!("route unavailable: {reason}");
                status.updated_at = Utc::now().to_rfc3339();
                write_status(&status);
                if msg != last_wait_log {
                    append_log(&msg);
                    last_wait_log = msg;
                }
                sleep_or_stop_or_config(retry, config_path, cfg_mtime, &stop_check).await;
                continue;
            }
        };

        let pf_res = tokio::select! {
            r = run_preflight(&cfg, bind_ip, proxy_opt.as_ref()) => Some(r),
            _ = wait_until_stop(&stop_check) => None,
        };
        let Some(pf_res) = pf_res else {
            break;
        };
        let pf = match pf_res {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("Pre-flight error: {e:#}");
                status.state = "kill-switch".into();
                status.last_event = format!("pre-flight error: {e:#}");
                status.updated_at = Utc::now().to_rfc3339();
                write_status(&status);
                if msg != last_wait_log {
                    append_log(&msg);
                    last_wait_log = msg;
                }
                sleep_or_stop_or_config(retry, config_path, cfg_mtime, &stop_check).await;
                continue;
            }
        };
        let ip_geo_blocked = pf.observed_ip.is_some_and(|ip| geo.is_blocked(ip));
        if !pf.passed || ip_geo_blocked {
            let reason = if ip_geo_blocked {
                "exit IP matched blocked GeoIP CIDR".into()
            } else {
                pf.failures.join("; ")
            };
            let msg = format!("Pre-flight failed (staying fail-closed): {reason}");
            status.state = "kill-switch".into();
            status.exit_ip = pf.observed_ip.map(|i| i.to_string());
            status.exit_country = pf.observed_country.clone();
            status.datacenter_detected = pf.datacenter_detected;
            status.last_event = format!("pre-flight blocked: {reason}");
            status.updated_at = Utc::now().to_rfc3339();
            write_status(&status);
            if msg != last_wait_log {
                append_log(&msg);
                last_wait_log = msg;
            }
            sleep_or_stop_or_config(retry, config_path, cfg_mtime, &stop_check).await;
            continue;
        }
        last_wait_log.clear();

        // Refresh app discovery right before installing active session.
        let (fresh_apps, fresh_pfns) = gather_protected_apps(&cfg);
        app_paths = fresh_apps;

        let plan = build_policy_plan(
            &cfg,
            adapter_opt.as_ref().map(|a| a.luid),
            dns,
            proxy_opt.clone(),
            app_paths.clone(),
            fresh_pfns,
            &geo,
        )?;

        // Zero-gap handoff: install new WFP session BEFORE dropping the old session.
        match WfpSession::install(&plan) {
            Ok(new_wfp) => {
                let old = active_wfp.replace(new_wfp);
                drop(old);
            }
            Err(e) => {
                append_log(&format!("ERROR: WfpSession::install failed: {e:#}"));
                sleep_or_stop_or_config(retry, config_path, cfg_mtime, &stop_check).await;
                continue;
            }
        }

        let wfp = active_wfp.as_mut().expect("just installed");
        status.state = "protecting".into();
        status.adapter = adapter_opt.as_ref().map(|a| a.friendly_name.clone());
        status.proxy = proxy_opt.as_ref().map(|p| p.effective_url.clone());
        status.exit_ip = pf.observed_ip.map(|i| i.to_string());
        status.exit_country = pf.observed_country.clone();
        status.datacenter_detected = pf.datacenter_detected;
        status.protected_executables = app_paths.len();
        status.package_sids_locked = wfp.package_sids_locked;
        status.filters_installed = wfp.total_filters_installed;
        status.last_event = format!(
            "active protection ({} filters, {} pkg SIDs)",
            wfp.total_filters_installed, wfp.package_sids_locked
        );
        status.updated_at = Utc::now().to_rfc3339();
        write_status(&status);
        append_log(&format!(
            "Protection ACTIVE: ip={} cc={} dc={} filters={} apps={} pkg_sids={}",
            status.exit_ip.as_deref().unwrap_or("-"),
            status.exit_country.as_deref().unwrap_or("-"),
            status.datacenter_detected,
            status.filters_installed,
            status.protected_executables,
            status.package_sids_locked
        ));

        // Phase B: Monitor watchdog + dynamic child discovery + config hot-reload.
        let stop_wd = Arc::new(AtomicBool::new(false));
        let mut wd_rx = adapter_opt.as_ref().map(|ad| {
            spawn_interface_watchdog(
                ad.luid,
                ad.ipv4_addrs.clone(),
                ad.ipv6_addrs.clone(),
                cfg.security.watchdog_poll_ms,
                stop_wd.clone(),
            )
        });

        let mut last_scan = std::time::Instant::now();
        let mut config_changed = false;
        while !stop_check() {
            if is_config_modified(config_path, cfg_mtime) {
                config_changed = true;
                break;
            }
            if last_scan.elapsed() >= scan {
                last_scan = std::time::Instant::now();
                let mut added_any = false;
                for exe in discover_running_claude_tree_exes() {
                    if !wfp.is_path_locked(&exe) {
                        match wfp.lock_executable(&exe) {
                            Ok(true) => {
                                added_any = true;
                                append_log(&format!(
                                    "Locked running Claude child executable: {}",
                                    exe.display()
                                ));
                            }
                            Ok(false) => {}
                            Err(e) => append_log(&format!(
                                "WARN: failed to lock {}: {e:#}",
                                exe.display()
                            )),
                        }
                    }
                }
                if added_any {
                    status.filters_installed = wfp.total_filters_installed;
                    status.protected_executables = wfp.locked_app_count();
                    status.updated_at = Utc::now().to_rfc3339();
                    write_status(&status);
                }
            }

            if let Some(rx) = wd_rx.as_mut() {
                tokio::select! {
                    trip = rx.recv() => {
                        if let Some(t) = trip {
                            let removed = wfp.engage_kill_switch().unwrap_or(0);
                            status.state = "kill-switch".into();
                            status.last_event = format!("kill-switch: {} (revoked {removed} permits)", t.reason);
                            status.updated_at = Utc::now().to_rfc3339();
                            write_status(&status);
                            append_log(&format!(
                                "KILL SWITCH TRIPPED: {} ({}) — revoked {removed} permit filters",
                                t.reason, t.latency_note
                            ));
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            } else {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        stop_wd.store(true, Ordering::Release);
        if stop_check() {
            break;
        }
        if !config_changed {
            sleep_or_stop_or_config(retry, config_path, cfg_mtime, &stop_check).await;
        }
    }

    status.running = false;
    status.state = "stopping".into();
    status.last_event = "clean shutdown".into();
    status.updated_at = Utc::now().to_rfc3339();
    write_status(&status);
    drop(active_wfp);
    append_log("Daemon stopped cleanly (dynamic WFP rules released).");
    Ok(())
}

#[cfg(not(windows))]
pub async fn run_daemon(_config_path: &Path) -> Result<()> {
    bail!("daemon mode is only supported on Windows")
}

fn is_config_modified(config_path: &Path, prev_mtime: Option<std::time::SystemTime>) -> bool {
    let cur = fs::metadata(config_path).and_then(|m| m.modified()).ok();
    cur != prev_mtime
}

fn maybe_reload_config(
    config_path: &Path,
    prev_mtime: &mut Option<std::time::SystemTime>,
    cfg: &mut ShieldConfig,
    geo: &mut GeoBlockList,
) -> bool {
    let cur = fs::metadata(config_path).and_then(|m| m.modified()).ok();
    if cur == *prev_mtime {
        return false;
    }
    *prev_mtime = cur;
    match ShieldConfig::load_or_default(config_path) {
        Ok((new_cfg, true)) => {
            *cfg = new_cfg;
            if let Ok(new_geo) = GeoBlockList::load_from_dir(
                Path::new(&cfg.security.geoip_dir),
                &cfg.normalized_blocked_countries(),
            ) {
                *geo = new_geo;
            }
            if cfg.claude.auto_patch_settings {
                let _ = patch_settings(cfg);
            }
            append_log(&format!(
                "Reloaded updated {} (preset={}, mode={}, adapter={}, require_country_match={})",
                config_path.display(),
                cfg.preset,
                cfg.network.mode,
                cfg.network.adapter_match,
                cfg.security.require_country_match
            ));
            true
        }
        Ok((_, false)) => false,
        Err(e) => {
            append_log(&format!(
                "WARN: failed to reload modified {}; keeping previous config: {e:#}",
                config_path.display()
            ));
            false
        }
    }
}

async fn wait_until_stop<F: Fn() -> bool>(stop_check: &F) {
    while !stop_check() {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn sleep_or_stop_or_config<F: Fn() -> bool>(
    dur: Duration,
    config_path: &Path,
    prev_mtime: Option<std::time::SystemTime>,
    stop_check: &F,
) {
    let deadline = std::time::Instant::now() + dur;
    while std::time::Instant::now() < deadline {
        if stop_check() || is_config_modified(config_path, prev_mtime) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn resolve_active_route(
    cfg: &ShieldConfig,
) -> Result<(Option<AdapterInfo>, Option<ParsedProxy>, Option<IpAddr>, Vec<IpAddr>)> {
    match cfg.network.mode {
        NetworkMode::Tun => {
            let ad = resolve_adapter(&cfg.network.adapter_match)?;
            if !ad.is_up {
                bail!("adapter '{}' is DOWN", ad.friendly_name);
            }
            let bind_ip = ad.primary_ipv4().or_else(|| {
                if cfg.network.tunnel_supports_ipv6 {
                    ad.primary_ipv6()
                } else {
                    None
                }
            });
            if bind_ip.is_none() {
                bail!("adapter '{}' has no usable IP address", ad.friendly_name);
            }
            let dns = if !cfg.network.allowed_dns.is_empty() {
                cfg.network
                    .allowed_dns
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect()
            } else {
                ad.dns_servers.clone()
            };
            Ok((Some(ad), None, bind_ip, dns))
        }
        NetworkMode::Proxy => {
            let p = cfg.parse_proxy()?;
            let dns = cfg
                .network
                .allowed_dns
                .iter()
                .filter_map(|s| s.parse().ok())
                .filter(|ip: &IpAddr| ip.is_loopback())
                .collect();
            Ok((None, Some(p), None, dns))
        }
    }
}
