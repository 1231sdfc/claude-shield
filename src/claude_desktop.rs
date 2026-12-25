use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Known official Claude Desktop MSIX Package Family Name on Windows.
pub const DEFAULT_CLAUDE_PFN: &str = "Claude_pzs8sxrjxfjjc";

/// Basenames associated with Claude Desktop, embedded Claude Code, and helper services.
const CLAUDE_PROCESS_NAMES: &[&str] = &[
    "claude.exe",
    "cowork-svc.exe",
    "github-mcp-server.exe",
    "claude-ssh-broker.exe",
    "claude-ssh-proxy.exe",
    "claude-ssh-askpass.exe",
    "chrome-native-host.exe",
];

#[derive(Debug, Clone, Default)]
pub struct DesktopDiscovery {
    pub package_families: Vec<String>,
    pub install_roots: Vec<PathBuf>,
    pub executables: Vec<PathBuf>,
    pub primary_desktop_exe: Option<PathBuf>,
    pub embedded_cli_exe: Option<PathBuf>,
    pub notes: Vec<String>,
}

/// Returns true for `%LOCALAPPDATA%\Microsoft\WindowsApps\*.exe` 0-byte NTFS App Execution Aliases
/// (not real binaries inside `C:\Program Files\WindowsApps\...`).
pub fn is_app_execution_alias(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains(r"\appdata\local\microsoft\windowsapps\")
}

/// Discover all Claude Desktop (MSIX + Squirrel), embedded Claude Code CLI, and helper executables.
pub fn discover_claude_desktop(cfg: &ShieldConfig) -> DesktopDiscovery {
    let mut out = DesktopDiscovery::default();
    let mut seen_exe = HashSet::<String>::new();
    let mut add_exe = |p: PathBuf, is_primary: bool| {
        if !p.is_file() || is_app_execution_alias(&p) {
            return;
        }
        let clean = strip_extended_prefix(&std::fs::canonicalize(&p).unwrap_or(p));
        let key = clean.to_string_lossy().to_ascii_lowercase();
        if seen_exe.insert(key) {
            if is_primary && out.primary_desktop_exe.is_none() {
                out.primary_desktop_exe = Some(clean.clone());
            }
            out.executables.push(clean);
        }
    };

    let mut families: Vec<String> = cfg
        .desktop
        .package_families
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if families.is_empty() {
        families.push(DEFAULT_CLAUDE_PFN.to_string());
    }
    out.package_families = families.clone();

    // 1. MSIX / Microsoft Store installs via Win32 AppModel + registry/filesystem fallback.
    let msix_roots = discover_msix_install_roots(&families);
    for root in msix_roots {
        out.install_roots.push(root.clone());
        let app_exe = root.join("app").join("claude.exe");
        if app_exe.is_file() {
            add_exe(app_exe, true);
        }
        let mut found = Vec::new();
        collect_exes_bounded(&root, 6, &mut found);
        for exe in found {
            add_exe(exe, false);
        }
    }

    // 2. Squirrel / standalone Windows installer (`%LOCALAPPDATA%\AnthropicClaude`).
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local_path = PathBuf::from(&local);
        let squirrel = local_path.join("AnthropicClaude");
        if squirrel.is_dir() {
            out.install_roots.push(squirrel.clone());
            let mut found = Vec::new();
            collect_exes_bounded(&squirrel, 5, &mut found);
            // Prefer highest app-* directory as primary desktop exe.
            found.sort();
            for exe in found.iter().rev() {
                let primary = exe
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("claude.exe"));
                add_exe(exe.clone(), primary);
            }
        }

        // Runtime-downloaded Claude Code / MCP binaries inside MSIX LocalCache.
        let pkgs_dir = local_path.join("Packages");
        if let Ok(entries) = std::fs::read_dir(&pkgs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("claude_") {
                    let roaming_claude = entry
                        .path()
                        .join("LocalCache")
                        .join("Roaming")
                        .join("Claude");
                    if roaming_claude.is_dir() {
                        let mut found = Vec::new();
                        collect_exes_bounded(&roaming_claude, 6, &mut found);
                        for exe in found {
                            add_exe(exe, false);
                        }
                    }
                }
            }
        }
    }

    // 3. Roaming `%APPDATA%\Claude` (downloaded claude-code helpers / MCP runtimes).
    if let Ok(appdata) = std::env::var("APPDATA") {
        let roaming = PathBuf::from(appdata).join("Claude");
        if roaming.is_dir() {
            let mut found = Vec::new();
            collect_exes_bounded(&roaming, 6, &mut found);
            for exe in found {
                add_exe(exe, false);
            }
        }
    }

    // 4. Native standalone Claude Code CLI (`%USERPROFILE%\.local\bin\claude.exe`).
    if let Some(home) = dirs::home_dir() {
        let native_cli = home.join(".local").join("bin").join("claude.exe");
        if native_cli.is_file() {
            out.embedded_cli_exe = Some(native_cli.clone());
            add_exe(native_cli, false);
        }
        let claude_dir = home.join(".claude");
        if claude_dir.is_dir() {
            let mut found = Vec::new();
            collect_exes_bounded(&claude_dir, 4, &mut found);
            for exe in found {
                add_exe(exe, false);
            }
        }
    }

    // 5. User-specified extra directories.
    for raw in &cfg.desktop.extra_desktop_dirs {
        let dir = PathBuf::from(raw);
        if dir.is_dir() {
            out.install_roots.push(dir.clone());
            let mut found = Vec::new();
            collect_exes_bounded(&dir, 5, &mut found);
            for exe in found {
                add_exe(exe, false);
            }
        } else if dir.is_file() {
            add_exe(dir, false);
        }
    }

    // 6. Include currently running Claude Desktop/Code processes and their descendant trees.
    for exe in discover_running_claude_tree_exes() {
        add_exe(exe, false);
    }

    if out.executables.is_empty() {
        out.notes
            .push("No Claude Desktop or native Claude Code executables discovered yet.".into());
    }
    out
}

/// Snapshot running Windows processes and return executable paths for any running Claude Desktop /
/// helper processes plus all of their spawned descendant processes (MCP servers, Node, Git, etc.).
#[cfg(windows)]
pub fn discover_running_claude_tree_exes() -> Vec<PathBuf> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut parent_to_children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut seeds: VecDeque<u32> = VecDeque::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                parent_to_children.entry(ppid).or_default().push(pid);

                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
                if CLAUDE_PROCESS_NAMES.iter().any(|n| *n == name) {
                    seeds.push_back(pid);
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = ptr::null::<u8>();
        CloseHandle(snap);
    }

    let mut visited = HashSet::<u32>::new();
    let mut paths = Vec::new();
    while let Some(pid) = seeds.pop_front() {
        if !visited.insert(pid) {
            continue;
        }
        if let Some(p) = crate::job::query_process_image_path(pid)
            && !is_app_execution_alias(&p)
        {
            paths.push(p);
        }
        if let Some(children) = parent_to_children.get(&pid) {
            for &child_pid in children {
                if !visited.contains(&child_pid) {
                    seeds.push_back(child_pid);
                }
            }
        }
    }
    paths
}

#[cfg(not(windows))]
pub fn discover_running_claude_tree_exes() -> Vec<PathBuf> {
    Vec::new()
}

/// Build safe Electron / Chromium command-line flags for launching Claude Desktop in Proxy mode.
pub fn build_electron_flags(cfg: &ShieldConfig, proxy: Option<&ParsedProxy>) -> Vec<String> {
    let mut flags = Vec::new();
    if cfg.desktop.electron_disable_quic || cfg.security.block_quic_udp_443 {
        flags.push("--disable-quic".to_string());
    }
    if cfg.desktop.electron_disable_webrtc_udp || cfg.security.block_stun_webrtc {
        flags.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
    }
    if cfg.network.mode == NetworkMode::Proxy
        && let Some(p) = proxy
    {
        // Chromium expects `socks5://` (not `socks5h://`) in --proxy-server;
        // --host-resolver-rules prevents local DNS lookups for remote hostnames.
        let chromium_url = p
            .effective_url
            .strip_prefix("socks5h://")
            .map(|rest| format!("socks5://{rest}"))
            .unwrap_or_else(|| p.effective_url.clone());
        flags.push(format!("--proxy-server={chromium_url}"));
        if cfg.network.force_remote_dns_socks && chromium_url.starts_with("socks5://") {
            let host = p.socket_addr.ip().to_string();
            flags.push(format!(
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {host} , EXCLUDE localhost , EXCLUDE 127.0.0.1"
            ));
        }
    }
    flags
}

/// Launch Claude Desktop explicitly with sanitized environment and Electron hardening flags.
pub fn launch_claude_desktop(cfg: &ShieldConfig, proxy: Option<&ParsedProxy>) -> Result<u32> {
    let disc = discover_claude_desktop(cfg);
    let exe = disc
        .primary_desktop_exe
        .context("Claude Desktop executable not found (checked MSIX WindowsApps and %LOCALAPPDATA%\\AnthropicClaude)")?;
    let flags = build_electron_flags(cfg, proxy);
    let host_env = crate::env_sanitize::capture_host_env();
    let clean_env = crate::env_sanitize::build_sanitized_env(cfg, proxy, &host_env);

    let mut cmd = std::process::Command::new(&exe);
    cmd.env_clear();
    for (k, v) in clean_env {
        cmd.env(k, v);
    }
    cmd.args(&flags);
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn Claude Desktop ({})", exe.display()))?;
    Ok(child.id())
}

/// Query installed MSIX package install roots for the given Package Family Names.
#[cfg(windows)]
fn discover_msix_install_roots(families: &[String]) -> Vec<PathBuf> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::Packaging::Appx::{
        GetPackagePathByFullName, GetPackagesByPackageFamily,
    };

    let mut roots = Vec::new();
    let mut seen = HashSet::<String>::new();
    let mut push_root = |p: PathBuf| {
        if !p.is_dir() {
            return;
        }
        let key = p.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            roots.push(p);
        }
    };

    for pfn in families {
        let pfn_w: Vec<u16> = pfn.encode_utf16().chain(std::iter::once(0)).collect();
        let mut count = 0u32;
        let mut buf_len = 0u32;
        let rc = unsafe {
            GetPackagesByPackageFamily(
                pfn_w.as_ptr(),
                &mut count,
                ptr::null_mut(),
                &mut buf_len,
                ptr::null_mut(),
            )
        };
        if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_SUCCESS) && count > 0 && buf_len > 0 {
            let mut ptrs: Vec<*mut u16> = vec![ptr::null_mut(); count as usize];
            let mut buf: Vec<u16> = vec![0; buf_len as usize];
            let rc2 = unsafe {
                GetPackagesByPackageFamily(
                    pfn_w.as_ptr(),
                    &mut count,
                    ptrs.as_mut_ptr(),
                    &mut buf_len,
                    buf.as_mut_ptr(),
                )
            };
            if rc2 == ERROR_SUCCESS {
                for i in 0..count as usize {
                    let full_ptr = ptrs[i];
                    if full_ptr.is_null() {
                        continue;
                    }
                    let mut path_len = 0u32;
                    let prc = unsafe {
                        GetPackagePathByFullName(full_ptr, &mut path_len, ptr::null_mut())
                    };
                    if prc == ERROR_INSUFFICIENT_BUFFER && path_len > 0 {
                        let mut pbuf = vec![0u16; path_len as usize];
                        if unsafe {
                            GetPackagePathByFullName(full_ptr, &mut path_len, pbuf.as_mut_ptr())
                        } == ERROR_SUCCESS
                        {
                            let end = pbuf.iter().position(|&c| c == 0).unwrap_or(pbuf.len());
                            let s = String::from_utf16_lossy(&pbuf[..end]);
                            push_root(PathBuf::from(s));
                        }
                    }
                }
            }
        }
    }

    // Fallback when running as a different/elevated context where per-user AppModel returns 0:
    // scan `C:\Program Files\WindowsApps\Claude_*` directly (readable when elevated).
    let winapps = Path::new(r"C:\Program Files\WindowsApps");
    if let Ok(entries) = std::fs::read_dir(winapps) {
        let prefixes: Vec<String> = families
            .iter()
            .filter_map(|pfn| pfn.split('_').next())
            .map(|p| format!("{}_", p.to_ascii_lowercase()))
            .collect();
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let suffix_match = families.iter().any(|pfn| {
                pfn.split_once('_')
                    .is_some_and(|(_, pub_id)| fname.ends_with(&pub_id.to_ascii_lowercase()))
            });
            if suffix_match && prefixes.iter().any(|pre| fname.starts_with(pre)) {
                push_root(entry.path());
            }
        }
    }

    roots
}

#[cfg(not(windows))]
fn discover_msix_install_roots(_families: &[String]) -> Vec<PathBuf> {
    Vec::new()
}

fn collect_exes_bounded(dir: &Path, max_depth: usize, out: &mut Vec<PathBuf>) {
    if max_depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_exes_bounded(&p, max_depth - 1, out);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && !is_app_execution_alias(&p)
        {
            out.push(p);
        }
    }
}

fn strip_extended_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}

#[allow(dead_code)]
pub fn ensure_desktop_discovered(disc: &DesktopDiscovery) -> Result<()> {
    if disc.executables.is_empty() && disc.package_families.is_empty() {
        bail!("no Claude Desktop packages or executables found");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_windowsapps_app_execution_aliases() {
        assert!(is_app_execution_alias(Path::new(
            r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\Claude.exe"
        )));
        assert!(!is_app_execution_alias(Path::new(
            r"C:\Program Files\WindowsApps\Claude_18.0_x64__pzs8sxrjxfjjc\app\claude.exe"
        )));
    }

    #[test]
    fn builds_electron_proxy_and_leak_flags() {
        let mut cfg = ShieldConfig::default();
        cfg.network.mode = NetworkMode::Proxy;
        cfg.network.proxy_url = "socks5://127.0.0.1:10808".into();
        let p = cfg.parse_proxy().unwrap();
        let flags = build_electron_flags(&cfg, Some(&p));
        assert!(flags.contains(&"--disable-quic".to_string()));
        assert!(flags.contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(flags.contains(&"--proxy-server=socks5://127.0.0.1:10808".to_string()));
        assert!(flags.iter().any(|f| f.starts_with("--host-resolver-rules=MAP * ~NOTFOUND")));
    }
}
