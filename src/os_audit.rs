use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FindingLevel {
    Pass,
    Warn,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub check: &'static str,
    pub level: FindingLevel,
    pub summary: String,
    pub remediation: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct OsAuditReport {
    pub is_elevated: bool,
    pub findings: Vec<AuditFinding>,
}

/// Checks Administrator elevation and reads Windows registry settings associated with
/// common OS-level DNS/routing leak vectors (read-only; never modifies HKLM).
#[cfg(windows)]
pub fn run_os_audit() -> OsAuditReport {
    let is_elevated = is_process_elevated();
    let mut findings = Vec::new();

    findings.push(if is_elevated {
        AuditFinding {
            check: "Elevation",
            level: FindingLevel::Pass,
            summary: "Running with Administrator privileges (required for WFP).".into(),
            remediation: "None.",
        }
    } else {
        AuditFinding {
            check: "Elevation",
            level: FindingLevel::Warn,
            summary: "Not elevated; WFP dynamic kill switch cannot be installed.".into(),
            remediation: "Restart claude-shield from an elevated Administrator terminal.",
        }
    });

    // Smart Multi-Homed Name Resolution (SMHNR)
    match read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "DisableSmartNameResolution",
    ) {
        Some(1) => findings.push(AuditFinding {
            check: "SMHNR",
            level: FindingLevel::Pass,
            summary: "DisableSmartNameResolution = 1 (parallel multi-adapter DNS disabled).".into(),
            remediation: "None.",
        }),
        val => findings.push(AuditFinding {
            check: "SMHNR",
            level: FindingLevel::Warn,
            summary: format!(
                "SMHNR not disabled (value={val:?}); OS Dnscache may query physical adapter DNS in parallel."
            ),
            remediation: "Set HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DisableSmartNameResolution = 1 (DWORD).",
        }),
    }

    // Parallel A/AAAA resolution
    match read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "DisableParallelAandAAAA",
    ) {
        Some(1) => findings.push(AuditFinding {
            check: "Parallel A/AAAA",
            level: FindingLevel::Pass,
            summary: "DisableParallelAandAAAA = 1.".into(),
            remediation: "None.",
        }),
        val => findings.push(AuditFinding {
            check: "Parallel A/AAAA",
            level: FindingLevel::Info,
            summary: format!("DisableParallelAandAAAA not set (value={val:?})."),
            remediation: "Optionally set DisableParallelAandAAAA = 1 under Dnscache\\Parameters.",
        }),
    }

    // LLMNR multicast resolution
    match read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    ) {
        Some(0) => findings.push(AuditFinding {
            check: "LLMNR",
            level: FindingLevel::Pass,
            summary: "LLMNR disabled via policy (EnableMulticast = 0).".into(),
            remediation: "None.",
        }),
        val => findings.push(AuditFinding {
            check: "LLMNR",
            level: FindingLevel::Warn,
            summary: format!(
                "LLMNR not disabled via policy (value={val:?}); WFP blocks UDP 5355 for supervised apps, but OS Dnscache may still multicast."
            ),
            remediation: "Set HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast = 0 (DWORD).",
        }),
    }

    // WPAD auto-discovery
    match read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
        "DisableWPAD",
    ) {
        Some(1) => findings.push(AuditFinding {
            check: "WPAD",
            level: FindingLevel::Pass,
            summary: "WinHttp DisableWPAD = 1.".into(),
            remediation: "None.",
        }),
        val => findings.push(AuditFinding {
            check: "WPAD",
            level: FindingLevel::Info,
            summary: format!("WinHttp DisableWPAD not set (value={val:?})."),
            remediation: "Optionally set DisableWPAD = 1 under WinHttp Internet Settings.",
        }),
    }

    // IPv6 transition tunnels (DisabledComponents bitmask in Tcpip6)
    let tc6 = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "DisabledComponents",
    );
    match tc6 {
        Some(v) if (v & 0x01) != 0 || (v & 0xFF) == 0xFF => findings.push(AuditFinding {
            check: "IPv6 Transition",
            level: FindingLevel::Pass,
            summary: format!("Tcpip6 DisabledComponents = 0x{v:02x} (transition tunnels restricted)."),
            remediation: "None.",
        }),
        val => findings.push(AuditFinding {
            check: "IPv6 Transition",
            level: FindingLevel::Info,
            summary: format!(
                "Teredo/ISATAP/6to4 not explicitly masked in Tcpip6 DisabledComponents ({val:?})."
            ),
            remediation: "Check `netsh interface teredo show state` and disable unused transition tunnels.",
        }),
    }

    OsAuditReport {
        is_elevated,
        findings,
    }
}

#[cfg(not(windows))]
pub fn run_os_audit() -> OsAuditReport {
    OsAuditReport {
        is_elevated: false,
        findings: Vec::new(),
    }
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(windows)]
fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut hkey: HKEY = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut data_type = 0u32;
        let mut data = 0u32;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            ptr::null(),
            &mut data_type,
            &mut data as *mut u32 as *mut u8,
            &mut data_len,
        );
        RegCloseKey(hkey);
        if rc == ERROR_SUCCESS && data_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

pub fn format_audit(report: &OsAuditReport) -> String {
    let mut out = Vec::new();
    for f in &report.findings {
        let tag = match f.level {
            FindingLevel::Pass => "PASS",
            FindingLevel::Warn => "WARN",
            FindingLevel::Info => "INFO",
        };
        out.push(format!("[{tag:4}] {:16} {}", f.check, f.summary));
        if f.level != FindingLevel::Pass {
            out.push(format!("       -> {}", f.remediation));
        }
    }
    out.join("\n")
}
