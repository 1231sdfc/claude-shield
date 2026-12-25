use crate::adapters::{AdapterInfo, list_adapters};
use anyhow::Result;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct WatchdogTrip {
    pub reason: String,
    pub latency_note: &'static str,
}

#[cfg(windows)]
pub fn spawn_interface_watchdog(
    target_luid: u64,
    baseline_v4: Vec<IpAddr>,
    baseline_v6: Vec<IpAddr>,
    poll_ms: u64,
    stop: Arc<AtomicBool>,
) -> mpsc::UnboundedReceiver<WatchdogTrip> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_SUCCESS, HANDLE, NO_ERROR, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelIPChangeNotify, CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        NotifyAddrChange, NotifyIpInterfaceChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

    struct CallbackCtx {
        target_luid: u64,
        baseline_v4: Vec<IpAddr>,
        baseline_v6: Vec<IpAddr>,
        tx: mpsc::UnboundedSender<WatchdogTrip>,
        tripped: AtomicBool,
    }

    unsafe extern "system" fn on_iface_change(
        caller_ctx: *const core::ffi::c_void,
        row: *const MIB_IPINTERFACE_ROW,
        notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_ctx.is_null() {
            return;
        }
        let ctx = unsafe { &*(caller_ctx as *const CallbackCtx) };
        if ctx.tripped.load(Ordering::Acquire) {
            return;
        }
        // Only act immediately when our bound interface itself changes or vanishes,
        // or when row is null (broadcast refresh).
        if !row.is_null() && unsafe { (*row).InterfaceLuid.Value } != ctx.target_luid {
            return;
        }
        if let Some(reason) = check_adapter_health(
            ctx.target_luid,
            &ctx.baseline_v4,
            &ctx.baseline_v6,
        ) {
            if !ctx.tripped.swap(true, Ordering::AcqRel) {
                let _ = ctx.tx.send(WatchdogTrip {
                    reason: format!("NotifyIpInterfaceChange (type={notification_type}): {reason}"),
                    latency_note: "event-driven (<5ms Win32 callback)",
                });
            }
        }
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let ctx = Arc::new(CallbackCtx {
        target_luid,
        baseline_v4: baseline_v4.clone(),
        baseline_v6: baseline_v6.clone(),
        tx: tx.clone(),
        tripped: AtomicBool::new(false),
    });

    // Dedicated OS thread for instant Win32 callbacks (NotifyIpInterfaceChange + NotifyAddrChange)
    // plus periodic sanity check using the overlapped event timeout.
    std::thread::Builder::new()
        .name("claude-shield-watchdog".into())
        .spawn(move || {
            let mut notify_handle: HANDLE = ptr::null_mut();
            let ctx_ptr = Arc::as_ptr(&ctx) as *const core::ffi::c_void;
            let iface_rc = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC as u16,
                    Some(on_iface_change),
                    ctx_ptr,
                    0,
                    &mut notify_handle,
                )
            };
            if iface_rc != NO_ERROR {
                let _ = tx.send(WatchdogTrip {
                    reason: format!("NotifyIpInterfaceChange registration failed (Win32 {iface_rc})"),
                    latency_note: "watchdog init error",
                });
                return;
            }

            // Secondary event-driven IP address-table notification hook.
            let addr_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            let mut addr_handle: HANDLE = ptr::null_mut();
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            let mut addr_armed = false;
            if !addr_event.is_null() {
                overlapped.hEvent = addr_event;
                let addr_rc = unsafe { NotifyAddrChange(&mut addr_handle, &mut overlapped) };
                addr_armed = addr_rc == ERROR_IO_PENDING || addr_rc == NO_ERROR;
            }

            let poll_ms = poll_ms.max(250).min(u32::MAX as u64) as u32;
            while !stop.load(Ordering::Acquire) && !ctx.tripped.load(Ordering::Acquire) {
                let addr_signaled = if addr_armed {
                    let wait_rc = unsafe { WaitForSingleObject(addr_event, poll_ms) };
                    wait_rc == WAIT_OBJECT_0
                } else {
                    std::thread::sleep(Duration::from_millis(poll_ms as u64));
                    false
                };

                if let Some(reason) = check_adapter_health(target_luid, &baseline_v4, &baseline_v6)
                {
                    if !ctx.tripped.swap(true, Ordering::AcqRel) {
                        let (prefix, latency_note) = if addr_signaled {
                            ("NotifyAddrChange", "event-driven (<5ms Win32 callback)")
                        } else {
                            ("watchdog check", "periodic fallback check")
                        };
                        let _ = tx.send(WatchdogTrip {
                            reason: format!("{prefix}: {reason}"),
                            latency_note,
                        });
                    }
                    break;
                }

                if addr_signaled {
                    unsafe {
                        ResetEvent(addr_event);
                        overlapped = std::mem::zeroed();
                        overlapped.hEvent = addr_event;
                        let rc = NotifyAddrChange(&mut addr_handle, &mut overlapped);
                        addr_armed = rc == ERROR_IO_PENDING || rc == NO_ERROR;
                    }
                }
            }

            // Cancel kernel notifications BEFORE overlapped/event go out of scope.
            if addr_armed {
                unsafe {
                    let _ = CancelIPChangeNotify(&overlapped);
                }
            }
            if !addr_event.is_null() {
                unsafe {
                    CloseHandle(addr_event);
                }
            }
            unsafe {
                let rc = CancelMibChangeNotify2(notify_handle);
                let _ = rc == ERROR_SUCCESS;
            }
        })
        .ok();

    rx
}

#[cfg(not(windows))]
pub fn spawn_interface_watchdog(
    _target_luid: u64,
    _baseline_v4: Vec<IpAddr>,
    _baseline_v6: Vec<IpAddr>,
    _poll_ms: u64,
    _stop: Arc<AtomicBool>,
) -> mpsc::UnboundedReceiver<WatchdogTrip> {
    let (_tx, rx) = mpsc::unbounded_channel();
    rx
}

/// Checks whether the bound VPN adapter is still present, UP, and retains its exact IP set.
pub fn check_adapter_health(
    target_luid: u64,
    baseline_v4: &[IpAddr],
    baseline_v6: &[IpAddr],
) -> Option<String> {
    let adapters: Vec<AdapterInfo> = match list_adapters() {
        Ok(list) => list,
        Err(e) => return Some(format!("failed to enumerate adapters: {e}")),
    };
    let Some(ad) = adapters.into_iter().find(|a| a.luid == target_luid) else {
        return Some(format!("bound VPN adapter luid=0x{target_luid:016x} disappeared"));
    };
    if !ad.is_up {
        return Some(format!("bound VPN adapter '{}' went DOWN", ad.friendly_name));
    }
    let (up, v4, v6) = ad.fingerprint();
    if !up {
        return Some(format!("bound VPN adapter '{}' no longer operational", ad.friendly_name));
    }
    if v4 != baseline_v4 {
        return Some(format!(
            "IPv4 address changed on '{}' (was {:?}, now {:?})",
            ad.friendly_name, baseline_v4, v4
        ));
    }
    if !baseline_v6.is_empty() && v6 != baseline_v6 {
        return Some(format!(
            "IPv6 address changed on '{}' (was {:?}, now {:?})",
            ad.friendly_name, baseline_v6, v6
        ));
    }
    None
}

/// Sanity helper for verifying adapter liveness before launching.
pub fn verify_adapter_up(adapter: &AdapterInfo) -> Result<()> {
    if !adapter.is_up {
        anyhow::bail!("adapter '{}' is currently DOWN", adapter.friendly_name);
    }
    Ok(())
}
