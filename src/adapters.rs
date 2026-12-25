use anyhow::{Context, Result, bail};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct AdapterInfo {
    pub name_guid: String,
    pub friendly_name: String,
    pub description: String,
    pub if_index: u32,
    pub luid: u64,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_tunnel: bool,
    pub if_type: u32,
    pub ipv4_addrs: Vec<IpAddr>,
    pub ipv6_addrs: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
}

impl AdapterInfo {
    pub fn primary_ipv4(&self) -> Option<IpAddr> {
        self.ipv4_addrs
            .iter()
            .copied()
            .find(|ip| matches!(ip, IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_loopback()))
            .or_else(|| self.ipv4_addrs.first().copied())
    }

    pub fn primary_ipv6(&self) -> Option<IpAddr> {
        self.ipv6_addrs
            .iter()
            .copied()
            .find(|ip| {
                matches!(ip, IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unicast_link_local())
            })
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return false;
        }
        self.friendly_name.to_ascii_lowercase().contains(&q)
            || self.description.to_ascii_lowercase().contains(&q)
            || self.name_guid.to_ascii_lowercase().contains(&q)
    }

    pub fn fingerprint(&self) -> (bool, Vec<IpAddr>, Vec<IpAddr>) {
        (self.is_up, self.ipv4_addrs.clone(), self.ipv6_addrs.clone())
    }
}

pub fn find_matching_adapter(adapters: &[AdapterInfo], query: &str) -> Result<AdapterInfo> {
    let exact_matches: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|a| {
            a.friendly_name.eq_ignore_ascii_case(query.trim())
                || a.name_guid.eq_ignore_ascii_case(query.trim())
        })
        .collect();
    if exact_matches.len() == 1 {
        return Ok(exact_matches[0].clone());
    }

    let matches: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|a| !a.is_loopback && a.matches_query(query))
        .collect();
    match matches.len() {
        0 => bail!(
            "no network adapter matched '{query}'. Run `claude-shield --list-adapters` to inspect available adapters."
        ),
        1 => Ok(matches[0].clone()),
        _ => {
            // Prefer an adapter that is currently Up if multiple match the substring.
            let up: Vec<&&AdapterInfo> = matches.iter().filter(|a| a.is_up).collect();
            if up.len() == 1 {
                return Ok((*up[0]).clone());
            }
            let names: Vec<String> = matches
                .iter()
                .map(|a| format!("'{}' ({})", a.friendly_name, a.description))
                .collect();
            bail!(
                "adapter_match '{query}' is ambiguous; matched: {}",
                names.join(", ")
            );
        }
    }
}

#[cfg(windows)]
pub fn list_adapters() -> Result<Vec<AdapterInfo>> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;

    unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        unsafe {
            let family = (*sa).sa_family;
            if family == AF_INET {
                let sin = &*(sa as *const SOCKADDR_IN);
                let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(bytes)))
            } else if family == AF_INET6 {
                let sin6 = &*(sa as *const SOCKADDR_IN6);
                let bytes = sin6.sin6_addr.u.Byte;
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            } else {
                None
            }
        }
    }

    unsafe fn wide_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16_lossy(slice)
        }
    }

    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        bail!("GetAdaptersAddresses failed with Win32 error {rc}");
    }

    let mut out = Vec::new();
    let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    unsafe {
        while !curr.is_null() {
            let row = &*curr;
            let name_guid = if row.AdapterName.is_null() {
                String::new()
            } else {
                CStr::from_ptr(row.AdapterName as *const i8)
                    .to_string_lossy()
                    .into_owned()
            };
            let friendly_name = wide_to_string(row.FriendlyName);
            let description = wide_to_string(row.Description);
            let if_index = row.Anonymous1.Anonymous.IfIndex;
            let luid = row.Luid.Value;
            let is_up = row.OperStatus == IfOperStatusUp;
            let if_type = row.IfType;
            let is_loopback = if_type == IF_TYPE_SOFTWARE_LOOPBACK;
            let desc_lower = description.to_ascii_lowercase();
            let is_tunnel = if_type == IF_TYPE_TUNNEL
                || if_type == IF_TYPE_PROP_VIRTUAL
                || desc_lower.contains("wireguard")
                || desc_lower.contains("wintun")
                || desc_lower.contains("tun")
                || desc_lower.contains("tap")
                || desc_lower.contains("sing-box")
                || desc_lower.contains("amnezia");

            let mut ipv4_addrs = Vec::new();
            let mut ipv6_addrs = Vec::new();
            let mut ua = row.FirstUnicastAddress;
            while !ua.is_null() {
                if let Some(ip) = sockaddr_to_ip((*ua).Address.lpSockaddr) {
                    match ip {
                        IpAddr::V4(_) => ipv4_addrs.push(ip),
                        IpAddr::V6(_) => ipv6_addrs.push(ip),
                    }
                }
                ua = (*ua).Next;
            }
            ipv4_addrs.sort();
            ipv6_addrs.sort();

            let mut dns_servers = Vec::new();
            let mut dns = row.FirstDnsServerAddress;
            while !dns.is_null() {
                if let Some(ip) = sockaddr_to_ip((*dns).Address.lpSockaddr) {
                    dns_servers.push(ip);
                }
                dns = (*dns).Next;
            }

            out.push(AdapterInfo {
                name_guid,
                friendly_name,
                description,
                if_index,
                luid,
                is_up,
                is_loopback,
                is_tunnel,
                if_type,
                ipv4_addrs,
                ipv6_addrs,
                dns_servers,
            });
            curr = row.Next;
        }
    }

    Ok(out)
}

#[cfg(not(windows))]
pub fn list_adapters() -> Result<Vec<AdapterInfo>> {
    bail!("adapter enumeration is only supported on Windows")
}

pub fn format_adapter_table(adapters: &[AdapterInfo]) -> String {
    let mut lines = Vec::new();
    for a in adapters {
        let state = if a.is_up { "UP" } else { "DOWN" };
        let kind = if a.is_loopback {
            "LOOPBACK"
        } else if a.is_tunnel {
            "TUN/VPN"
        } else {
            "PHYS/OTHER"
        };
        let v4 = a
            .ipv4_addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let dns = a
            .dns_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "[{state:4}] [{kind:10}] {} | if={} type={} luid=0x{:016x} | {}\n  GUID: {} | IPv4: {} | DNS: {}",
            a.friendly_name,
            a.if_index,
            a.if_type,
            a.luid,
            a.description,
            a.name_guid,
            if v4.is_empty() { "-" } else { &v4 },
            if dns.is_empty() { "-" } else { &dns },
        ));
    }
    lines.join("\n")
}

/// Helper to return a context-rich adapter lookup.
pub fn resolve_adapter(query: &str) -> Result<AdapterInfo> {
    let adapters = list_adapters().context("failed to enumerate Windows network adapters")?;
    find_matching_adapter(&adapters, query)
}
