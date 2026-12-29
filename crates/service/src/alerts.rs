//! Changes worth telling the user about on the network itself: DNS servers, proxy settings and new
//! devices. `SystemProbe` reads the current state on its own thread; `Watch` compares it with what
//! was seen before and never touches the system, so its rules can be tested. First activity,
//! changed apps and the data plan are decided in `engine`, which owns that state.
use crate::engine::Probe;
use crate::store::Write;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;
use orcawire_proto::{AlertKind, Device};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::NetworkListManager::{INetworkListManager, NetworkListManager, NLM_NETWORK_CATEGORY_PUBLIC};
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_ALL, COINIT_MULTITHREADED};
use windows::Win32::System::Registry::*;

type Mac = [u8; 6];

/// What the network looks like now. `None` means it could not be read, which is not a change.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Adapter and network to (adapter name, servers).
    pub dns: Option<BTreeMap<String, (String, String)>>,
    /// User SID to proxy, or "none".
    pub proxy: Option<BTreeMap<String, String>>,
    /// Devices on networks Windows does not treat as public. After a scan, on every local network.
    pub devices: Vec<Neighbour>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Neighbour {
    pub addr: IpAddr,
    pub mac: Mac,
    /// Router of the network it was seen on.
    pub gateway: Option<Mac>,
}

/// A new network's devices trickle in as they talk. They are not news this soon after joining.
const SETTLE: i64 = 600;
const SAVE_LAST_SEEN: i64 = 600;
/// What the device all others are reached through is called.
const ROUTER: &str = "Router";
const MAX_DEVICES: usize = 2_000;
const MAX_NETWORKS: usize = 200;

#[derive(Default)]
pub struct Changes {
    pub alerts: Vec<(AlertKind, String)>,
    pub writes: Vec<Write>,
}

pub struct Watch {
    dns: BTreeMap<String, String>,
    proxy: BTreeMap<String, String>,
    devices: HashMap<Mac, Device>,
    saved: HashMap<Mac, i64>,
}

impl Watch {
    pub fn load(settings: &HashMap<String, String>, devices: Vec<Device>) -> Self {
        let map = |k: &str| {
            let lines = settings.get(k).map_or("", String::as_str).lines();
            lines.filter_map(|l| l.split_once('\t')).map(|(k, v)| (k.into(), v.into())).collect()
        };
        Self {
            dns: map("dns"),
            proxy: map("proxy"),
            saved: devices.iter().map(|d| (d.mac, d.last_seen)).collect(),
            devices: devices.into_iter().map(|d| (d.mac, d)).collect(),
        }
    }

    /// Most recently seen first.
    pub fn devices(&self) -> Vec<Device> {
        let mut v: Vec<Device> = self.devices.values().cloned().collect();
        v.sort_by_key(|d| (std::cmp::Reverse(d.last_seen), d.addr));
        v
    }

    pub fn observe(&mut self, s: &Snapshot, now: i64, vendor: impl Fn(Mac) -> Option<String>) -> Changes {
        let mut c = Changes::default();
        if let Some(dns) = &s.dns {
            let mut learned = false;
            for (key, (adapter, servers)) in dns {
                let old = self.dns.insert(key.clone(), servers.clone());
                learned |= old.as_ref() != Some(servers);
                if let Some(old) = old.filter(|o| o != servers) {
                    c.alerts.push((AlertKind::DnsChanged, format!("DNS servers on {adapter} changed from {old} to {servers}.")));
                }
            }
            if learned {
                while self.dns.len() > MAX_NETWORKS {
                    let gone = self.dns.keys().find(|k| !dns.contains_key(*k)).cloned();
                    match gone {
                        Some(k) => self.dns.remove(&k),
                        None => break,
                    };
                }
                c.writes.push(Write::Setting("dns", lines(&self.dns)));
            }
        }
        if let Some(proxy) = &s.proxy {
            let mut learned = false;
            for (user, now) in proxy {
                let old = self.proxy.insert(user.clone(), now.clone());
                learned |= old.as_ref() != Some(now);
                if let Some(old) = old.filter(|o| o != now) {
                    c.alerts.push((AlertKind::ProxyChanged, format!("The proxy changed from {old} to {now}.")));
                }
            }
            if learned {
                c.writes.push(Write::Setting("proxy", lines(&self.proxy)));
            }
        }
        // Decided before this snapshot is merged: a network is known from its router's first visit.
        let settled = |w: &Self, n: &Neighbour| n.gateway.and_then(|g| w.devices.get(&g)).is_some_and(|g| g.first_seen + SETTLE <= now);
        let news: Vec<bool> = s.devices.iter().map(|n| settled(self, n)).collect();
        for (n, news) in s.devices.iter().zip(news) {
            if let Some(d) = self.devices.get_mut(&n.mac) {
                // One device often has several addresses; the IPv4 one is the readable one.
                let moved = d.addr != n.addr && n.addr.is_ipv4();
                if moved {
                    d.addr = n.addr;
                }
                let named = d.name.is_none() && n.gateway == Some(n.mac);
                if named {
                    d.name = Some(ROUTER.into());
                }
                d.last_seen = now;
                if moved || named || self.saved.get(&n.mac).is_none_or(|t| t + SAVE_LAST_SEEN <= now) {
                    self.saved.insert(n.mac, now);
                    c.writes.push(Write::Device(d.clone()));
                }
                continue;
            }
            if self.devices.len() >= MAX_DEVICES {
                continue;
            }
            let d = Device { addr: n.addr, mac: n.mac, name: vendor(n.mac).or_else(|| (n.gateway == Some(n.mac)).then(|| ROUTER.into())), first_seen: now, last_seen: now };
            if news {
                let who = d.name.clone().unwrap_or_else(|| "A device".into());
                let m = n.mac.map(|b| format!("{b:02x}")).join(":");
                c.alerts.push((AlertKind::NewDevice, format!("{who} was seen on your network for the first time, at {} ({m}).", n.addr)));
            }
            c.writes.push(Write::Device(d.clone()));
            self.saved.insert(n.mac, now);
            self.devices.insert(n.mac, d);
        }
        c
    }
}

fn lines(m: &BTreeMap<String, String>) -> String {
    let clean = |s: &str| s.replace(['\t', '\n', '\r'], " ");
    m.iter().map(|(k, v)| format!("{}\t{}\n", clean(k), clean(v))).collect()
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    }
}

/// Hosts to nudge around `ip`: its own subnet, never more than a /24, without itself.
fn sweep_targets(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    if !ip.is_private() || prefix > 30 {
        return vec![];
    }
    let mask = u32::MAX << (32 - prefix.max(24) as u32);
    let net = u32::from(ip) & mask;
    (net + 1..net | !mask).map(Ipv4Addr::from).filter(|a| *a != ip).collect()
}

// ---- Reading the system ----

#[derive(Default)]
pub struct SystemProbe {
    com: bool,
}

struct Adapter {
    guid: String,
    name: String,
    index: [u32; 2],
    dns: Vec<IpAddr>,
    gateways: Vec<IpAddr>,
    own: Vec<(IpAddr, u8)>,
}

impl Probe for SystemProbe {
    fn snapshot(&mut self, sweep: bool) -> Snapshot {
        let adapters = adapters();
        let trusted = self.trusted_adapters();
        // Windows marks many home networks as public. A scan is the user's own click, so it covers those
        // too, but not the inner networks of virtual machines, which have no router.
        let known = |a: &Adapter| trusted.contains(&a.guid) || (sweep && !a.gateways.is_empty());
        if sweep {
            nudge(adapters.iter().flatten().filter(|a| known(a)));
        }
        let table = neighbours();
        let gateway = |a: &Adapter| {
            let near = |n: &&(u32, IpAddr, Mac)| a.index.contains(&n.0) && a.gateways.contains(&n.1);
            table.iter().find(near).map(|n| n.2)
        };
        let mut s = Snapshot { proxy: proxies(), ..Snapshot::default() };
        if let Some(adapters) = &adapters {
            let mut dns = BTreeMap::new();
            for a in adapters.iter().filter(|a| !a.dns.is_empty()) {
                // Other networks have other servers. Without knowing which network this is, a
                // change would mean nothing.
                let net = match gateway(a) {
                    Some(m) => m.map(|b| format!("{b:02x}")).concat(),
                    None if a.gateways.is_empty() => "-".into(),
                    None => continue,
                };
                let mut servers: Vec<String> = a.dns.iter().map(IpAddr::to_string).collect();
                servers.sort();
                dns.insert(format!("{} {net}", a.guid), (a.name.clone(), servers.join(", ")));
            }
            s.dns = Some(dns);
            for a in adapters.iter().filter(|a| known(a)) {
                let gateway = gateway(a);
                let here = table.iter().filter(|n| a.index.contains(&n.0) && is_private(n.1));
                s.devices.extend(here.map(|n| Neighbour { addr: n.1, mac: n.2, gateway }));
            }
            // IPv4 first, so a new device is announced with its familiar address.
            s.devices.sort_by_key(|n| n.addr);
        }
        s
    }
}

impl SystemProbe {
    /// Adapters on networks marked private or domain. When Windows cannot say, none are.
    fn trusted_adapters(&mut self) -> Vec<String> {
        let mut out = vec![];
        unsafe {
            if !self.com {
                self.com = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
            }
            let list = || -> windows::core::Result<_> { CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL)?.GetNetworkConnections() };
            let Ok(list) = list() else { return out };
            loop {
                let mut one = [None];
                let mut n = 0;
                if list.Next(&mut one, Some(&mut n)).is_err() || n == 0 {
                    return out;
                }
                let Some(c) = one[0].take() else { return out };
                if let (Ok(id), Ok(cat)) = (c.GetAdapterId(), c.GetNetwork().and_then(|n| n.GetCategory())) {
                    if cat != NLM_NETWORK_CATEGORY_PUBLIC {
                        out.push(guid(&id));
                    }
                }
            }
        }
    }
}

fn guid(g: &GUID) -> String {
    format!("{{{g:?}}}").to_uppercase()
}

unsafe fn sockaddr(a: *const SOCKADDR) -> Option<IpAddr> {
    match a.as_ref()?.sa_family {
        AF_INET => Some(Ipv4Addr::from(u32::from_be((*a.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr)).into()),
        AF_INET6 => Some(IpAddr::from((*a.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte)),
        _ => None,
    }
}

fn adapters() -> Option<Vec<Adapter>> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 << 10;
    // u64 for alignment.
    let mut buf: Vec<u64> = vec![];
    for _ in 0..4 {
        buf = vec![0; size as usize / 8 + 1];
        match unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size) } {
            0 => break,
            e if e == ERROR_BUFFER_OVERFLOW.0 => buf.clear(),
            _ => return None,
        }
    }
    if buf.is_empty() {
        return None;
    }
    let mut out = vec![];
    unsafe {
        let mut p: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
        while let Some(a) = p.as_ref() {
            p = a.Next;
            if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut x = Adapter {
                guid: a.AdapterName.to_string().unwrap_or_default().to_uppercase(),
                name: a.FriendlyName.to_string().unwrap_or_default(),
                index: [a.Anonymous1.Anonymous.IfIndex, a.Ipv6IfIndex],
                dns: vec![],
                gateways: vec![],
                own: vec![],
            };
            let mut d = a.FirstDnsServerAddress;
            while let Some(e) = d.as_ref() {
                x.dns.extend(sockaddr(e.Address.lpSockaddr));
                d = e.Next;
            }
            // Windows lists these placeholders when an adapter has no IPv6 servers.
            x.dns.retain(|ip| !matches!(ip, IpAddr::V6(v) if v.segments()[..3] == [0xfec0, 0, 0]));
            let mut g = a.FirstGatewayAddress;
            while let Some(e) = g.as_ref() {
                x.gateways.extend(sockaddr(e.Address.lpSockaddr));
                g = e.Next;
            }
            let mut u = a.FirstUnicastAddress;
            while let Some(e) = u.as_ref() {
                x.own.extend(sockaddr(e.Address.lpSockaddr).map(|ip| (ip, e.OnLinkPrefixLength)));
                u = e.Next;
            }
            out.push(x);
        }
    }
    Some(out)
}

/// (interface, address, hardware address) of everything Windows has recently talked to.
fn neighbours() -> Vec<(u32, IpAddr, Mac)> {
    let mut out = vec![];
    unsafe {
        let mut t = std::ptr::null_mut();
        if GetIpNetTable2(AF_UNSPEC, &mut t) != ERROR_SUCCESS {
            return out;
        }
        for r in std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize) {
            let Ok(mac) = Mac::try_from(&r.PhysicalAddress[..6]) else { continue };
            let live = [NlnsProbe, NlnsDelay, NlnsStale, NlnsReachable].contains(&r.State);
            // The low bit of the first byte marks group addresses.
            if live && r.PhysicalAddressLength == 6 && mac[0] & 1 == 0 && mac != [0; 6] {
                if let Some(ip) = sockaddr((&r.Address as *const SOCKADDR_INET).cast()) {
                    out.push((r.InterfaceIndex, ip, mac));
                }
            }
        }
        FreeMibTable(t.cast());
    }
    out
}

/// Sends an empty datagram to each neighbour's discard port. Windows must resolve the hardware
/// address first, which is all this is for. Only on request, only to private addresses.
fn nudge<'a>(adapters: impl Iterator<Item = &'a Adapter>) {
    let mut sent = false;
    for (ip, prefix) in adapters.flat_map(|a| &a.own) {
        let IpAddr::V4(ip) = *ip else { continue };
        let Ok(socket) = UdpSocket::bind((ip, 0)) else { continue };
        for (i, to) in sweep_targets(ip, *prefix).into_iter().enumerate() {
            sent |= socket.send_to(&[], (to, 9)).is_ok();
            if i % 16 == 15 {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    if sent {
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Internet Settings of every signed-in user. The service's own account has none that matter.
fn proxies() -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for i in 0..512 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let r = unsafe { RegEnumKeyExW(HKEY_USERS, i, Some(PWSTR(name.as_mut_ptr())), &mut len, None, None, None, None) };
        if r != ERROR_SUCCESS {
            return (i > 0).then_some(out);
        }
        let sid = String::from_utf16_lossy(&name[..len as usize]);
        if !(sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) || sid.ends_with("_Classes") {
            continue;
        }
        let key = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut parts = vec![];
        if reg_dword(HKEY_USERS, &key, "ProxyEnable") == Some(1) {
            parts.extend(reg_string(HKEY_USERS, &key, "ProxyServer").filter(|s| !s.is_empty()));
        }
        parts.extend(reg_string(HKEY_USERS, &key, "AutoConfigURL").filter(|s| !s.is_empty()).map(|u| format!("script {u}")));
        out.insert(sid, if parts.is_empty() { "none".into() } else { parts.join(" and ") });
    }
    Some(out)
}

pub fn reg_dword(root: HKEY, key: &str, value: &str) -> Option<u32> {
    let (mut v, mut n) = (0u32, 4u32);
    let r = unsafe { RegGetValueW(root, &HSTRING::from(key), &HSTRING::from(value), RRF_RT_REG_DWORD, None, Some((&mut v as *mut u32).cast()), Some(&mut n)) };
    (r == ERROR_SUCCESS).then_some(v)
}

pub fn reg_string(root: HKEY, key: &str, value: &str) -> Option<String> {
    let mut buf = vec![0u16; 4_096];
    let mut n = buf.len() as u32 * 2;
    let r = unsafe { RegGetValueW(root, &HSTRING::from(key), &HSTRING::from(value), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr().cast()), Some(&mut n)) };
    (r == ERROR_SUCCESS).then(|| unsafe { PCWSTR(buf.as_ptr()).to_string().unwrap_or_default() })
}

/// Seconds to add to UTC for local time.
pub fn utc_offset() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut t = TIME_ZONE_INFORMATION::default();
    let season = match unsafe { GetTimeZoneInformation(&mut t) } {
        1 => t.StandardBias,
        2 => t.DaylightBias,
        _ => 0,
    };
    -60 * (t.Bias + season) as i64
}

/// Changes with every Windows start. If it cannot be read, temporary rules end with the service.
pub fn boot_id() -> i64 {
    let key = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
    reg_dword(HKEY_LOCAL_MACHINE, key, "BootId").map_or_else(
        || -(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_millis() as i64)),
        i64::from,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_700_000_000;
    const GW: Mac = [2, 0, 0, 0, 0, 1];

    fn watch() -> Watch {
        Watch::load(&HashMap::new(), vec![])
    }
    fn near(last: u8, gateway: Mac) -> Neighbour {
        Neighbour { addr: [192, 168, 1, last].into(), mac: [2, 0, 0, 0, gateway[5], last], gateway: Some(gateway) }
    }
    fn look(w: &mut Watch, s: Snapshot, now: i64) -> Vec<AlertKind> {
        w.observe(&s, now, |_| None).alerts.into_iter().map(|a| a.0).collect()
    }

    #[test]
    fn dns_changes_are_reported_per_network_and_survive_a_restart() {
        let dns = |net: &str, ip: &str| Snapshot { dns: Some([(net.to_string(), ("Wi-Fi".to_string(), ip.to_string()))].into()), ..Default::default() };
        let mut w = watch();
        assert!(look(&mut w, dns("home", "1.1.1.1"), NOW).is_empty());
        assert!(look(&mut w, dns("cafe", "9.9.9.9"), NOW).is_empty());
        assert!(look(&mut w, Snapshot::default(), NOW).is_empty());
        let Write::Setting("dns", saved) = w.observe(&dns("work", "8.8.8.8"), NOW, |_| None).writes.remove(0) else { panic!() };
        let mut w = Watch::load(&[("dns".to_string(), saved)].into(), vec![]);
        assert_eq!(look(&mut w, dns("home", "6.6.6.6"), NOW), [AlertKind::DnsChanged]);
        assert!(look(&mut w, dns("home", "6.6.6.6"), NOW).is_empty());
    }

    #[test]
    fn proxy_changes_are_reported_both_ways() {
        let proxy = |p: &str| Snapshot { proxy: Some([("S-1".to_string(), p.to_string())].into()), ..Default::default() };
        let mut w = watch();
        assert!(look(&mut w, proxy("none"), NOW).is_empty());
        assert_eq!(look(&mut w, proxy("evil:8080"), NOW), [AlertKind::ProxyChanged]);
        assert_eq!(look(&mut w, proxy("none"), NOW), [AlertKind::ProxyChanged]);
    }

    #[test]
    fn devices_are_news_only_on_a_settled_network() {
        let router = |g: Mac| Neighbour { addr: [192, 168, 1, 1].into(), mac: g, gateway: Some(g) };
        let see = |d: Vec<Neighbour>| Snapshot { devices: d, ..Default::default() };
        let mut w = watch();
        assert!(look(&mut w, see(vec![router(GW), near(2, GW)]), NOW).is_empty());
        assert!(look(&mut w, see(vec![near(3, GW)]), NOW + 60).is_empty());
        assert_eq!(look(&mut w, see(vec![near(3, GW), near(4, GW)]), NOW + 900), [AlertKind::NewDevice]);
        let other = [2, 0, 0, 0, 0, 9];
        assert!(look(&mut w, see(vec![router(other), near(5, other)]), NOW + 1_000).is_empty());
        assert_eq!(w.devices().len(), 6);
        assert_eq!(w.devices().iter().filter(|d| d.name.as_deref() == Some("Router")).count(), 2);
        assert_eq!(w.devices()[0].last_seen, NOW + 1_000);
        // An idle poll does not write to disk each time.
        assert!(w.observe(&see(vec![near(5, other)]), NOW + 1_015, |_| None).writes.is_empty());
    }

    #[test]
    fn sweeps_stay_small_and_private() {
        assert_eq!(sweep_targets([192, 168, 7, 20].into(), 24).len(), 253);
        assert_eq!(sweep_targets([10, 1, 2, 3].into(), 8).len(), 253);
        assert!(sweep_targets([10, 1, 2, 3].into(), 8).iter().all(|a| a.octets()[..3] == [10, 1, 2]));
        assert_eq!(sweep_targets([192, 168, 7, 20].into(), 29).len(), 5);
        assert!(sweep_targets([8, 8, 8, 8].into(), 24).is_empty());
        assert!(sweep_targets([192, 168, 7, 20].into(), 32).is_empty());
    }

    /// Reads this PC's settings and changes nothing; no sweep.
    #[test]
    fn the_system_can_be_read() {
        let s = SystemProbe::default().snapshot(false);
        println!("{} adapters, {} networks trusted, {} DNS, {} devices", adapters().unwrap().len(), SystemProbe::default().trusted_adapters().len(), s.dns.as_ref().unwrap().len(), s.devices.len());
        // The two APIs must name adapters alike.
        assert_eq!(guid(&GUID::from_u128(0xda1cca0e_81b5_4b2f_9377_3f0b2b1e7c61)), "{DA1CCA0E-81B5-4B2F-9377-3F0B2B1E7C61}");
        assert!(s.dns.is_some() && s.proxy.is_some());
        assert!(s.devices.iter().all(|d| is_private(d.addr)));
        assert!(utc_offset().abs() <= 14 * 3_600);
        assert_ne!(boot_id(), 0);
    }
}
