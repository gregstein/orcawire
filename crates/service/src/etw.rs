//! Bytes per process and remote end, and names from DNS answers, from one ETW session.
//!
//! The ETW thread only parses and adds under a short lock. Lookups happen on the caller's thread.
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, swap, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use orcawire_proto::Bytes;
use windows::core::{w, Error, Result, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::System::Diagnostics::Etw::*;

const SESSION: PCWSTR = w!("OrcaWire-Traffic");
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const IPV4_AND_IPV6: u64 = 0x30;
/// Send and receive only. Retransmits, connects and copies would count bytes twice or not at all.
const COUNTED: [u16; 8] = [10, 11, 26, 27, 42, 43, 58, 59];
const DNS_ANSWERED: u16 = 3008;

/// Remote ends kept apart per batch. Past this, bytes are counted under the process alone.
const MAX_FLOWS: usize = 8192;
/// Room for those per-process rows, so the callback never grows the map.
const SPARE_FLOWS: usize = 1024;
const DNS_QUEUE: usize = 64 << 10;
const MAX_HOSTS: usize = 8192;
/// Local addresses and loss counters are re-read every this many batches.
const HOUSEKEEPING_EVERY: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub pid: u32,
    /// Unspecified, with port 0, when a batch held too many remote ends to keep apart.
    pub remote: IpAddr,
    pub port: u16,
    pub udp: bool,
}

/// Reuse one batch between calls to [`Trace::drain`]: its map goes back to the ETW thread.
#[derive(Default)]
pub struct Batch {
    pub flows: HashMap<Flow, Bytes>,
    pub taken_ms: i64,
    /// Events lost since the last batch that reported any. The totals are too low when this is not 0.
    pub lost_events: u64,
}

pub struct Trace {
    session: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    /// The ETW callback holds a raw pointer to this until the thread is joined.
    shared: Arc<Shared>,
    hosts: Mutex<Hosts>,
    upkeep: Mutex<Upkeep>,
}

#[derive(Default)]
struct Upkeep {
    batches: u32,
    lost_total: u64,
}

struct Shared {
    counts: Mutex<Counts>,
    dns: Mutex<DnsQueue>,
    ended: AtomicBool,
}

struct Counts {
    flows: HashMap<Flow, Bytes>,
    local: Vec<IpAddr>,
    unrecorded: u64,
}

impl Trace {
    /// Needs administrator rights.
    pub fn start() -> Result<Trace> {
        let shared = Arc::new(Shared {
            counts: Mutex::new(Counts {
                flows: HashMap::with_capacity(MAX_FLOWS + SPARE_FLOWS),
                local: local_addresses().unwrap_or_default(),
                unrecorded: 0,
            }),
            dns: Mutex::new(DnsQueue::default()),
            ended: AtomicBool::new(false),
        });
        let session = open_session(SESSION)?;
        // From here on, dropping `trace` stops the session.
        let mut trace = Trace {
            session,
            consumer: PROCESSTRACE_HANDLE { Value: u64::MAX },
            thread: None,
            shared,
            hosts: Mutex::new(Hosts::new(MAX_HOSTS)),
            upkeep: Mutex::default(),
        };
        enable(session, &KERNEL_NETWORK, IPV4_AND_IPV6, &COUNTED).ok()?;
        // Traffic is still worth counting without names.
        let _ = enable(session, &DNS_CLIENT, 0, &[DNS_ANSWERED]);

        // SAFETY: `shared` outlives the consumer because Drop joins the thread first.
        let consumer = unsafe { listen(SESSION, Arc::as_ptr(&trace.shared) as *mut c_void, on_event)? };
        trace.consumer = consumer;
        let shared = trace.shared.clone();
        trace.thread = Some(
            std::thread::Builder::new().name("orcawire-etw".into()).spawn(move || {
                // SAFETY: `consumer` stays open until Drop closes it. This call returns after that.
                let _ = unsafe { ProcessTrace(&[consumer], None, None) };
                shared.ended.store(true, Ordering::Release);
            })?,
        );
        Ok(trace)
    }

    /// False once the session ended, for example because another tool stopped it. Start a new one.
    pub fn is_running(&self) -> bool {
        !self.shared.ended.load(Ordering::Acquire)
    }

    /// Moves everything counted so far into `batch`. Call it once a second.
    pub fn drain(&self, batch: &mut Batch) {
        batch.flows.clear();
        batch.flows.reserve(MAX_FLOWS + SPARE_FLOWS);
        let mut upkeep = lock(&self.upkeep);
        let (mut local, mut lost) = (None, 0);
        if upkeep.batches.is_multiple_of(HOUSEKEEPING_EVERY) {
            local = local_addresses().ok();
            if let Some(total) = lost_so_far(self.session) {
                lost = total.saturating_sub(upkeep.lost_total);
                upkeep.lost_total = total;
            }
        }
        upkeep.batches = upkeep.batches.wrapping_add(1);
        {
            let mut counts = lock(&self.shared.counts);
            swap(&mut counts.flows, &mut batch.flows);
            lost += std::mem::take(&mut counts.unrecorded);
            if let Some(local) = &mut local {
                swap(&mut counts.local, local);
            }
        }
        batch.lost_events = lost;
        batch.taken_ms = now_ms();
        self.take_dns();
    }

    /// The name this PC most recently looked up for an address.
    pub fn host(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.take_dns();
        lock(&self.hosts).get(ip.to_canonical())
    }

    fn take_dns(&self) {
        let raw = {
            let mut queue = lock(&self.shared.dns);
            if queue.used == 0 {
                return;
            }
            let raw = queue.bytes[..queue.used].to_vec();
            queue.used = 0;
            raw
        };
        let mut hosts = lock(&self.hosts);
        for payload in DnsQueue::entries(&raw) {
            if let Some((host, addresses)) = parse_dns(payload) {
                let host: Arc<str> = host.into();
                for ip in addresses {
                    hosts.put(ip, host.clone());
                }
            }
        }
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        close(self.session, self.consumer);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// EVENT_TRACE_PROPERTIES followed by the space ETW writes the session name into.
#[repr(C)]
struct Props {
    base: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Props {
    fn new() -> Props {
        // SAFETY: plain C data for which all zeroes is valid.
        let mut p: Props = unsafe { zeroed() };
        p.base.Wnode.BufferSize = size_of::<Props>() as u32;
        p.base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.base.Wnode.ClientContext = 1; // timestamps from QueryPerformanceCounter
        p.base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.base.BufferSize = 64; // KiB
        p.base.MaximumBuffers = 128;
        p.base.FlushTimer = 1; // seconds
        p.base.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        p
    }
}

/// Opens the reading end of a session. `ProcessTrace` then calls `callback` with `context` in `UserContext`.
///
/// # Safety
/// `context` must live until `ProcessTrace` has returned.
pub unsafe fn listen(session: PCWSTR, context: *mut c_void, callback: unsafe extern "system" fn(*mut EVENT_RECORD)) -> Result<PROCESSTRACE_HANDLE> {
    let mut name: Vec<u16> = session.as_wide().iter().copied().chain([0]).collect();
    // An all-zero EVENT_TRACE_LOGFILEW is valid, and `name` outlives OpenTraceW.
    let mut log: EVENT_TRACE_LOGFILEW = zeroed();
    log.LoggerName = PWSTR(name.as_mut_ptr());
    log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.Anonymous2.EventRecordCallback = Some(callback);
    log.Context = context;
    let consumer = OpenTraceW(&mut log);
    if consumer.Value == u64::MAX {
        return Err(Error::from_win32());
    }
    Ok(consumer)
}

/// Stopping the session and closing the consumer makes `ProcessTrace` return.
pub fn close(session: CONTROLTRACE_HANDLE, consumer: PROCESSTRACE_HANDLE) {
    // SAFETY: the callers got both handles from StartTraceW and OpenTraceW, and close them once.
    unsafe {
        let _ = ControlTraceW(session, PCWSTR::null(), &mut Props::new().base, EVENT_TRACE_CONTROL_STOP);
        if consumer.Value != u64::MAX {
            let _ = CloseTrace(consumer);
        }
    }
}

pub fn open_session(name: PCWSTR) -> Result<CONTROLTRACE_HANDLE> {
    let mut handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: Props is laid out as ETW expects and lives through each call.
    unsafe {
        // A session outlives a crashed owner, so an earlier run may have left one.
        let _ = ControlTraceW(handle, name, &mut Props::new().base, EVENT_TRACE_CONTROL_STOP);
        StartTraceW(&mut handle, name, &mut Props::new().base).ok()?;
    }
    Ok(handle)
}

pub fn enable(session: CONTROLTRACE_HANDLE, provider: &GUID, keywords: u64, ids: &[u16]) -> WIN32_ERROR {
    // EVENT_FILTER_EVENT_ID: FilterIn u8 = 1, Reserved u8, Count u16, Events [u16]
    let mut filter: Vec<u16> = vec![1, ids.len() as u16];
    filter.extend_from_slice(ids);
    let mut descriptor = EVENT_FILTER_DESCRIPTOR {
        Ptr: filter.as_ptr() as u64,
        Size: (filter.len() * 2) as u32,
        Type: EVENT_FILTER_TYPE_EVENT_ID,
    };
    // SAFETY: `filter` and `descriptor` outlive the call, which copies them.
    unsafe {
        let params = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableFilterDesc: &mut descriptor,
            FilterDescCount: 1,
            ..zeroed()
        };
        let on = EVENT_CONTROL_CODE_ENABLE_PROVIDER.0;
        EnableTraceEx2(session, provider, on, TRACE_LEVEL_INFORMATION as u8, keywords, 0, 0, Some(&params))
    }
}

pub fn lost_so_far(session: CONTROLTRACE_HANDLE) -> Option<u64> {
    let mut p = Props::new();
    // SAFETY: as in `open_session`.
    let r = unsafe { ControlTraceW(session, PCWSTR::null(), &mut p.base, EVENT_TRACE_CONTROL_QUERY) };
    // A lost buffer held at least one event. How many is not reported.
    (r == ERROR_SUCCESS).then(|| p.base.EventsLost as u64 + p.base.RealTimeBuffersLost as u64)
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record for the length of this call, and UserContext is the
    // `Shared` that Trace keeps alive until ProcessTrace has returned.
    let (record, shared) = unsafe {
        let Some(record) = record.as_ref() else { return };
        let Some(shared) = (record.UserContext as *const Shared).as_ref() else { return };
        (record, shared)
    };
    if record.UserData.is_null() {
        return;
    }
    // SAFETY: UserData points to UserDataLength bytes.
    let payload = unsafe { std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize) };
    let (provider, id) = (record.EventHeader.ProviderId, record.EventHeader.EventDescriptor.Id);
    // A panic must not unwind into Windows.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if provider == KERNEL_NETWORK {
            if let Some(packet) = Packet::parse(id, payload) {
                lock(&shared.counts).add(&packet);
            }
        } else if provider == DNS_CLIENT && id == DNS_ANSWERED {
            lock(&shared.dns).push(payload);
        }
    }));
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Packet {
    pid: u32,
    size: u32,
    dst: (IpAddr, u16),
    src: (IpAddr, u16),
    udp: bool,
    received: bool,
}

impl Packet {
    /// PID u32, size u32, daddr, saddr, dport, sport. Addresses and ports are in network order.
    fn parse(id: u16, b: &[u8]) -> Option<Packet> {
        fn take<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
            b.get(at..at + N)?.try_into().ok()
        }
        let (udp, v6, received) = match id {
            10 | 11 => (false, false, id == 11),
            26 | 27 => (false, true, id == 27),
            42 | 43 => (true, false, id == 43),
            58 | 59 => (true, true, id == 59),
            _ => return None,
        };
        let (dst, src, ports) = if v6 {
            let ip = |at| Some(IpAddr::from(Ipv6Addr::from(take::<16>(b, at)?)).to_canonical());
            (ip(8)?, ip(24)?, 40)
        } else {
            let ip = |at| Some(IpAddr::from(Ipv4Addr::from(take::<4>(b, at)?)));
            (ip(8)?, ip(12)?, 16)
        };
        Some(Packet {
            pid: u32::from_le_bytes(take(b, 0)?),
            size: u32::from_le_bytes(take(b, 4)?),
            dst: (dst, u16::from_be_bytes(take(b, ports)?)),
            src: (src, u16::from_be_bytes(take(b, ports + 2)?)),
            udp,
            received,
        })
    }

    /// `None` for traffic that never leaves the PC.
    fn remote(&self, local: &[IpAddr]) -> Option<(IpAddr, u16)> {
        let (dst, src) = (self.dst.0, self.src.0);
        if dst.is_loopback() || src.is_loopback() {
            return None;
        }
        let ours = |ip: IpAddr| ip.is_unspecified() || local.contains(&ip);
        match (ours(dst), ours(src)) {
            (true, true) => None,
            (true, false) => Some(self.src),
            // Our own multicast, handed back to a listener on this PC.
            (false, true) if self.udp && self.received && dst.is_multicast() => None,
            (false, true) => Some(self.dst),
            // Multicast from a neighbour, or an address newer than our list.
            (false, false) if self.udp && self.received => Some(self.src),
            (false, false) => Some(self.dst),
        }
    }
}

impl Counts {
    fn add(&mut self, p: &Packet) {
        let Some((remote, port)) = p.remote(&self.local) else { return };
        let mut key = Flow { pid: p.pid, remote, port, udp: p.udp };
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&key) {
            key = Flow { remote: Ipv4Addr::UNSPECIFIED.into(), port: 0, ..key };
            if self.flows.len() >= MAX_FLOWS + SPARE_FLOWS && !self.flows.contains_key(&key) {
                self.unrecorded += 1;
                return;
            }
        }
        let bytes = self.flows.entry(key).or_default();
        if p.received {
            bytes.down += p.size as u64;
        } else {
            bytes.up += p.size as u64;
        }
    }
}

/// Raw DNS answers, length-prefixed, waiting to be parsed off the ETW thread.
struct DnsQueue {
    bytes: Box<[u8]>,
    used: usize,
}

impl Default for DnsQueue {
    fn default() -> Self {
        DnsQueue { bytes: vec![0; DNS_QUEUE].into(), used: 0 }
    }
}

impl DnsQueue {
    /// Full means a name is missed, never that the ETW thread waits.
    fn push(&mut self, payload: &[u8]) {
        let Ok(len) = u16::try_from(payload.len()) else { return };
        let end = self.used + 2 + payload.len();
        let Some(slot) = self.bytes.get_mut(self.used..end) else { return };
        slot[..2].copy_from_slice(&len.to_le_bytes());
        slot[2..].copy_from_slice(payload);
        self.used = end;
    }

    fn entries(mut raw: &[u8]) -> impl Iterator<Item = &[u8]> {
        std::iter::from_fn(move || {
            let (len, rest) = raw.split_first_chunk::<2>()?;
            let (entry, rest) = rest.split_at_checked(u16::from_le_bytes(*len) as usize)?;
            raw = rest;
            Some(entry)
        })
    }
}

/// QueryName, QueryType u32, QueryOptions u64, QueryStatus u32, QueryResults. Results look like
/// `type:  5 alias.example;192.0.2.1;::ffff:192.0.2.2;`.
fn parse_dns(b: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    /// Text up to its NUL. Unterminated text is refused: a cut address can still look valid.
    fn text(b: &[u8]) -> Option<(String, &[u8])> {
        let units = b.as_chunks::<2>().0;
        let end = units.iter().position(|u| *u == [0, 0])?;
        let wide: Vec<u16> = units[..end].iter().map(|u| u16::from_le_bytes(*u)).collect();
        Some((String::from_utf16_lossy(&wide), &b[(end + 1) * 2..]))
    }
    let (host, rest) = text(b)?;
    let (fixed, rest) = rest.split_first_chunk::<16>()?;
    if host.is_empty() || fixed[12..] != [0; 4] {
        return None;
    }
    let (results, _) = text(rest)?;
    let addresses = results.split(';').filter_map(|r| r.trim().parse::<IpAddr>().ok());
    // Block lists answer 0.0.0.0 for every name, which would label unrelated rows.
    let addresses = addresses.map(|ip| ip.to_canonical()).filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
    Some((host.trim_end_matches('.').to_ascii_lowercase(), addresses.collect()))
}

/// Least recently used addresses go first, a quarter at a time, so eviction is rare.
struct Hosts {
    map: HashMap<IpAddr, (Arc<str>, u64)>,
    clock: u64,
    max: usize,
}

impl Hosts {
    fn new(max: usize) -> Hosts {
        Hosts { map: HashMap::new(), clock: 0, max }
    }

    fn get(&mut self, ip: IpAddr) -> Option<Arc<str>> {
        self.clock += 1;
        let (host, used) = self.map.get_mut(&ip)?;
        *used = self.clock;
        Some(host.clone())
    }

    fn put(&mut self, ip: IpAddr, host: Arc<str>) {
        if self.map.len() >= self.max && !self.map.contains_key(&ip) {
            let mut ages: Vec<u64> = self.map.values().map(|(_, used)| *used).collect();
            let (_, cutoff, _) = ages.select_nth_unstable(self.max / 4);
            let cutoff = *cutoff;
            self.map.retain(|_, (_, used)| *used > cutoff);
        }
        self.clock += 1;
        self.map.insert(ip, (host, self.clock));
    }
}

fn local_addresses() -> Result<Vec<IpAddr>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: on success the table holds NumEntries rows and is freed once, after the last read.
    // Each address is read from the union field its family selects.
    unsafe {
        GetUnicastIpAddressTable(AF_UNSPEC, &mut table).ok()?;
        let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast(), (*table).NumEntries as usize);
        let found = rows.iter().filter_map(|row: &windows::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW| {
            match row.Address.si_family {
                AF_INET => Some(Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
                AF_INET6 => Some(IpAddr::from(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)).to_canonical()),
                _ => None,
            }
        });
        let found = found.collect();
        FreeMibTable(table.cast());
        Ok(found)
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(size: u32, dst: [u8; 4], src: [u8; 4], dport: u16, sport: u16) -> Vec<u8> {
        let mut b = 42u32.to_le_bytes().to_vec();
        b.extend(size.to_le_bytes());
        b.extend(dst);
        b.extend(src);
        b.extend(dport.to_be_bytes());
        b.extend(sport.to_be_bytes());
        b
    }

    fn v6(dst: &str, src: &str) -> Vec<u8> {
        let mut b = 7u32.to_le_bytes().to_vec();
        b.extend(900u32.to_le_bytes());
        b.extend(dst.parse::<Ipv6Addr>().unwrap().octets());
        b.extend(src.parse::<Ipv6Addr>().unwrap().octets());
        b.extend(443u16.to_be_bytes());
        b.extend(50000u16.to_be_bytes());
        b
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const ME: [u8; 4] = [192, 168, 1, 2];

    fn counts() -> Counts {
        Counts { flows: HashMap::new(), local: vec![ME.into(), ip("2001:db8::2")], unrecorded: 0 }
    }

    #[test]
    fn parses_both_families() {
        let p = Packet::parse(10, &v4(1500, [1, 1, 1, 1], ME, 443, 49152)).unwrap();
        assert_eq!((p.pid, p.size, p.udp, p.received), (42, 1500, false, false));
        assert_eq!((p.dst, p.src), ((ip("1.1.1.1"), 443), (ME.into(), 49152)));
        let p = Packet::parse(59, &v6("2606:4700::1111", "2001:db8::2")).unwrap();
        assert_eq!((p.pid, p.dst, p.udp, p.received), (7, (ip("2606:4700::1111"), 443), true, true));
        let p = Packet::parse(26, &v6("::ffff:8.8.8.8", "::ffff:192.168.1.2")).unwrap();
        assert_eq!(p.dst.0, ip("8.8.8.8"));
    }

    #[test]
    fn truncated_and_uncounted_events_are_ignored() {
        for (id, whole) in [(11, v4(1, [1, 1, 1, 1], ME, 1, 2)), (27, v6("2606::1", "2001:db8::2"))] {
            assert!(Packet::parse(id, &whole).is_some());
            for end in 0..whole.len() {
                assert!(Packet::parse(id, &whole[..end]).is_none());
            }
        }
        for id in [0, 12, 13, 14, 15, 17, 18, 28, 34, 49, 3008] {
            assert!(Packet::parse(id, &[0; 64]).is_none());
        }
    }

    #[test]
    fn remote_end_whichever_way_round_it_is_reported() {
        let mut c = counts();
        c.add(&Packet::parse(10, &v4(100, [1, 1, 1, 1], ME, 443, 5000)).unwrap());
        c.add(&Packet::parse(11, &v4(40, [1, 1, 1, 1], ME, 443, 5000)).unwrap());
        c.add(&Packet::parse(11, &v4(2, ME, [1, 1, 1, 1], 5000, 443)).unwrap());
        let key = Flow { pid: 42, remote: ip("1.1.1.1"), port: 443, udp: false };
        assert_eq!(c.flows, HashMap::from([(key, Bytes { down: 42, up: 100 })]));
    }

    #[test]
    fn local_traffic_is_dropped_and_multicast_belongs_to_its_sender() {
        let mut c = counts();
        c.add(&Packet::parse(10, &v4(9, [127, 0, 0, 1], [127, 0, 0, 1], 80, 5000)).unwrap());
        c.add(&Packet::parse(10, &v4(9, ME, ME, 80, 5000)).unwrap());
        c.add(&Packet::parse(43, &v4(9, [239, 255, 255, 250], ME, 1900, 1900)).unwrap());
        assert!(c.flows.is_empty());
        c.add(&Packet::parse(43, &v4(9, [239, 255, 255, 250], [192, 168, 1, 77], 1900, 6000)).unwrap());
        assert_eq!(c.flows.keys().next().unwrap().remote, ip("192.168.1.77"));
    }

    #[test]
    fn a_flood_of_remotes_folds_into_the_process() {
        let mut c = counts();
        for i in 0..MAX_FLOWS as u32 + 50 {
            let to = (0x0800_0000 + i).to_be_bytes();
            c.add(&Packet::parse(10, &v4(10, to, ME, 443, 5000)).unwrap());
        }
        assert_eq!(c.flows.len(), MAX_FLOWS + 1);
        let folded = Flow { pid: 42, remote: ip("0.0.0.0"), port: 0, udp: false };
        assert_eq!(c.flows[&folded].up, 500);
        assert_eq!(c.flows.values().map(|b| b.up).sum::<u64>(), (MAX_FLOWS as u64 + 50) * 10);
    }

    fn dns(host: &str, status: u32, results: &str) -> Vec<u8> {
        let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut b = wide(host);
        b.extend(1u32.to_le_bytes());
        b.extend(0x4000_0000u64.to_le_bytes());
        b.extend(status.to_le_bytes());
        b.extend(wide(results));
        b
    }

    #[test]
    fn dns_answers() {
        let b = dns("Www.Example.com", 0, "type:  5 a.example.net;93.184.216.34;::ffff:1.2.3.4;0.0.0.0;2606::1;");
        let (host, ips) = parse_dns(&b).unwrap();
        assert_eq!(host, "www.example.com");
        assert_eq!(ips, [ip("93.184.216.34"), ip("1.2.3.4"), ip("2606::1")]);
        assert!(parse_dns(&dns("x.test", 9003, "")).is_none());
        for end in 0..b.len() {
            assert!(parse_dns(&b[..end]).is_none());
        }
    }

    #[test]
    fn dns_queue_keeps_whole_entries_and_never_overflows() {
        let mut q = DnsQueue::default();
        q.push(b"one");
        q.push(b"");
        q.push(b"three");
        let got: Vec<&[u8]> = DnsQueue::entries(&q.bytes[..q.used]).collect();
        assert_eq!(got, [&b"one"[..], b"", b"three"]);
        for _ in 0..100 {
            q.push(&[1; 5000]);
        }
        assert!(q.used <= DNS_QUEUE);
        assert!(DnsQueue::entries(&q.bytes[..q.used]).skip(3).all(|e| e.len() == 5000));
    }

    #[test]
    fn hosts_evicts_the_least_recently_used() {
        let mut h = Hosts::new(8);
        let at = |i: u8| IpAddr::from([10, 0, 0, i]);
        for i in 0..8 {
            h.put(at(i), "a".into());
        }
        assert!(h.get(at(0)).is_some());
        h.put(at(8), "b".into());
        assert!(h.map.len() <= 8);
        assert!(h.get(at(0)).is_some() && h.get(at(8)).is_some());
        assert!(h.get(at(1)).is_none());
    }

    #[test]
    fn local_addresses_include_loopback() {
        assert!(local_addresses().unwrap().contains(&ip("127.0.0.1")));
    }

    #[test]
    #[ignore = "starts a real ETW session: needs administrator rights and stops a running OrcaWire-Traffic session"]
    fn live_session_counts_and_stops() {
        let trace = Trace::start().unwrap();
        let _ = std::net::TcpStream::connect("one.one.one.one:80").and_then(|mut s| {
            use std::io::{Read, Write};
            s.write_all(b"HEAD / HTTP/1.0\r\n\r\n")?;
            s.read(&mut [0; 512])
        });
        std::thread::sleep(std::time::Duration::from_secs(3));
        let mut batch = Batch::default();
        trace.drain(&mut batch);
        assert!(trace.is_running());
        let own = batch.flows.iter().find(|(f, _)| f.pid == std::process::id() && f.port == 80);
        let (flow, bytes) = own.expect("own traffic");
        assert!(bytes.down > 0 && bytes.up > 0);
        assert_eq!(trace.host(flow.remote).as_deref(), Some("one.one.one.one"));
    }
}
