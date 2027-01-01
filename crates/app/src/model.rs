//! Interface state: a fixed ring of samples plus per-app totals. Memory does not grow with time.
use crate::traffic::Swells;
use std::{cell::OnceCell, collections::{HashMap, VecDeque}, rc::Rc};
use orcawire_proto::*;

pub const WINDOW: usize = 300;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sort {
    Total,
    Down,
    Up,
}

#[derive(Default, Clone)]
pub struct Model {
    /// One per second, oldest first; seconds without a report are kept as empty ones.
    pub samples: VecDeque<Tick>,
    pub apps: HashMap<AppId, Row>,
    pub order: Vec<AppId>,
    /// Worked out when the app list first needs it, and dropped with the next sample.
    swells: OnceCell<Rc<Swells>>,
}

#[derive(Clone)]
pub struct Row {
    pub info: AppInfo,
    pub now: Bytes,
    pub total: Bytes,
}

pub fn add(a: &mut Bytes, b: Bytes) {
    a.down += b.down;
    a.up += b.up;
}

impl Model {
    pub fn put_app(&mut self, info: AppInfo) {
        match self.apps.get_mut(&info.id) {
            Some(r) => r.info = info,
            None => {
                self.order.push(info.id);
                self.apps.insert(info.id, Row { info, now: Bytes::default(), total: Bytes::default() });
            }
        }
    }

    pub fn tick(&mut self, t: Tick) {
        // Sleep or a lost connection leaves a gap; closing it up would misdate everything before it.
        if let Some(last) = self.samples.back().map(|l| l.unix_ms) {
            let missed = ((t.unix_ms - last + 500) / 1000 - 1).clamp(0, WINDOW as i64);
            for i in 1..=missed {
                self.push(Tick { unix_ms: last + i * 1000, total: Bytes::default(), apps: vec![] });
            }
        }
        self.apps.values_mut().for_each(|r| r.now = Bytes::default());
        for (id, b) in &t.apps {
            if let Some(r) = self.apps.get_mut(id) {
                r.now = *b;
                add(&mut r.total, *b);
            }
        }
        self.push(t);
    }

    /// Each app's last minute as waves.
    pub fn swells(&self) -> Rc<Swells> {
        self.swells.get_or_init(|| Rc::new(Swells::new(&self.samples))).clone()
    }

    fn push(&mut self, t: Tick) {
        self.swells.take();
        if self.samples.len() == WINDOW {
            self.samples.pop_front();
        }
        self.samples.push_back(t);
    }

    pub fn sort(&mut self, by: Sort) {
        let apps = &self.apps;
        self.order.sort_by_key(|id| {
            let r = &apps[id];
            let first = match by { Sort::Total => 0, Sort::Down => r.now.down, Sort::Up => r.now.up };
            (std::cmp::Reverse((first, r.total.down + r.total.up)), *id)
        });
    }

    /// What each app moved between two times, largest first.
    pub fn between(&self, from: i64, to: i64) -> Vec<(AppId, Bytes)> {
        let mut sums: HashMap<AppId, Bytes> = HashMap::new();
        for t in self.samples.iter().filter(|t| (from * 1000..to * 1000).contains(&t.unix_ms)) {
            t.apps.iter().for_each(|(id, b)| add(sums.entry(*id).or_default(), *b));
        }
        let mut rows: Vec<_> = sums.into_iter().collect();
        rows.sort_by_key(|(id, b)| (std::cmp::Reverse(b.down + b.up), *id));
        rows
    }
}

/// Next 1, 2, 3 or 5 step, at least 10 kB, so the scale changes rarely.
pub fn nice(v: u64) -> u64 {
    let mut p = 10_000u64;
    loop {
        for m in [1, 2, 3, 5] {
            if v <= p.saturating_mul(m) {
                return p.saturating_mul(m);
            }
        }
        p = p.saturating_mul(10);
    }
}

/// Value and unit. The steps sit just under each unit, so rounding never shows "1000 MB".
pub fn parts(v: u64) -> (String, &'static str) {
    let f = v as f64;
    match v {
        0..=999 => (v.to_string(), "B"),
        1_000..=999_499 => (format!("{:.0}", f / 1e3), "kB"),
        999_500..=999_949_999 => (format!("{:.1}", f / 1e6), "MB"),
        999_950_000..=999_994_999_999 => (format!("{:.2}", f / 1e9), "GB"),
        _ => (format!("{:.2}", f / 1e12), "TB"),
    }
}

pub fn human(v: u64) -> String {
    let (n, unit) = parts(v);
    format!("{n} {unit}")
}

/// For values that are round by design: "3 MB", "1 TB".
pub fn round(v: u64) -> String {
    let (n, unit) = parts(v);
    format!("{} {unit}", if n.contains('.') { n.trim_end_matches('0').trim_end_matches('.') } else { &n })
}

pub fn times(n: u32) -> String {
    if n == 1 { "1 attempt".into() } else { format!("{n} attempts") }
}

pub fn demo_prompts() -> Vec<Prompt> {
    let app = |id, path: &str, name: &str, publisher: Option<&str>| AppInfo {
        id, path: path.into(), name: name.into(), publisher: publisher.map(Into::into), rule: Rule::Unset, until: None, checked: true, first_seen: 0,
    };
    vec![
        Prompt {
            id: 1,
            app: app(9, r"C:\Users\sample\AppData\Local\Gannet\gannet.exe", "Gannet", None),
            remote: Remote { addr: [203, 0, 113, 24].into(), port: 443, host: Some("api.gannet.example".into()), country: Some(*b"NL") },
            inbound: false,
            attempts: 3,
            started_by: Some("Orchard Browser".into()),
        },
        Prompt {
            id: 2,
            app: app(10, r"C:\Program Files\Lanternfish Colour Management Workgroup Edition\bin\lanternfish-profile-helper.exe", "Lanternfish Colour Management Workgroup Edition", Some("Sample publisher")),
            remote: Remote { addr: [203, 0, 113, 77].into(), port: 443, host: Some("profiles-eu-west.distribution.lanternfish.example".into()), country: Some(*b"DE") },
            inbound: false,
            attempts: 1,
            started_by: None,
        },
    ]
}

/// Invented history with a quiet night, for `--demo`.
pub fn demo_history(from: i64, step: i64, n: usize) -> Vec<Bytes> {
    (0..n as i64).map(|i| {
        let at = from + i * step;
        let busy = (((at.rem_euclid(86_400)) as f64 / 86_400. * std::f64::consts::TAU - 2.4).sin().max(0.04) * 1000.) as u64;
        let t = demo_tick((at / step) as u64 * 3);
        Bytes { down: t.total.down * busy / 1000 * step as u64, up: t.total.up * busy / 1000 * step as u64 }
    }).collect()
}

pub fn demo_remotes() -> Vec<(Remote, Bytes)> {
    [("video.example", 443, *b"NL", 3_604_000_000u64, 88_000_000u64), ("images.example", 443, *b"US", 612_000_000, 14_000_000), ("sync.example", 443, *b"US", 96_000_000, 41_000_000), ("", 80, *b"MA", 2_400_000, 310_000)]
        .iter().map(|&(h, port, c, down, up)| (Remote { addr: [203, 0, 113, 80].into(), port, host: (!h.is_empty()).then(|| h.into()), country: Some(c) }, Bytes { down, up })).collect()
}

/// Kiln Updater trying again, for `--demo`.
pub fn demo_blocked(at: i64) -> BlockedRow {
    BlockedRow { at, app: 4, remote: Remote { addr: [203, 0, 113, 80].into(), port: 443, host: Some("updates.kiln.example".into()), country: Some(*b"DE") }, reason: BlockReason::UserRule, count: 2 }
}

pub fn demo_log(now: i64) -> (Vec<Alert>, Vec<BlockedRow>) {
    let alert = |id, ago, kind, app, detail: &str| Alert { id, at: now - ago, kind, app, detail: detail.into(), read: id > 1 };
    let remote = |host: &str, country| Remote { addr: [203, 0, 113, 80].into(), port: 443, host: Some(host.into()), country: Some(country) };
    (
        vec![
            alert(1, 340, AlertKind::AppChanged, Some(3), "Pressroom was updated. Same publisher: Sample publisher."),
            alert(2, 5_100, AlertKind::FirstActivity, Some(5), "OrcaWire had not seen Field Notes before (Sample publisher)."),
            alert(3, 93_000, AlertKind::DnsChanged, None, "DNS servers on Wi-Fi changed from 192.0.2.1 to 192.0.2.53."),
        ],
        vec![
            BlockedRow { at: now - 48, app: 4, remote: remote("updates.kiln.example", *b"DE"), reason: BlockReason::UserRule, count: 14 },
            BlockedRow { at: now - 610, app: 12, remote: remote("cdn.gannet.example", *b"NL"), reason: BlockReason::AwaitingAnswer, count: 6 },
            BlockedRow { at: now - 7_900, app: 2, remote: remote("sync.example", *b"US"), reason: BlockReason::BlockAll, count: 3 },
        ],
    )
}

/// What "Show older" finds in the sample log.
pub fn demo_older(now: i64) -> Vec<Alert> {
    [(4, 190_000, AlertKind::NewDevice, None, "A device was seen on your network for the first time, at 192.0.2.40 (02:00:5e:10:00:28)."), (5, 272_000, AlertKind::FirstActivity, Some(2), "OrcaWire had not seen Tern Sync before (Sample publisher).")]
        .map(|(id, ago, kind, app, detail)| Alert { id, at: now - ago, kind, app, detail: detail.into(), read: true }).into()
}

/// Changes to the sample PC, newest first.
pub fn demo_changes(now: i64) -> Vec<Change> {
    use {Action::*, Area::*};
    const RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
    let apps = demo_apps();
    let app = |id: AppId| apps.iter().find(|a| a.id == id).map_or(Actor::Unknown, |a| Actor::Program { name: a.name.clone(), path: a.path.clone() });
    let explorer = || Actor::Program { name: "Windows Explorer".into(), path: r"C:\Windows\explorer.exe".into() };
    let none = || Actor::NotReported;
    type Sample<'a> = (i64, Area, Action, &'a str, &'a str, Option<&'a str>, Option<&'a str>, Actor, u32);
    let all: [Sample; 20] = [
        (40, Files, Changed, "Budget.xlsx", r"C:\Users\Sam\Documents\Budget.xlsx", None, None, Actor::Unknown, 3),
        (180, Files, Added, "Budget.xlsx", r"E:\Budget.xlsx", None, None, explorer(), 1),
        (210, Usb, Added, "Sample USB Flash Drive", r"USBSTOR\DISK&VEN_SAMPLE&PROD_FLASH\0123456789", None, Some("Sample maker"), none(), 1),
        (420, Files, Recycled, "Old notes.txt", r"C:\Users\Sam\Desktop\Old notes.txt", None, None, explorer(), 1),
        (900, Services, Stopped, "Kiln Update Service", r"HKLM\SYSTEM\CurrentControlSet\Services\KilnUpdate", None, None, none(), 4),
        (1_300, Files, Added, "Photos", r"C:\Users\Sam\Pictures\Photos", None, None, app(2), 214),
        (1_900, Accounts, Unlocked, "Sam", "", None, Some("At this PC"), none(), 1),
        (2_050, Accounts, SignInFailed, "Sam", "", None, Some("At this PC"), none(), 2),
        (3_900, Startup, Added, "Kiln Updater", RUN, None, Some(r"C:\Program Files\Kiln\updater.exe (with arguments)"), app(4), 1),
        (3_930, Services, Added, "Kiln Update Service", r"HKLM\SYSTEM\CurrentControlSet\Services\KilnUpdate", None, Some(r"C:\Program Files\Kiln\service.exe, starts automatically, runs as LocalSystem"), none(), 1),
        (3_960, Programs, Changed, "Kiln", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kiln", Some("Version 4.1, Kiln Works"), Some("Version 4.2, Kiln Works"), app(4), 1),
        (3_990, Files, Changed, "kiln.exe", r"C:\Program Files\Kiln\kiln.exe", None, None, app(4), 1),
        (7_200, Registry, Changed, "EnableLUA", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", Some("1"), Some("0"), Actor::Unknown, 1),
        (9_400, Startup, Added, "Kiln Daily", r"Task Scheduler\Kiln\Kiln Daily", None, Some(r"C:\Program Files\Kiln\updater.exe (with arguments)"), none(), 1),
        (88_000, Files, Renamed, "Report final.docx", r"C:\Users\Sam\Documents\Report final.docx", Some(r"C:\Users\Sam\Documents\Report.docx"), None, explorer(), 1),
        (90_500, Usb, Removed, "Sample USB Flash Drive", r"USBSTOR\DISK&VEN_SAMPLE&PROD_FLASH\0123456789", None, None, none(), 1),
        (93_000, Registry, Removed, "Blocked folder", r"HKLM\SOFTWARE\Policies\Sample", Some("1"), None, Actor::Ended, 1),
        (95_000, Programs, Added, "Field Notes", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\FieldNotes", None, Some("Version 1.0, Sample publisher"), Actor::Unknown, 1),
        (97_000, Accounts, SignedIn, "Sam", "", None, Some("At this PC"), none(), 1),
        (97_100, Services, Changed, "Print Spooler", r"HKLM\SYSTEM\CurrentControlSet\Services\Spooler", Some(r"C:\Windows\System32\spoolsv.exe, starts automatically"), Some(r"C:\Windows\System32\spoolsv.exe, turned off"), none(), 1),
    ];
    debug_assert!(all.iter().filter(|s| s.1 == Services).all(|s| s.4.starts_with(SERVICES)));
    let n = all.len() as i64;
    all.into_iter().enumerate().map(|(i, (ago, area, action, what, place, before, after, actor, count))| Change {
        id: n - i as i64, first: now - ago, last: now - ago + if count > 1 { 30 } else { 0 }, count, area, action, what: what.into(), place: place.into(),
        before: before.map(Into::into), after: after.map(Into::into), actor, earlier: what == "Print Spooler", many: what == "Photos", undone: false,
    }).collect()
}

pub fn demo_changers(now: i64) -> Vec<Changer> {
    let mut out: Vec<Changer> = vec![];
    for c in demo_changes(now) {
        let Actor::Program { name, path } = c.actor else { continue };
        let i = out.iter().position(|x| x.path == path).unwrap_or_else(|| {
            out.push(Changer { name, path, last: c.last, counts: vec![] });
            out.len() - 1
        });
        match out[i].counts.iter_mut().find(|x| x.0 == c.area) {
            Some(x) => x.1 += c.count as u64,
            None => out[i].counts.push((c.area, c.count as u64)),
        }
    }
    out.iter_mut().for_each(|c| c.counts.sort());
    out
}

pub fn demo_devices(now: i64) -> Vec<Device> {
    [("Living room printer", 21u8, 60, 900_000), ("", 34, 4_000, 7_000), ("study-laptop", 40, 12, 900_000)]
        .map(|(n, last, ago, first)| Device { addr: [192, 0, 2, last].into(), mac: [2, 0, 0x5E, 0x10, 0, last], name: (!n.is_empty()).then(|| n.into()), first_seen: now - first, last_seen: now - ago })
        .into()
}

pub fn demo_usage(by: Dimension) -> Vec<UsageRow> {
    let rows: &[(&str, u64, u64)] = match by {
        Dimension::App => &[("1", 4_812_000_000, 212_000_000), ("2", 1_930_000_000, 1_404_000_000), ("3", 402_000_000, 61_000_000), ("0", 151_000_000, 24_000_000)],
        Dimension::Host => &[("video.example", 3_604_000_000, 88_000_000), ("sync.example", 1_930_000_000, 1_404_000_000), ("203.0.113.80", 640_000_000, 12_000_000), ("profiles-eu-west.distribution.lanternfish.example", 41_000_000, 2_000_000)],
        Dimension::Country => &[("NL", 3_911_000_000, 1_120_000_000), ("US", 2_208_000_000, 431_000_000), ("MA", 702_000_000, 96_000_000), ("DE", 474_000_000, 54_000_000)],
        Dimension::Port => &[("443", 6_904_000_000, 1_655_000_000), ("80", 311_000_000, 9_000_000), ("3478", 96_000_000, 81_000_000), ("53", 4_100_000, 1_900_000), ("49731", 700_000, 40_000)],
    };
    // Everything but the app list says whose traffic it was.
    let part = |v: u64, i: u64| v * [58, 24, 11][i as usize] / if v > 5_000_000_000 { 100 } else { 93 };
    rows.iter().map(|r| UsageRow {
        key: r.0.into(),
        bytes: Bytes { down: r.1, up: r.2 },
        apps: if by == Dimension::App { vec![] } else { (0..3).map(|i| (i as AppId + 1, Bytes { down: part(r.1, i), up: part(r.2, i) })).collect() },
        more: if r.0 == "443" { 9 } else { 0 },
    }).collect()
}

pub fn demo_trace(app: AppId, now: i64) -> Trace {
    match app {
        2 | 3 => {
            let mut t = demo_trace(1, now);
            let name = if app == 2 { "Tern Sync" } else { "Pressroom" };
            (t.file.description, t.file.product) = (Some(name.into()), Some(name.into()));
            t.running = if app == 2 { vec![Running { pid: 9_412, started: now - 6_000, user: Some("sample".into()), services: vec![], listening: vec![(22_000, false)], parents: t.launches[0].parents.clone() }] } else { vec![] };
            return t;
        }
        5 => return Trace::default(),
        11 => return demo_services(now),
        12 => return Trace {
            file: FileFacts { description: Some("Runtime Broker".into()), company: Some("Microsoft Corporation".into()), created: Some(now - 7_300), modified: Some(now - 7_300), size: 912_384, sha256: Some("41d08ce7".repeat(8)), ..Default::default() },
            running: vec![Running { pid: 18_220, started: now - 700, user: Some("sample".into()), services: vec![], listening: vec![(49_731, false)], parents: vec![] }],
            launches: vec![],
        },
        KERNEL => return Trace::default(),
        _ => {}
    }
    let by = |pid, name: &str, path: &str, app| Parent { pid, name: name.into(), path: Some(path.into()), app };
    let explorer = by(6_120, "Windows Explorer", r"C:\Windows\explorer.exe", None);
    let sync = by(9_412, "Tern Sync", r"C:\Program Files\Tern Sync\tern-sync.exe", Some(2));
    Trace {
        file: FileFacts {
            description: Some("Orchard Browser".into()), company: Some("Sample publisher".into()), product: Some("Orchard Browser".into()), version: Some("14.2.1.880".into()),
            created: Some(now - 41 * 86_400), modified: Some(now - 6 * 86_400), size: 3_418_624, sha256: Some("9f2b6c0d".repeat(8)),
        },
        running: (0..12).map(|i| Running {
            pid: 14_208 - i * 36, started: now - 5_400, user: Some("sample".into()), services: vec![], listening: if i == 3 { vec![(5353, true)] } else { vec![] },
            parents: vec![by(11_876, "Orchard Browser", r"C:\Program Files\Orchard Browser\orchard-browser.exe", Some(1)), sync.clone(), explorer.clone()],
        }).chain([Running { pid: 11_876, started: now - 5_402, user: Some("sample".into()), services: vec![], listening: vec![], parents: vec![sync.clone(), explorer.clone()] }]).collect(),
        launches: vec![Launch { at: now - 86_400, parents: vec![explorer] }],
    }
}

/// Id of the sample entry for the Windows kernel.
pub const KERNEL: AppId = 13;

fn demo_services(now: i64) -> Trace {
    let by = |pid, name: &str, path: &str| Parent { pid, name: name.into(), path: Some(path.into()), app: None };
    let service = |i: u32, user: &str, names: &[(&str, &str)], listening: &[(u16, bool)]| Running {
        pid: 1_140 + i * 212, started: now - 93_000 + i as i64 * 40, user: Some(user.into()), services: names.iter().map(|n| (n.0.into(), n.1.into())).collect(), listening: listening.into(),
        parents: vec![by(884, "Services and Controller app", r"C:\Windows\System32\services.exe"), by(772, "Windows Start-Up Application", r"C:\Windows\System32\wininit.exe")],
    };
    Trace {
        file: FileFacts {
            description: Some("Host Process for Windows Services".into()), company: Some("Microsoft Corporation".into()), version: Some("10.0.26100.1".into()),
            created: Some(now - 210 * 86_400), modified: Some(now - 210 * 86_400), size: 88_232, sha256: Some("c07d55e1".repeat(8)), ..Default::default()
        },
        running: vec![
            service(9, "SYSTEM", &[("wuauserv", "Windows Update")], &[]),
            service(8, "NETWORK SERVICE", &[("NlaSvc", "Network Location Awareness"), ("Dnscache", "DNS Client"), ("LanmanWorkstation", "Workstation"), ("CryptSvc", "Cryptographic Services")], &[(5353, true), (5355, true)]),
            service(7, "LOCAL SERVICE", &[("SSDPSRV", "SSDP Discovery")], &[(1900, true)]),
            service(6, "SYSTEM", &[("Schedule", "Task Scheduler")], &[(49_668, false)]),
            service(5, "LOCAL SERVICE", &[("EventLog", "Windows Event Log")], &[]),
            service(4, "LOCAL SERVICE", &[("Dhcp", "DHCP Client")], &[]),
            service(3, "SYSTEM", &[("Audiosrv", "Windows Audio")], &[]),
            service(2, "SYSTEM", &[("WlanSvc", "WLAN AutoConfig")], &[]),
        ],
        launches: vec![],
    }
}

/// Everyday name for a remote port.
pub fn port_name(port: &str) -> Option<&'static str> {
    Some(match port {
        "443" | "8443" => "Secure web", "80" | "8080" => "Web", "53" => "Name lookup", "853" => "Encrypted name lookup", "22" => "SSH", "25" | "465" | "587" => "Mail sending",
        "993" | "143" | "110" | "995" => "Mail reading", "123" => "Clock sync", "3389" => "Remote desktop", "5900" => "Screen sharing (VNC)", "445" | "137" | "138" | "139" => "File sharing",
        "21" => "File transfer (FTP)", "23" => "Telnet", "67" | "68" | "546" | "547" => "Network address setup", "389" => "Directory lookup", "636" => "Secure directory lookup",
        "500" | "4500" => "VPN (IPsec)", "1194" => "VPN (OpenVPN)", "51820" => "VPN (WireGuard)", "1900" | "5353" => "Local device discovery", "5355" => "Local name lookup",
        "3478" | "19302" => "Call setup", "5222" => "Chat messages", "5228" => "Google notifications", "1883" | "8883" => "Smart device messages", "7680" => "Windows update sharing",
        "1433" => "SQL Server", "3306" => "MySQL", "5432" => "PostgreSQL", "6881" => "BitTorrent", "27015" => "Steam games", "25565" => "Minecraft", _ => return None,
    })
}

/// Invented apps and traffic for `--demo`; the window labels it as sample data.
pub fn demo_apps() -> Vec<AppInfo> {
    ["Larkmail", "Orchard Browser", "Tern Sync", "Pressroom", "Kiln Updater", "Field Notes"].iter().enumerate()
        .map(|(i, n)| AppInfo {
            id: i as u32,
            path: format!(r"C:\Program Files\{n}\{}.exe", n.to_lowercase().replace(' ', "-")),
            name: n.to_string(),
            publisher: (i != 4).then(|| "Sample publisher".into()),
            rule: if i == 4 { Rule::Block } else { Rule::Allow },
            until: None,
            checked: true,
            first_seen: 0,
        })
        .chain([
            (11, r"C:\Windows\System32\svchost.exe", "Host Process for Windows Services", Some("Microsoft Windows"), Rule::Allow),
            (12, r"C:\Users\sample\Downloads\RuntimeBroker.exe", "Runtime Broker", None, Rule::Unset),
            (KERNEL, "System", "Windows kernel", None, Rule::Allow),
        ].map(|(id, path, name, publisher, rule)| AppInfo {
            id, path: path.into(), name: name.into(), publisher: publisher.map(Into::into), rule, until: None, checked: true, first_seen: crate::time::now() - if id == 12 { 7_200 } else { 5_000_000 },
        }))
        .collect()
}

pub fn demo_tick(n: u64) -> Tick {
    let mut apps = Vec::new();
    let mut total = Bytes::default();
    for id in [0u32, 1, 2, 3, 5] {
        let mut x = (n / 3 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (id as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 29)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 32;
        if x % 5 > 2 {
            continue;
        }
        let size = [90_000, 2_600_000, 700_000, 240_000, 0, 30_000][id as usize];
        let b = Bytes { down: x % size, up: (x >> 20) % (size / if id == 2 { 1 } else { 6 }) };
        total.down += b.down;
        total.up += b.up;
        apps.push((id, b));
    }
    Tick { unix_ms: n as i64 * 1000, total, apps }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_steps() {
        assert_eq!([nice(0), nice(10_001), nice(2_100_000)], [10_000, 20_000, 3_000_000]);
        assert!(nice(u64::MAX) == u64::MAX);
    }

    #[test]
    fn ring_is_bounded_and_totals_add_up() {
        let mut m = Model::default();
        demo_apps().into_iter().for_each(|a| m.put_app(a));
        let mut sum = 0;
        for n in 0..1000 {
            let t = demo_tick(n);
            sum += t.total.down;
    m.tick(t);
        }
        assert_eq!(m.samples.len(), WINDOW);
        assert_eq!(m.apps.values().map(|r| r.total.down).sum::<u64>(), sum);
    }

    #[test]
    fn waves_are_worked_out_once_a_second_and_a_paused_copy_keeps_its_own() {
        let mut m = Model::default();
        (0..90).for_each(|n| m.tick(demo_tick(n)));
        let (first, paused) = (m.swells(), m.clone());
        assert!(Rc::ptr_eq(&first, &m.swells()));
        m.tick(demo_tick(90));
        assert!(!Rc::ptr_eq(&first, &m.swells()) && Rc::ptr_eq(&first, &paused.swells()));
    }

    #[test]
    fn units_roll_over_before_they_look_wrong() {
        assert_eq!([human(999), human(999_499), human(999_999), human(999_950_000), human(1_000_000_000_000)], ["999 B", "999 kB", "1.0 MB", "1.00 GB", "1.00 TB"]);
        assert_eq!([round(3_000_000), round(1_000_000_000_000), round(50_000_000_000), round(100_000), round(0)], ["3 MB", "1 TB", "50 GB", "100 kB", "0 B"]);
        assert_eq!([times(1), times(3)], ["1 attempt", "3 attempts"]);
    }

    #[test]
    fn gaps_keep_their_place() {
        let mut m = Model::default();
        let at = |s: i64| Tick { unix_ms: s * 1000, total: Bytes { down: 1, up: 0 }, apps: vec![(7, Bytes { down: 1, up: 0 })] };
        m.tick(at(100));
        m.tick(at(101));
        m.tick(Tick { unix_ms: 102_400, ..at(0) }); // Late, but nothing was missed.
        assert_eq!(m.samples.len(), 3);
        m.tick(at(112));
        assert_eq!((m.samples.len(), m.samples[3].total.down, m.samples.back().unwrap().unix_ms), (13, 0, 112_000));
        assert_eq!(m.between(101, 113), [(7, Bytes { down: 3, up: 0 })]);
        m.tick(at(90_000));
        assert_eq!(m.samples.len(), WINDOW);
    }
}
