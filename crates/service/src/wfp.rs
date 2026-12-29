//! Per-app blocking through the Windows Filtering Platform, in OrcaWire's own provider and sublayer.
//!
//! [`plan`] decides which filters should exist and [`Firewall::apply`] adds and removes the
//! difference. Only the user's own blocks are persistent. Everything else is in a dynamic
//! session, which Windows removes when the service ends for any reason.
//!
//! No filter sets CLEAR_ACTION_RIGHT, so a permit here never overrides Windows Firewall.
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::null_mut;
use std::sync::mpsc::SyncSender;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use orcawire_proto::{BlockReason, Mode, Rule};
use windows::core::{w, Error, Result, GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA1_ALG_HANDLE};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::identity::{dos_to_nt, path_key, wide, SYSTEM};
use crate::install::ORCAWIRE;

const PROVIDER: GUID = GUID::from_u128(0xda1cca0e_81b5_4b2f_9377_3f0b2b1e7c61);
const SUBLAYER: GUID = GUID::from_u128(0x5e0b0c52_6c0d_4a43_8a0e_94d6c1f7b2a8);
const SUBLAYER_WEIGHT: u16 = 0xF000;

/// Services the PC needs to stay online while OrcaWire is asking.
const ESSENTIAL: [&str; 5] = ["Dhcp", "Dnscache", "NlaSvc", "W32Time", "CryptSvc"];

const UDP: u8 = 17;
const ICMPV6: u8 = 58;
/// Neighbour discovery, and the multicast group messages some switches need to deliver it.
const NEIGHBOUR_TYPES: [u16; 9] = [130, 131, 132, 133, 134, 135, 136, 137, 143];

/// Filters in a higher band win.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Band {
    Default = 0,
    UserAllow = 10,
    UserBlock = 12,
    Essential = 13,
    BlockAll = 14,
    Exempt = 15,
}

impl Band {
    /// Why a filter in this band blocks. `None` for bands that permit.
    fn reason(self) -> Option<BlockReason> {
        match self {
            Band::Default => Some(BlockReason::AwaitingAnswer),
            Band::UserBlock => Some(BlockReason::UserRule),
            Band::BlockAll => Some(BlockReason::BlockAll),
            Band::UserAllow | Band::Essential | Band::Exempt => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
}

impl Layer {
    const CONNECT: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];
    const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::AcceptV4, Layer::AcceptV6];

    fn key(self) -> GUID {
        match self {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    fn is_v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::AcceptV6)
    }

    fn inbound(self) -> bool {
        matches!(self, Layer::AcceptV4 | Layer::AcceptV6)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Subject {
    Everything,
    Loopback,
    Dhcp,
    NeighbourDiscovery,
    /// One service inside svchost, told apart by its service SID.
    Service(&'static str),
    App(String),
    /// Loopback is left out, so an app's own local connections keep working without OrcaWire.
    AppExceptLoopback(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Spec {
    layer: Layer,
    band: Band,
    subject: Subject,
    persistent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRule {
    /// DOS path, `\Device\...` path, or [`SYSTEM`].
    pub path: String,
    pub rule: Rule,
    /// Keep a block in force while the service is not running. Ignored for allows.
    pub persistent: bool,
}

/// `own` is this service's file and `svchost` the Windows service host.
fn plan(mode: Mode, rules: &[AppRule], own: &str, svchost: &str) -> HashSet<Spec> {
    let mut specs = HashSet::new();
    let mut add = |layers: &[Layer], band, subject: Subject, persistent| {
        specs.extend(layers.iter().map(|&layer| Spec { layer, band, subject: subject.clone(), persistent }));
    };
    let is_svchost = |path: &str| path_key(path) == path_key(svchost);
    let svchost_blocked = rules.iter().any(|r| r.rule == Rule::Block && is_svchost(&r.path));

    for r in rules {
        match r.rule {
            Rule::Block => {
                // Without the essential permits beside it, a block on svchost takes DHCP and DNS
                // away. Those permits end with the service, so this block has to as well.
                let persistent = r.persistent && !is_svchost(&r.path);
                add(&Layer::ALL, Band::UserBlock, Subject::AppExceptLoopback(r.path.clone()), persistent);
            }
            Rule::Allow if mode == Mode::Ask => {
                add(&Layer::CONNECT, Band::UserAllow, Subject::App(r.path.clone()), false);
            }
            Rule::Allow | Rule::Unset => {}
        }
    }
    match mode {
        Mode::Monitor => {}
        Mode::Ask => add(&Layer::CONNECT, Band::Default, Subject::Everything, false),
        Mode::BlockAll => add(&Layer::ALL, Band::BlockAll, Subject::Everything, false),
    }
    if mode != Mode::Monitor || svchost_blocked {
        // Inbound needs permits only where something of ours blocks inbound.
        let layers: &[Layer] = if mode == Mode::Ask && !svchost_blocked { &Layer::CONNECT } else { &Layer::ALL };
        let v6: Vec<Layer> = layers.iter().copied().filter(|l| l.is_v6()).collect();
        add(layers, Band::Exempt, Subject::Loopback, false);
        add(layers, Band::Exempt, Subject::Dhcp, false);
        add(&v6, Band::Exempt, Subject::NeighbourDiscovery, false);
        for service in ESSENTIAL {
            add(layers, Band::Essential, Subject::Service(service), false);
        }
        add(layers, Band::Essential, Subject::App(own.into()), false);
    }
    specs
}

/// A connection one of OrcaWire's own filters refused.
#[derive(Clone, Debug, PartialEq)]
pub struct Dropped {
    pub at_ms: i64,
    /// Lowercase NT path. Pass it to `Identity::from_nt`, off the callback thread.
    pub app_nt: String,
    pub remote: Option<IpAddr>,
    pub port: u16,
    /// IANA number: 6 TCP, 17 UDP.
    pub protocol: u8,
    pub inbound: bool,
    pub reason: BlockReason,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Tag {
    reason: BlockReason,
    inbound: bool,
}

/// What the drop callback reads. `Firewall` frees it after unsubscribing.
struct Watch {
    /// Our blocking filters by id. Never locked across a call into WFP.
    tags: RwLock<HashMap<u64, Tag>>,
    drops: SyncSender<Dropped>,
}

impl Watch {
    fn tag(&self, id: u64) -> Option<Tag> {
        self.tags.read().unwrap_or_else(|e| e.into_inner()).get(&id).copied()
    }

    fn edit(&self, f: impl FnOnce(&mut HashMap<u64, Tag>)) {
        f(&mut self.tags.write().unwrap_or_else(|e| e.into_inner()));
    }
}

pub struct Firewall {
    /// Holds the event subscription and the user's persistent blocks.
    lasting: Engine,
    /// Closing it removes every filter it added.
    dynamic: Engine,
    events: HANDLE,
    watch: Box<Watch>,
    active: HashMap<Spec, u64>,
    /// Persistent filters from an earlier run, replaced by the first `apply`.
    leftover: Vec<u64>,
    own: String,
    svchost: String,
}

// SAFETY: WFP handles may be used from any thread. `apply` takes `&mut self`, so calls do not overlap.
unsafe impl Send for Firewall {}

impl Firewall {
    /// Registers the provider and starts reporting drops. Blocks nothing until [`apply`](Self::apply),
    /// except apps the user blocked in an earlier run. Needs administrator rights and a running BFE service.
    ///
    /// With `beside`, Weir runs on this PC again. Its filters have our provider, and are left alone.
    pub fn open(drops: SyncSender<Dropped>, beside: bool) -> Result<Firewall> {
        let lasting = Engine::open(false)?;
        lasting.transact(|| if beside { lasting.add_provider(ORCAWIRE.service) } else { lasting.register(ORCAWIRE.service) })?;
        // Another session's dynamic filters cannot be deleted, and go when it ends.
        let leftover = lasting.filters(|f| {
            // SAFETY: the name is null or NUL-terminated while the filter is being visited.
            let ours = || !f.displayData.name.is_null() && unsafe { String::from_utf16_lossy(f.displayData.name.as_wide()) }.starts_with("OrcaWire:");
            f.flags.contains(FWPM_FILTER_FLAG_PERSISTENT) && (!beside || ours())
        })?;
        let dynamic = Engine::open(true)?;
        let own = std::env::current_exe()?.to_string_lossy().into_owned();
        let watch = Box::new(Watch { tags: RwLock::default(), drops });
        let events = lasting.subscribe(&watch)?;
        let svchost = svchost_path();
        Ok(Firewall { lasting, dynamic, events, watch, active: HashMap::new(), leftover, own, svchost })
    }

    /// Whether every filter is still there. Forgets those that are not, so the next `apply` adds them,
    /// and puts the provider and sublayer back for it.
    pub fn mend(&mut self) -> Result<bool> {
        if self.active.is_empty() {
            return Ok(true);
        }
        let there: HashSet<u64> = self.lasting.own_filters()?.into_iter().collect();
        let gone: Vec<u64> = self.active.values().copied().filter(|id| !there.contains(id)).collect();
        if gone.is_empty() {
            return Ok(true);
        }
        self.active.retain(|_, id| there.contains(id));
        self.watch.edit(|tags| tags.retain(|id, _| !gone.contains(id)));
        self.lasting.transact(|| self.lasting.add_provider(ORCAWIRE.service))?;
        Ok(false)
    }

    /// Makes the filters match `mode` and `rules`, which replace all earlier ones. Returns the
    /// paths whose rule could not be put in force, such as a file on a drive that is not mounted.
    /// They are tried again on the next call.
    ///
    /// WFP transactions belong to one session, so persistent and dynamic filters change in
    /// separate ones. New blocks go in first and old ones come out last: no state in between
    /// lets through something the user blocked. After an error, call again.
    pub fn apply(&mut self, mode: Mode, rules: &[AppRule]) -> Result<Vec<String>> {
        // If the filters cannot be listed, changing them will say why.
        let _ = self.mend();
        let want = plan(mode, rules, &self.own, &self.svchost);
        let mut prepared = Vec::new();
        let mut failed = HashSet::new();
        let mut app_ids = HashMap::new();
        for spec in want.iter().filter(|s| !self.active.contains_key(*s)) {
            match Conditions::new(spec, &self.svchost, &mut app_ids) {
                Ok(c) => prepared.push((spec.clone(), c)),
                Err(e) => match &spec.subject {
                    Subject::AppExceptLoopback(path) | Subject::App(path) if *path != self.own => {
                        failed.insert(path.clone());
                    }
                    // Blocking without the permits that keep the PC online would be worse than failing.
                    _ => return Err(e),
                },
            }
        }
        let (add_lasting, add_dynamic): (Vec<_>, Vec<_>) = prepared.into_iter().partition(|(s, _)| s.persistent);
        let stale = |persistent: bool| -> Vec<(Spec, u64)> {
            let gone = self.active.iter().filter(|(s, _)| s.persistent == persistent && !want.contains(*s));
            gone.map(|(s, id)| (s.clone(), *id)).collect()
        };
        let (old_lasting, old_dynamic) = (stale(true), stale(false));

        let added = change(&self.lasting, &self.watch, add_lasting, &[])?;
        let added_ids: Vec<u64> = added.iter().map(|(_, id)| *id).collect();
        let old_ids: Vec<u64> = old_dynamic.iter().map(|(_, id)| *id).collect();
        match change(&self.dynamic, &self.watch, add_dynamic, &old_ids) {
            Ok(new) => self.active.extend(new),
            Err(e) => {
                // Back to the state before this call. If that fails too, keep track of the filters.
                if change(&self.lasting, &self.watch, Vec::new(), &added_ids).is_err() {
                    self.active.extend(added);
                }
                return Err(e);
            }
        }
        self.active.extend(added);
        for (spec, _) in &old_dynamic {
            self.active.remove(spec);
        }

        let mut old_ids: Vec<u64> = old_lasting.iter().map(|(_, id)| *id).collect();
        old_ids.extend(&self.leftover);
        change(&self.lasting, &self.watch, Vec::new(), &old_ids)?;
        self.leftover.clear();
        for (spec, _) in &old_lasting {
            self.active.remove(spec);
        }
        Ok(failed.into_iter().collect())
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        // SAFETY: the handle came from this engine. Unsubscribing waits for a running callback,
        // and `watch` and the engines are freed only after this body.
        unsafe { FwpmNetEventUnsubscribe0(self.lasting.0, self.events) };
    }
}

/// Deletes and adds in one transaction. Ids are known to the callback before the filters take effect.
fn change(engine: &Engine, watch: &Watch, add: Vec<(Spec, Conditions)>, delete: &[u64]) -> Result<Vec<(Spec, u64)>> {
    if add.is_empty() && delete.is_empty() {
        return Ok(Vec::new());
    }
    let mut added = Vec::with_capacity(add.len());
    let done = engine.transact(|| {
        for id in delete {
            engine.delete_filter(*id)?;
        }
        for (spec, conditions) in add {
            let id = engine.add_filter(&spec, conditions)?;
            if let Some(reason) = spec.band.reason() {
                watch.edit(|tags| {
                    tags.insert(id, Tag { reason, inbound: spec.layer.inbound() });
                });
            }
            added.push((spec, id));
        }
        Ok(())
    });
    watch.edit(|tags| match &done {
        Ok(()) => tags.retain(|id, _| !delete.contains(id)),
        Err(_) => tags.retain(|id, _| !added.iter().any(|(_, a)| a == id)),
    });
    done.map(|()| added)
}

/// Removes everything OrcaWire ever added to WFP, whatever state the service or its files are in.
/// Stop the service first: Windows does not let another session remove its dynamic filters.
/// Does nothing if there is nothing to remove. Needs administrator rights.
pub fn recover() -> Result<()> {
    let engine = Engine::open(false)?;
    engine.transact(|| {
        // Filters refer to sublayers and both refer to the provider.
        for id in engine.own_filters()? {
            engine.delete_filter(id)?;
        }
        engine.unregister()
    })
}

/// Names `service` as the one behind our filters, if there are any. The blocks stay in force: they are
/// replaced in one transaction. The services that use them must be stopped.
pub fn set_owner(service: &str) -> Result<()> {
    let engine = Engine::open(false)?;
    engine.transact(|| match engine.owner()? {
        Some(_) => engine.register(service),
        None => Ok(()),
    })
}

/// WFP returns either a Win32 code or an HRESULT in the same u32.
fn check(code: u32) -> Result<()> {
    WIN32_ERROR(code).ok()
}

fn absent_is_fine(code: u32, absent: HRESULT) -> Result<()> {
    match check(code) {
        Err(e) if e.code() == absent || e.code() == FWP_E_NOT_FOUND => Ok(()),
        r => r,
    }
}

/// An open WFP session.
struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: opened in `open` and closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    fn open(dynamic: bool) -> Result<Engine> {
        let mut handle = HANDLE::default();
        // SAFETY: a zeroed session asks for defaults, and both pointers are live locals.
        unsafe {
            let mut session: FWPM_SESSION0 = zeroed();
            session.flags = if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 };
            session.txnWaitTimeoutInMSec = 5000;
            check(FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut handle))?;
        }
        Ok(Engine(handle))
    }

    /// Runs `f` in a transaction, which is aborted if `f` fails or panics.
    fn transact<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        struct Abort<'a>(&'a Engine);
        impl Drop for Abort<'_> {
            fn drop(&mut self) {
                // SAFETY: the engine is open. Without a transaction this only returns an error.
                unsafe { FwpmTransactionAbort0(self.0 .0) };
            }
        }
        // SAFETY: the engine is open for as long as `self` lives.
        check(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        let abort = Abort(self);
        let value = f()?;
        // SAFETY: as above.
        check(unsafe { FwpmTransactionCommit0(self.0) })?;
        std::mem::forget(abort);
        Ok(value)
    }

    /// The service our provider names, or `None` without a provider.
    fn owner(&self) -> Result<Option<String>> {
        let mut found = Owned::<FWPM_PROVIDER0>(null_mut());
        // SAFETY: the key is a constant, and `found` frees what WFP returns.
        match check(unsafe { FwpmProviderGetByKey0(self.0, &PROVIDER, &mut found.0) }) {
            Err(e) if e.code() == FWP_E_PROVIDER_NOT_FOUND || e.code() == FWP_E_NOT_FOUND => return Ok(None),
            r => r?,
        }
        // SAFETY: valid until freed; the name is null or NUL-terminated.
        Ok(unsafe { found.0.as_ref().map(|p| if p.serviceName.is_null() { String::new() } else { String::from_utf16_lossy(p.serviceName.as_wide()) }) })
    }

    /// Adds the provider and the sublayer. Run it in a transaction.
    ///
    /// `service` must be the installed service's name, and that service must start automatically:
    /// otherwise Windows disables the provider's persistent filters at the next start of the PC. An
    /// existing provider cannot be edited, nor deleted while anything refers to it. So when it names
    /// another service, the persistent filters come out and go back in around the new provider.
    fn register(&self, service: &str) -> Result<()> {
        let mut carried = Vec::new();
        if self.owner()?.is_some_and(|o| !o.eq_ignore_ascii_case(service)) {
            for id in self.own_filters()? {
                let mut f = Owned::<FWPM_FILTER0>(null_mut());
                // SAFETY: `f` frees what WFP returns.
                check(unsafe { FwpmFilterGetById0(self.0, id, &mut f.0) })?;
                self.delete_filter(id)?;
                carried.push(f);
            }
            self.unregister()?;
        }
        self.add_provider(service)?;
        for old in &carried {
            // SAFETY: what WFP returned stays valid while `carried` lives. Windows gives a new key, and
            // the other flags it reported, such as "disabled", are not ours to set.
            unsafe {
                let Some(old) = old.0.as_ref() else { continue };
                let f = FWPM_FILTER0 { filterKey: GUID::zeroed(), flags: FWPM_FILTER_FLAG_PERSISTENT, ..*old };
                check(FwpmFilterAdd0(self.0, &f, None, None))?;
            }
        }
        Ok(())
    }

    /// Adds the provider and the sublayer where they are missing. Run it in a transaction.
    fn add_provider(&self, service: &str) -> Result<()> {
        let exists_is_fine = |code| match check(code) {
            Err(e) if e.code() == FWP_E_ALREADY_EXISTS => Ok(()),
            r => r,
        };
        let text = |s: PCWSTR| PWSTR(s.0 as *mut u16);
        let mut key = PROVIDER;
        let mut service = wide(service);
        // SAFETY: zeroed structs are valid, and WFP copies the strings without writing to them.
        unsafe {
            let mut provider: FWPM_PROVIDER0 = zeroed();
            provider.providerKey = PROVIDER;
            provider.displayData.name = text(w!("OrcaWire"));
            provider.displayData.description = text(w!("Network monitor and per-app firewall"));
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            provider.serviceName = PWSTR(service.as_mut_ptr());
            exists_is_fine(FwpmProviderAdd0(self.0, &provider, None))?;

            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = text(w!("OrcaWire app rules"));
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sublayer.providerKey = &mut key;
            sublayer.weight = SUBLAYER_WEIGHT;
            exists_is_fine(FwpmSubLayerAdd0(self.0, &sublayer, None))
        }
    }

    /// Removes the sublayers and the provider. Our filters have to be gone.
    fn unregister(&self) -> Result<()> {
        for key in self.own_sublayers()? {
            // SAFETY: `key` is a live local.
            absent_is_fine(unsafe { FwpmSubLayerDeleteByKey0(self.0, &key) }, FWP_E_SUBLAYER_NOT_FOUND)?;
        }
        // SAFETY: the key is a constant.
        absent_is_fine(unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER) }, FWP_E_PROVIDER_NOT_FOUND)
    }

    fn add_filter(&self, spec: &Spec, mut conditions: Conditions) -> Result<u64> {
        let blocks = spec.band.reason().is_some();
        let (mut provider, mut id) = (PROVIDER, 0);
        // SAFETY: the filter and everything it points to live until FwpmFilterAdd0 has copied them.
        unsafe {
            let mut f: FWPM_FILTER0 = zeroed();
            f.displayData.name = PWSTR(spec.band.label().0 as *mut u16);
            f.providerKey = &mut provider;
            f.layerKey = spec.layer.key();
            f.subLayerKey = SUBLAYER;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = spec.band as u8;
            f.numFilterConditions = conditions.list.len() as u32;
            f.filterCondition = if conditions.list.is_empty() { null_mut() } else { conditions.list.as_mut_ptr() };
            f.action.r#type = if blocks { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT };
            if spec.persistent {
                f.flags = FWPM_FILTER_FLAG_PERSISTENT;
            }
            check(FwpmFilterAdd0(self.0, &f, None, Some(&mut id)))?;
        }
        Ok(id)
    }

    fn delete_filter(&self, id: u64) -> Result<()> {
        // SAFETY: takes no pointers.
        absent_is_fine(unsafe { FwpmFilterDeleteById0(self.0, id) }, FWP_E_FILTER_NOT_FOUND)
    }

    /// Ids of our filters, including any Windows disabled.
    fn own_filters(&self) -> Result<Vec<u64>> {
        self.filters(|_| true)
    }

    fn filters(&self, wanted_too: impl Fn(&FWPM_FILTER0) -> bool) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        for layer in Layer::ALL {
            let mut provider = PROVIDER;
            // SAFETY: zeroed is valid, `provider` outlives the enumeration, and each returned entry
            // is valid until its page is freed.
            unsafe {
                let mut wanted: FWPM_FILTER_ENUM_TEMPLATE0 = zeroed();
                wanted.providerKey = &mut provider;
                wanted.layerKey = layer.key();
                wanted.enumType = FWP_FILTER_ENUM_OVERLAPPING;
                wanted.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED | FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
                wanted.actionMask = u32::MAX;
                let mut cursor = HANDLE::default();
                check(FwpmFilterCreateEnumHandle0(self.0, Some(&wanted), &mut cursor))?;
                let r = pages(
                    |page, n| FwpmFilterEnum0(self.0, cursor, PAGE, page, n),
                    |f: &FWPM_FILTER0| ids.extend((f.providerKey.as_ref() == Some(&PROVIDER) && wanted_too(f)).then_some(f.filterId)),
                );
                FwpmFilterDestroyEnumHandle0(self.0, cursor);
                r?;
            }
        }
        Ok(ids)
    }

    fn own_sublayers(&self) -> Result<Vec<GUID>> {
        let (mut keys, mut cursor) = (Vec::new(), HANDLE::default());
        // SAFETY: as in `own_filters`.
        unsafe {
            check(FwpmSubLayerCreateEnumHandle0(self.0, None, &mut cursor))?;
            let r = pages(
                |page, n| FwpmSubLayerEnum0(self.0, cursor, PAGE, page, n),
                |s: &FWPM_SUBLAYER0| keys.extend((s.providerKey.as_ref() == Some(&PROVIDER)).then_some(s.subLayerKey)),
            );
            FwpmSubLayerDestroyEnumHandle0(self.0, cursor);
            r?;
        }
        Ok(keys)
    }

    fn subscribe(&self, watch: &Watch) -> Result<HANDLE> {
        let mut events = HANDLE::default();
        // SAFETY: a zeroed subscription means every event. `watch` is boxed in Firewall, whose Drop
        // unsubscribes before it is freed.
        unsafe {
            let mut on: FWP_VALUE0 = zeroed();
            on.r#type = FWP_UINT32;
            on.Anonymous.uint32 = 1;
            check(FwpmEngineSetOption0(self.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &on))?;
            let all: FWPM_NET_EVENT_SUBSCRIPTION0 = zeroed();
            let context = (watch as *const Watch).cast();
            check(FwpmNetEventSubscribe4(self.0, &all, Some(on_event), Some(context), &mut events))?;
        }
        Ok(events)
    }
}

const PAGE: u32 = 256;

/// One object WFP allocated, or null.
struct Owned<T>(*mut T);

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by WFP and freed only here.
            unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
        }
    }
}

/// Reads a WFP enumeration to its end and frees every page.
///
/// # Safety
/// `next` must behave like the Fwpm*Enum0 functions: on success it stores an array of `n` valid
/// pointers to `T`, to be freed with FwpmFreeMemory0.
unsafe fn pages<T>(next: impl Fn(*mut *mut *mut T, *mut u32) -> u32, mut visit: impl FnMut(&T)) -> Result<()> {
    loop {
        let (mut page, mut n) = (null_mut::<*mut T>(), 0u32);
        check(next(&mut page, &mut n))?;
        if !page.is_null() {
            // SAFETY: promised by the caller.
            unsafe {
                let entries = std::slice::from_raw_parts(page, n as usize);
                entries.iter().filter_map(|e| e.as_ref()).for_each(&mut visit);
                FwpmFreeMemory0((&raw mut page).cast());
            }
        }
        if n < PAGE {
            return Ok(());
        }
    }
}

impl Band {
    /// Shown by `netsh wfp show filters`.
    fn label(self) -> PCWSTR {
        match self {
            Band::Default => w!("OrcaWire: waiting for an answer"),
            Band::UserAllow => w!("OrcaWire: allowed app"),
            Band::UserBlock => w!("OrcaWire: blocked app"),
            Band::Essential => w!("OrcaWire: essential service"),
            Band::BlockAll => w!("OrcaWire: block everything"),
            Band::Exempt => w!("OrcaWire: local and address setup"),
        }
    }
}

/// Filter conditions and the memory they point to.
struct Conditions {
    list: Vec<FWPM_FILTER_CONDITION0>,
    // Boxed because `list` holds the address of each one.
    #[allow(clippy::vec_box)]
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    bytes: Vec<Box<[u8]>>,
}

type AppIds = HashMap<String, Option<Vec<u8>>>;

impl Conditions {
    fn new(spec: &Spec, svchost: &str, app_ids: &mut AppIds) -> Result<Conditions> {
        let mut c = Conditions { list: Vec::new(), blobs: Vec::new(), bytes: Vec::new() };
        let mut app = |path: &str| -> Result<Vec<u8>> {
            let id = app_ids.entry(path.into()).or_insert_with(|| app_id(path));
            id.clone().ok_or_else(|| Error::from(ERROR_PATH_NOT_FOUND))
        };
        match &spec.subject {
            Subject::Everything => {}
            Subject::Loopback => c.loopback(FWP_MATCH_FLAGS_ALL_SET),
            Subject::Dhcp => {
                let (client, server) = if spec.layer.is_v6() { (546, 547) } else { (68, 67) };
                c.protocol(UDP);
                c.u16(FWPM_CONDITION_IP_LOCAL_PORT, client);
                c.u16(FWPM_CONDITION_IP_REMOTE_PORT, server);
            }
            Subject::NeighbourDiscovery => {
                c.protocol(ICMPV6);
                // These layers carry the ICMP type in the local port field. Conditions on one
                // field are alternatives.
                NEIGHBOUR_TYPES.iter().for_each(|t| c.u16(FWPM_CONDITION_IP_LOCAL_PORT, *t));
            }
            Subject::Service(name) => {
                c.blob(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, app(svchost)?);
                c.blob(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, only_sid(&service_sid(name)?)?);
            }
            Subject::App(path) => c.blob(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, app(path)?),
            Subject::AppExceptLoopback(path) => {
                c.blob(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, app(path)?);
                c.loopback(FWP_MATCH_FLAGS_NONE_SET);
            }
        }
        Ok(c)
    }

    fn push(&mut self, field: GUID, matching: FWP_MATCH_TYPE, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) {
        let value = FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value };
        self.list.push(FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: matching, conditionValue: value });
    }

    fn loopback(&mut self, matching: FWP_MATCH_TYPE) {
        let value = FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
        self.push(FWPM_CONDITION_FLAGS, matching, FWP_UINT32, value);
    }

    fn protocol(&mut self, number: u8) {
        let value = FWP_CONDITION_VALUE0_0 { uint8: number };
        self.push(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, value);
    }

    fn u16(&mut self, field: GUID, value: u16) {
        self.push(field, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: value });
    }

    /// The boxes keep their addresses when the vectors holding them grow.
    fn blob(&mut self, field: GUID, kind: FWP_DATA_TYPE, bytes: Vec<u8>) {
        let mut bytes = bytes.into_boxed_slice();
        let mut blob = Box::new(FWP_BYTE_BLOB { size: bytes.len() as u32, data: bytes.as_mut_ptr() });
        self.push(field, FWP_MATCH_EQUAL, kind, FWP_CONDITION_VALUE0_0 { byteBlob: &mut *blob });
        self.bytes.push(bytes);
        self.blobs.push(blob);
    }
}

/// How WFP names an app: its lowercase NT path in UTF-16 with a NUL.
fn app_id(path: &str) -> Option<Vec<u8>> {
    if path == SYSTEM {
        return Some(utf16_bytes(SYSTEM));
    }
    if path.starts_with(r"\Device\") {
        return Some(utf16_bytes(&lowercase(path)));
    }
    let name = wide(path);
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: `name` is NUL-terminated. The blob is copied, then freed once.
    unsafe {
        if check(FwpmGetAppIdFromFileName0(PCWSTR(name.as_ptr()), &mut blob)).is_ok() && !blob.is_null() {
            let bytes = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
            FwpmFreeMemory0((&raw mut blob).cast());
            return Some(bytes);
        }
    }
    // Windows refuses files that do not exist. A rule for one should hold when it comes back.
    dos_to_nt(path).map(|nt| utf16_bytes(&lowercase(&nt)))
}

/// One character to one character, as Windows does it.
fn lowercase(s: &str) -> String {
    let one = |c: char| {
        let mut lower = c.to_lowercase();
        lower.next().filter(|_| lower.next().is_none()).unwrap_or(c)
    };
    s.chars().map(one).collect()
}

fn utf16_bytes(s: &str) -> Vec<u8> {
    wide(s).into_iter().flat_map(u16::to_le_bytes).collect()
}

/// S-1-5-80 and the SHA-1 of the uppercase name, as Windows derives it. Computing it avoids an
/// account lookup, which can leave the PC on a domain.
fn service_sid(name: &str) -> Result<String> {
    let upper: Vec<u8> = name.to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut hash = [0u8; 20];
    // SAFETY: both slices carry their lengths, and the handle is a constant for the built-in provider.
    unsafe { BCryptHash(BCRYPT_SHA1_ALG_HANDLE, None, &upper, &mut hash) }.ok()?;
    let parts = hash.as_chunks::<4>().0.iter().map(|p| format!("-{}", u32::from_le_bytes(*p)));
    Ok(format!("S-1-5-80{}", parts.collect::<String>()))
}

/// A security descriptor that matches a token holding `sid` and no other.
fn only_sid(sid: &str) -> Result<Vec<u8>> {
    // CC is bit 0, which WFP reads as FWP_ACTRL_MATCH_FILTER.
    const { assert!(FWP_ACTRL_MATCH_FILTER == 1) };
    let sddl = wide(&format!("O:SYG:SYD:(A;;CC;;;{sid})"));
    let (mut sd, mut len) = (PSECURITY_DESCRIPTOR(null_mut()), 0u32);
    // SAFETY: on success `sd` is a self-relative descriptor of `len` bytes, copied and then freed once.
    unsafe {
        let text = PCWSTR(sddl.as_ptr());
        ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &mut sd, Some(&mut len))?;
        let bytes = std::slice::from_raw_parts(sd.0.cast::<u8>(), len as usize).to_vec();
        LocalFree(Some(HLOCAL(sd.0)));
        Ok(bytes)
    }
}

fn svchost_path() -> String {
    let mut dir = [0u16; 260];
    // SAFETY: the buffer carries its own length.
    let n = unsafe { GetSystemDirectoryW(Some(&mut dir)) } as usize;
    format!(r"{}\svchost.exe", String::from_utf16_lossy(dir.get(..n).unwrap_or_default()))
}

unsafe extern "system" fn on_event(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // A panic must not unwind into Windows.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `context` is the Watch that Firewall keeps until it has unsubscribed, and WFP
        // passes a valid event for the length of this call.
        let (watch, event) = unsafe { ((context as *const Watch).as_ref(), event.as_ref()) };
        let (Some(watch), Some(event)) = (watch, event) else { return };
        // SAFETY: as above.
        if let Some(dropped) = unsafe { read_drop(event, |id| watch.tag(id)) } {
            // A full channel loses log lines, not blocks: the connection is already refused.
            let _ = watch.drops.try_send(dropped);
        }
    }));
}

/// `None` unless one of our own blocking filters refused the connection of a known app.
///
/// # Safety
/// The pointers in `event` must be valid for what its type and flags say is present.
unsafe fn read_drop(event: &FWPM_NET_EVENT5, tag: impl Fn(u64) -> Option<Tag>) -> Option<Dropped> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    let header = &event.header;
    let has = |flag: u32| header.flags & flag != 0;
    // SAFETY: the type above selects this union field.
    let Tag { reason, inbound } = tag(unsafe { event.Anonymous.classifyDrop.as_ref() }?.filterId)?;
    if !has(FWPM_NET_EVENT_FLAG_APP_ID_SET) || header.appId.data.is_null() {
        return None;
    }
    // SAFETY: the flag says the blob is present, and it states its size.
    let app = unsafe { std::slice::from_raw_parts(header.appId.data, header.appId.size as usize) };
    let app: Vec<u16> = app.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).take_while(|u| *u != 0).collect();
    let known = has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) && has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET);
    // SAFETY: the version selects the union field. IPv4 is in host order.
    let remote = known.then(|| unsafe {
        match header.ipVersion {
            FWP_IP_VERSION_V4 => IpAddr::from(Ipv4Addr::from(header.Anonymous2.remoteAddrV4)),
            _ => IpAddr::from(Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16)).to_canonical(),
        }
    });
    Some(Dropped {
        at_ms: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64),
        app_nt: String::from_utf16_lossy(&app),
        remote,
        port: if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) { header.remotePort } else { 0 },
        protocol: if has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) { header.ipProtocol } else { 0 },
        inbound,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = r"C:\Program Files\OrcaWire\orcawire-service.exe";
    const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
    const APP: &str = r"C:\apps\a.exe";

    fn rule(path: &str, rule: Rule) -> AppRule {
        AppRule { path: path.into(), rule, persistent: true }
    }

    fn planned(mode: Mode, rules: &[AppRule]) -> HashSet<Spec> {
        plan(mode, rules, OWN, SVCHOST)
    }

    /// What our sublayer decides for a connection that matches these subjects: the highest band
    /// wins, and with no match it permits.
    fn verdict(specs: &HashSet<Spec>, layer: Layer, matches: &[Subject]) -> Option<BlockReason> {
        let hits = specs.iter().filter(|s| s.layer == layer && (s.subject == Subject::Everything || matches.contains(&s.subject)));
        hits.max_by_key(|s| s.band).and_then(|s| s.band.reason())
    }

    fn app(path: &str) -> [Subject; 2] {
        [Subject::App(path.into()), Subject::AppExceptLoopback(path.into())]
    }

    #[test]
    fn monitor_blocks_only_what_the_user_blocked() {
        assert!(planned(Mode::Monitor, &[rule(APP, Rule::Allow), rule(APP, Rule::Unset)]).is_empty());
        let specs = planned(Mode::Monitor, &[rule(APP, Rule::Block)]);
        assert_eq!(specs.len(), 4);
        assert!(specs.iter().all(|s| s.persistent && s.band == Band::UserBlock));
        assert_eq!(verdict(&specs, Layer::ConnectV4, &app(APP)), Some(BlockReason::UserRule));
        assert_eq!(verdict(&specs, Layer::ConnectV4, &app(r"C:\other.exe")), None);
    }

    #[test]
    fn ask_holds_back_unknown_apps_and_keeps_the_pc_online() {
        let specs = planned(Mode::Ask, &[rule(APP, Rule::Allow), rule(r"C:\bad.exe", Rule::Block)]);
        for layer in Layer::CONNECT {
            let v = |m: &[Subject]| verdict(&specs, layer, m);
            assert_eq!(v(&app(r"C:\new.exe")), Some(BlockReason::AwaitingAnswer));
            assert_eq!(v(&app(APP)), None);
            assert_eq!(v(&app(r"C:\bad.exe")), Some(BlockReason::UserRule));
            assert_eq!(v(&app(OWN)), None);
            assert_eq!(v(&[Subject::Loopback]), None);
            assert_eq!(v(&[Subject::Dhcp]), None);
            assert!(ESSENTIAL.iter().all(|s| v(&[Subject::Service(s)]).is_none()));
        }
        assert_eq!(verdict(&specs, Layer::ConnectV6, &[Subject::NeighbourDiscovery]), None);
        assert_eq!(verdict(&specs, Layer::AcceptV4, &app(r"C:\new.exe")), None);
    }

    #[test]
    fn block_all_overrides_allows_and_services_but_not_loopback() {
        let specs = planned(Mode::BlockAll, &[rule(APP, Rule::Allow)]);
        for layer in Layer::ALL {
            let v = |m: &[Subject]| verdict(&specs, layer, m);
            assert_eq!(v(&app(APP)), Some(BlockReason::BlockAll));
            assert_eq!(v(&[Subject::Service("Dnscache")]), Some(BlockReason::BlockAll));
            assert_eq!(v(&[Subject::Loopback]), None);
            assert_eq!(v(&[Subject::Dhcp]), None);
        }
    }

    #[test]
    fn only_user_blocks_outlive_the_service() {
        for mode in [Mode::Monitor, Mode::Ask, Mode::BlockAll] {
            let mut rules = vec![rule(APP, Rule::Block), rule(r"C:\ok.exe", Rule::Allow)];
            assert!(planned(mode, &rules).iter().all(|s| s.persistent == (s.band == Band::UserBlock)));
            rules[0].persistent = false;
            assert!(planned(mode, &rules).iter().all(|s| !s.persistent));
        }
    }

    #[test]
    fn blocking_svchost_never_takes_dns_or_dhcp_away() {
        let specs = planned(Mode::Monitor, &[rule(&SVCHOST.to_uppercase(), Rule::Block)]);
        assert!(specs.iter().all(|s| !s.persistent));
        for layer in Layer::ALL {
            let m = |s| [Subject::Service(s), Subject::AppExceptLoopback(SVCHOST.to_uppercase())];
            assert_eq!(verdict(&specs, layer, &m("Dnscache")), None);
            assert_eq!(verdict(&specs, layer, &m("Dhcp")), None);
            assert_eq!(verdict(&specs, layer, &m("wuauserv")), Some(BlockReason::UserRule));
        }
    }

    #[test]
    fn bands_and_reasons() {
        let bands = [Band::Default, Band::UserAllow, Band::UserBlock, Band::Essential, Band::BlockAll, Band::Exempt];
        assert_eq!(bands.map(|b| b as u8), [0, 10, 12, 13, 14, 15]);
        use BlockReason::*;
        assert_eq!(bands.map(Band::reason), [Some(AwaitingAnswer), None, Some(UserRule), None, Some(BlockAll), None]);
    }

    #[test]
    fn service_sids_match_windows() {
        // Published by Microsoft for TrustedInstaller.
        let expected = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        assert_eq!(service_sid("TrustedInstaller").unwrap(), expected);
        assert_eq!(service_sid("TRUSTEDINSTALLER").unwrap(), expected);
        assert!(only_sid(expected).unwrap().len() > 20);
        assert!(only_sid("not a sid").is_err());
    }

    #[test]
    fn conditions_point_at_their_own_memory() {
        let spec = |layer, subject| Spec { layer, band: Band::Exempt, subject, persistent: false };
        let mut ids = AppIds::from([(APP.into(), Some(vec![1, 2, 3])), (SVCHOST.into(), Some(vec![4])), ("gone".into(), None)]);
        let c = Conditions::new(&spec(Layer::ConnectV4, Subject::AppExceptLoopback(APP.into())), SVCHOST, &mut ids).unwrap();
        // SAFETY: the first condition was built as a blob and `c` is alive.
        let blob = unsafe { &*c.list[0].conditionValue.Anonymous.byteBlob };
        // SAFETY: as above.
        assert_eq!(unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) }, [1, 2, 3]);
        assert_eq!(c.list[1].matchType, FWP_MATCH_FLAGS_NONE_SET);
        let mut count = |layer, subject| Conditions::new(&spec(layer, subject), SVCHOST, &mut ids).map(|c| c.list.len());
        assert_eq!(count(Layer::ConnectV4, Subject::Service("Dhcp")).unwrap(), 2);
        assert_eq!(count(Layer::ConnectV6, Subject::Dhcp).unwrap(), 3);
        assert_eq!(count(Layer::ConnectV6, Subject::NeighbourDiscovery).unwrap(), 10);
        assert!(count(Layer::ConnectV4, Subject::App("gone".into())).is_err());
    }

    #[test]
    fn app_ids_without_a_file() {
        assert_eq!(app_id(SYSTEM).unwrap(), utf16_bytes("System"));
        assert_eq!(app_id(r"\Device\HarddiskVolume9\A.EXE").unwrap(), utf16_bytes(r"\device\harddiskvolume9\a.exe"));
        assert_eq!(lowercase("ÉİX"), "éİx");
    }

    #[test]
    fn drops_are_read_only_from_our_filters() {
        let mut path = utf16_bytes(r"\device\harddiskvolume3\a.exe");
        let tags = HashMap::from([(77u64, Tag { reason: BlockReason::AwaitingAnswer, inbound: false })]);
        let tag = |id| tags.get(&id).copied();
        // SAFETY: zeroes are valid for these C structs, and every pointer set below stays alive.
        unsafe {
            let mut detail: FWPM_NET_EVENT_CLASSIFY_DROP2 = zeroed();
            detail.filterId = 77;
            let detail = &raw mut detail;
            let mut e: FWPM_NET_EVENT5 = zeroed();
            e.r#type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
            e.Anonymous.classifyDrop = detail;
            e.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET
                | FWPM_NET_EVENT_FLAG_IP_VERSION_SET
                | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
                | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET
                | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET;
            e.header.appId = FWP_BYTE_BLOB { size: path.len() as u32, data: path.as_mut_ptr() };
            e.header.ipVersion = FWP_IP_VERSION_V4;
            e.header.Anonymous2.remoteAddrV4 = 0x0102_0304;
            e.header.remotePort = 443;
            e.header.ipProtocol = 6;
            let d = read_drop(&e, tag).unwrap();
            assert_eq!(d.app_nt, r"\device\harddiskvolume3\a.exe");
            assert_eq!((d.remote, d.port, d.protocol), (Some([1, 2, 3, 4].into()), 443, 6));
            assert_eq!((d.reason, d.inbound), (BlockReason::AwaitingAnswer, false));

            (*detail).filterId = 78; // someone else's filter
            assert!(read_drop(&e, tag).is_none());
            (*detail).filterId = 77;
            e.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET;
            let d = read_drop(&e, tag).unwrap();
            assert_eq!((d.remote, d.port), (None, 0));
            e.header.flags = 0;
            assert!(read_drop(&e, tag).is_none());
            e.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET;
            e.r#type = FWPM_NET_EVENT_TYPE(0);
            assert!(read_drop(&e, tag).is_none());
        }
    }

    #[test]
    #[ignore = "changes the firewall: needs administrator rights and removes every OrcaWire and Weir filter on this PC"]
    fn live_owner_change_keeps_the_blocks() {
        recover().unwrap();
        set_owner("nobody").unwrap();
        let e = Engine::open(false).unwrap();
        assert_eq!(e.owner().unwrap(), None);
        e.transact(|| e.register("weir-service")).unwrap();
        let specs = planned(Mode::Monitor, &[rule(r"C:\no\such\file.exe", Rule::Block)]);
        e.transact(|| specs.iter().try_for_each(|s| e.add_filter(s, Conditions::new(s, SVCHOST, &mut AppIds::new())?).map(|_| ()))).unwrap();
        for owner in ["orcawire-service", "weir-service"] {
            set_owner(owner).unwrap();
            assert_eq!(e.owner().unwrap().as_deref(), Some(owner));
            assert_eq!(e.own_filters().unwrap().len(), specs.len());
        }
        recover().unwrap();
        assert_eq!(e.owner().unwrap(), None);
    }

    #[test]
    #[ignore = "changes the firewall: needs administrator rights and removes every OrcaWire filter on this PC"]
    fn live_block_reports_a_drop_and_recovers() {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let me = std::env::current_exe().unwrap().to_str().unwrap().to_owned();
        let connect = || std::net::TcpStream::connect_timeout(&"1.1.1.1:443".parse().unwrap(), std::time::Duration::from_secs(3));
        let mut fw = Firewall::open(tx, false).unwrap();
        // Dynamic, so an interrupted test leaves no block behind.
        let blocked = [AppRule { path: me, rule: Rule::Block, persistent: false }];
        assert!(fw.apply(Mode::Monitor, &blocked).unwrap().is_empty());
        assert!(connect().is_err());
        let d = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!((d.reason, d.port), (BlockReason::UserRule, 443));
        fw.apply(Mode::Monitor, &[]).unwrap();
        assert!(connect().is_ok());
        drop(fw);
        recover().unwrap();
        recover().unwrap();
        assert!(Engine::open(false).unwrap().own_filters().unwrap().is_empty());
    }
}
