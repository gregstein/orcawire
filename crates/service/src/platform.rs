//! Joins the Windows modules to the engine's traits. Conversions only: no decisions here.
use crate::engine::{self, Capture, Firewall, Flow, Geo, Identify, Parts, Policy, Sink};
use crate::origin::Origin;
use crate::{alerts, etw, geo, identity, store, watch, wfp};
use std::collections::HashMap;
use crate::install::{Host, WindowsHost, WEIR};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use orcawire_proto::Rule;

type SharedTrace = Arc<Mutex<Option<etw::Trace>>>;

fn host(trace: &SharedTrace, ip: IpAddr) -> Option<Arc<str>> {
    trace.lock().unwrap_or_else(PoisonError::into_inner).as_ref()?.host(ip)
}

struct Traffic {
    trace: SharedTrace,
    ids: Arc<identity::Identity>,
    origin: Arc<Origin>,
    batch: etw::Batch,
}

impl Capture for Traffic {
    fn drain(&mut self) -> Result<Vec<Flow>, String> {
        let mut slot = self.trace.lock().unwrap_or_else(PoisonError::into_inner);
        if !slot.as_ref().is_some_and(|t| t.is_running()) {
            // The old session has to be gone before one with the same name can start.
            *slot = None;
            *slot = Some(etw::Trace::start().map_err(|e| e.message())?);
        }
        let Some(trace) = slot.as_ref() else { return Ok(vec![]) };
        trace.drain(&mut self.batch);
        let taken = self.batch.taken_ms;
        let mut seen = HashMap::new();
        let flows = self.batch.flows.iter().filter_map(|(f, bytes)| {
            // A program that ended before it could be looked up is not counted.
            let p = self.ids.process(f.pid, taken)?;
            seen.entry(f.pid).or_insert_with(|| p.clone());
            Some(Flow { path: p.path.as_str().into(), remote: SocketAddr::new(f.remote, f.port), host: trace.host(f.remote), bytes: *bytes })
        }).collect();
        // Drops need the session for host names, so give it back first.
        drop(slot);
        self.origin.watch(seen.values());
        Ok(flows)
    }
}

struct Wfp {
    open: Option<wfp::Firewall>,
    drops: SyncSender<wfp::Dropped>,
}

fn rules(p: &Policy) -> Vec<wfp::AppRule> {
    let of = |paths: &[String], rule, persistent| paths.iter().map(move |path| wfp::AppRule { path: path.clone(), rule, persistent }).collect::<Vec<_>>();
    [of(&p.allow, Rule::Allow, false), of(&p.block, Rule::Block, true), of(&p.block_for_now, Rule::Block, false)].concat()
}

/// Its filters are then its own business, although they carry our ids.
fn weir_runs() -> bool {
    WindowsHost.service_running(&WEIR).is_ok_and(|s| s == Some(true))
}

impl Firewall for Wfp {
    fn apply(&mut self, policy: &Policy) -> Result<Vec<String>, String> {
        let failed = |e: windows::core::Error| e.message();
        if self.open.is_none() {
            self.open = Some(wfp::Firewall::open(self.drops.clone(), weir_runs()).map_err(failed)?);
        }
        let Some(fw) = self.open.as_mut() else { return Ok(vec![]) };
        fw.apply(policy.mode, &rules(policy)).map_err(failed)
    }

    fn intact(&mut self) -> bool {
        self.open.as_mut().is_none_or(|fw| fw.mend().unwrap_or(false))
    }

    fn reset(&mut self) {
        self.open = None;
    }
}

struct Files(Arc<identity::Identity>, Arc<Origin>);

impl Identify for Files {
    fn identify(&self, path: &str) -> Result<store::Identity, String> {
        let f = self.0.file(path).ok_or("The file can't be read.")?;
        let sha256 = match f.publisher {
            Some(_) => None,
            None => Some(engine::sha256_file(Path::new(path)).map_err(|e| e.to_string())?),
        };
        Ok(store::Identity { name: f.name, signer: f.publisher, product: engine::product_name(path), sha256 })
    }

    fn trace(&self, path: &str) -> orcawire_proto::Trace {
        self.1.trace(path)
    }

    fn started_by(&self, path: &str) -> Option<String> {
        self.1.started_by(path)
    }
}

struct Countries;

impl Geo for Countries {
    fn country(&self, ip: IpAddr) -> Option<[u8; 2]> {
        geo::country(ip)
    }
}

/// Opens nothing yet: capture and firewall start on their own threads at first use.
pub fn parts(sink: &Sink) -> Result<Parts, String> {
    let ids = Arc::new(identity::Identity::new());
    let origin = Arc::new(Origin::new(ids.clone()));
    let trace = SharedTrace::default();
    let (drops, rx) = sync_channel::<wfp::Dropped>(1024);
    let (sink, names, hosts, starts) = (sink.clone(), ids.clone(), trace.clone(), origin.clone());
    std::thread::Builder::new().name("drops".into()).spawn(move || {
        for d in rx {
            let ip = d.remote.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let path = names.from_nt(&d.app_nt);
            // First, while the program is likely to be running still.
            starts.dropped(&path);
            sink.dropped(engine::Dropped {
                path: path.into(),
                remote: SocketAddr::new(ip, d.port),
                host: host(&hosts, ip),
                inbound: d.inbound,
            });
        }
    }).map_err(|e| e.to_string())?;
    Ok(Parts {
        capture: Box::new(Traffic { trace, ids: ids.clone(), origin: origin.clone(), batch: Default::default() }),
        firewall: Box::new(Wfp { open: None, drops }),
        changes: Box::new(watch::Pc::new(ids.clone())),
        viewer: Box::new(watch::viewer),
        undo: Box::new(crate::undo::Undo::default()),
        identify: Arc::new(Files(ids, origin)),
        geo: Box::new(Countries),
        probe: Box::new(alerts::SystemProbe::default()),
    })
}

pub fn remove_filters() -> Result<(), String> {
    wfp::recover().map_err(|e| format!("OrcaWire's firewall filters could not be removed. Restart your PC and try again. ({})", e.message()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcawire_proto::Mode;

    #[test]
    fn only_lasting_blocks_are_persistent() {
        let p = Policy { mode: Mode::Ask, allow: vec!["a".into()], block: vec!["b".into()], block_for_now: vec!["c".into()] };
        let got: Vec<_> = rules(&p).into_iter().map(|r| (r.path, r.rule, r.persistent)).collect();
        assert_eq!(got, [("a".into(), Rule::Allow, false), ("b".into(), Rule::Block, true), ("c".into(), Rule::Block, false)]);
    }

    #[test]
    fn a_signed_and_an_unsigned_file_are_identified() {
        let ids = Arc::new(identity::Identity::new());
        let files = Files(ids.clone(), Arc::new(Origin::new(ids)));
        let own = std::env::current_exe().unwrap();
        let unsigned = files.identify(own.to_str().unwrap()).unwrap();
        assert!(unsigned.signer.is_none() && unsigned.sha256.is_some_and(|h| h.len() == 64));
        let signed = files.identify(r"C:\Windows\System32\svchost.exe").unwrap();
        assert!(signed.signer.is_some_and(|s| s.contains("Microsoft")) && signed.sha256.is_none());
        assert!(files.identify(r"C:\no\such\file.exe").is_err());
    }
}
