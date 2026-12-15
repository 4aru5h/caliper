//! An inventory of the devices and services on an authorized network.
//!
//! The scan makes ordinary TCP connections to a fixed list of ports, and reads
//! what each service says about itself. It never tries a password, sends
//! nothing at all to printers and databases, and contacts no address outside
//! the [`NetworkRange`] it was given.

mod checks;
mod inspect;
mod ports;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use caliper_core::{Device, NetworkRange, NetworkSnapshot, Service};
use chrono::Utc;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

pub use checks::check;
pub use ports::{PORTS, Port, Probe};

/// Connections to one device at a time.
const PER_DEVICE: usize = 2;
/// Devices examined at a time. With [`PER_DEVICE`], this allows at most 64
/// connections at once.
const DEVICES: usize = 32;

/// How long to wait for a connection. Systems repeat an unanswered attempt
/// after a second, and Windows takes about two to report a refusal.
const PATIENT: Duration = Duration::from_millis(2500);
/// For the remaining ports of an address that has been silent so far.
const BRIEF: Duration = Duration::from_millis(800);
/// Ports tried patiently on every address. They are the likeliest to answer.
const FIRST_PORTS: usize = 4;

/// Makes the connections, so that tests can watch them.
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, address: SocketAddrV4) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

/// Makes real connections.
pub struct Tcp;

impl Dial for Tcp {
    async fn dial(&self, address: SocketAddrV4) -> io::Result<TcpStream> {
        TcpStream::connect(address).await
    }
}

/// The only way that anything in this crate connects.
pub(crate) struct Dialer<D> {
    range: NetworkRange,
    dial: D,
}

impl<D: Dial> Dialer<D> {
    pub(crate) async fn connect(
        &self,
        address: Ipv4Addr,
        port: u16,
        patience: Duration,
    ) -> io::Result<TcpStream> {
        // Nothing should ever ask for this. It is checked again here because
        // contacting someone else's device is the worst this crate could do.
        if !self.range.contains(address) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let connection = self.dial.dial(SocketAddrV4::new(address, port));
        timeout(patience, connection).await?
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub addresses_done: usize,
    pub addresses: usize,
    pub devices: usize,
    pub ports_done: usize,
    pub ports_total: usize,
}

/// Looks for devices on every address of `range`.
pub async fn scan(
    range: NetworkRange,
    on_progress: &mut (dyn FnMut(Progress) + Send),
) -> NetworkSnapshot {
    let ports: Arc<[Port]> = PORTS.into();
    let jobs = range
        .addresses()
        .map(|address| (address, ports.clone()))
        .collect();
    run(range, jobs, Tcp, on_progress).await
}

/// Looks again at `places` only. Any outside `range`, or on a port that isn't
/// in [`PORTS`], are left out.
pub async fn recheck(
    range: NetworkRange,
    places: impl IntoIterator<Item = (Ipv4Addr, u16)>,
    on_progress: &mut (dyn FnMut(Progress) + Send),
) -> NetworkSnapshot {
    run(range, jobs_for(range, places), Tcp, on_progress).await
}

type Job = (Ipv4Addr, Arc<[Port]>);

fn jobs_for(range: NetworkRange, places: impl IntoIterator<Item = (Ipv4Addr, u16)>) -> Vec<Job> {
    let mut wanted: BTreeMap<Ipv4Addr, Vec<Port>> = BTreeMap::new();
    for (address, number) in places {
        if let Some(port) = PORTS.iter().find(|port| port.number == number)
            && range.contains(address)
        {
            let ports = wanted.entry(address).or_default();
            if !ports.contains(port) {
                ports.push(*port);
            }
        }
    }
    wanted
        .into_iter()
        .map(|(address, ports)| (address, ports.into()))
        .collect()
}

async fn run<D: Dial>(
    range: NetworkRange,
    jobs: Vec<Job>,
    dial: D,
    on_progress: &mut (dyn FnMut(Progress) + Send),
) -> NetworkSnapshot {
    let started_at = Utc::now();
    let dialer = Arc::new(Dialer { range, dial });
    let addresses = jobs.len();
    let ports_total: usize = jobs.iter().map(|(_, ports)| ports.len()).sum();
    let ports: BTreeSet<u16> = jobs
        .iter()
        .flat_map(|(_, ports)| ports.iter().map(|port| port.number))
        .collect();

    let mut jobs = jobs.into_iter();
    // Dropping this, as when the user stops the scan, stops every task.
    let mut running = JoinSet::new();
    let (tick_tx, mut tick_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let mut devices = Vec::new();
    let mut done = 0;
    let mut ports_done = 0;
    loop {
        while running.len() < DEVICES
            && let Some((address, ports)) = jobs.next()
        {
            let dialer = dialer.clone();
            let tick = tick_tx.clone();
            running.spawn(async move { examine(&dialer, address, &ports, &tick).await });
        }
        if running.is_empty() {
            break;
        }
        tokio::select! {
            Some(result) = running.join_next() => {
                done += 1;
                match result {
                    Ok(device) => devices.extend(device),
                    Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                    Err(_) => {}
                }
            }
            Some(()) = tick_rx.recv() => {
                ports_done = (ports_done + 1).min(ports_total);
            }
        }
        on_progress(Progress {
            addresses_done: done,
            addresses,
            devices: devices.len(),
            ports_done,
            ports_total,
        });
    }
    devices.sort_by_key(|device| device.address);

    NetworkSnapshot {
        started_at,
        finished_at: Utc::now(),
        addresses,
        coverage_warnings: coverage_warnings(range, &devices, ports.len()),
        ports: ports.into_iter().collect(),
        devices,
    }
}

fn coverage_warnings(range: NetworkRange, devices: &[Device], ports: usize) -> Vec<String> {
    let mut warnings = vec![format!(
        "Devices that answered on none of the {ports} ports tried are not listed. They may be switched off, or protected by a firewall."
    )];
    if range.is_public() {
        warnings.push(
            "This shows what is reachable from where the scan was run. Run it from outside the office to see what the internet can reach."
                .to_owned(),
        );
    }
    let silent = devices
        .iter()
        .flat_map(|device| &device.services)
        .filter(|service| !service.inspected)
        .count();
    if silent > 0 {
        let (noun, verb) = if silent == 1 {
            ("service", "was")
        } else {
            ("services", "were")
        };
        warnings.push(format!(
            "{silent} {noun} accepted a connection but didn't identify what {verb} running."
        ));
    }
    warnings
}

enum Answer {
    Open(Service),
    Refused,
    Silent,
}

/// Tries each port. `None` if nothing at this address answered.
async fn examine<D: Dial>(
    dialer: &Dialer<D>,
    address: Ipv4Addr,
    ports: &[Port],
    tick: &tokio::sync::mpsc::UnboundedSender<()>,
) -> Option<Device> {
    let alive = AtomicBool::new(false);
    let next = AtomicUsize::new(0);
    let services = Mutex::new(Vec::new());
    // Ports given up on quickly, before anything here had answered.
    let hurried = Mutex::new(Vec::new());

    let worker = async || {
        while let Some((index, port)) = take(&next, ports) {
            let patient = index < FIRST_PORTS || alive.load(Ordering::Relaxed);
            let patience = if patient { PATIENT } else { BRIEF };
            let answer = knock(dialer, address, *port, patience).await;
            let _ = tick.send(());
            match answer {
                Answer::Open(service) => services.lock().await.push(service),
                Answer::Refused => {}
                Answer::Silent => {
                    if !patient {
                        hurried.lock().await.push(*port);
                    }
                    continue;
                }
            }
            alive.store(true, Ordering::Relaxed);
        }
    };
    let _: [(); PER_DEVICE] = tokio::join!(worker(), worker()).into();

    if !alive.load(Ordering::Relaxed) {
        return None;
    }
    // Something did answer, so give those ports a proper chance.
    let hurried = hurried.into_inner();
    let next = AtomicUsize::new(0);
    let worker = async || {
        while let Some((_, port)) = take(&next, &hurried) {
            if let Answer::Open(service) = knock(dialer, address, *port, PATIENT).await {
                services.lock().await.push(service);
            }
        }
    };
    let _: [(); PER_DEVICE] = tokio::join!(worker(), worker()).into();

    let mut services = services.into_inner();
    services.sort_by_key(|service| service.port);
    Some(Device { address, services })
}

fn take<'a>(next: &AtomicUsize, ports: &'a [Port]) -> Option<(usize, &'a Port)> {
    let index = next.fetch_add(1, Ordering::Relaxed);
    Some((index, ports.get(index)?))
}

async fn knock<D: Dial>(
    dialer: &Dialer<D>,
    address: Ipv4Addr,
    port: Port,
    patience: Duration,
) -> Answer {
    match dialer.connect(address, port.number, patience).await {
        Ok(stream) => Answer::Open(inspect::inspect(dialer, stream, address, port).await),
        // Only a device that is there can refuse.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
            ) =>
        {
            Answer::Refused
        }
        Err(_) => Answer::Silent,
    }
}

#[cfg(test)]
mod tests;
