use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use log::{debug, error, info, warn};
use nix::errno::Errno;
use nix::libc;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signalfd::SignalFd;
use socket2::{Domain, Protocol, Socket, Type};

use crate::config;
use crate::dhcp::{
    self, BOOT_REPLY, BOOT_REQUEST, CLIENT_PORT, Client, Kind, Packet, Pending, SERVER_PORT,
    Transaction,
};
use crate::kernel::{self, Event, Kernel, Link, Neighbor, NeighborKey};
use crate::logging;
use crate::policy::{MAX_PENDING, admit_transaction};

const REQUEST_LIFETIME: Duration = Duration::from_secs(120);
const DEFAULT_SWEEP: Duration = Duration::from_secs(300);
const RECONCILE_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct InterfaceInfo {
    device: String,
    index: u32,
    running: bool,
    upstream: bool,
    enabled: bool,
    learn_routes: bool,
    address: Option<Ipv4Addr>,
}

impl InterfaceInfo {
    fn same_service(&self, other: &Self) -> bool {
        self.device == other.device
            && self.index == other.index
            && self.running == other.running
            && self.upstream == other.upstream
            && self.enabled == other.enabled
    }

    fn configure_arp(&self, active: bool) {
        if self.index == 0 {
            return;
        }
        if let Err(err) = kernel::set_proxy_arp(&self.device, self.upstream, active && self.enabled)
        {
            warn!("configure proxy ARP on {}: {err}", self.device);
        }
    }
}

struct Interface {
    info: InterfaceInfo,
    listeners: Option<Listeners>,
}

impl Interface {
    fn send(&self, destination: Ipv4Addr, port: u16, payload: &[u8]) -> bool {
        let Some(listeners) = &self.listeners else {
            return false;
        };
        match listeners
            .server
            .send_to(payload, SocketAddrV4::new(destination, port))
        {
            Ok(_) => true,
            Err(err) => {
                error!(
                    "Failed to send DHCPv4 to {destination}:{port}@{}: {err}",
                    self.info.device
                );
                false
            }
        }
    }
}

struct Listeners {
    generation: u64,
    server: UdpSocket,
    client: Option<UdpSocket>,
}

impl Listeners {
    fn open(interface: &InterfaceInfo, generation: u64) -> io::Result<Self> {
        let server = open_dhcp(&interface.device, SERVER_PORT)?;
        let client = interface
            .upstream
            .then(|| upstream_client_socket(&interface.device))
            .flatten();
        Ok(Self {
            generation,
            server,
            client,
        })
    }
}

fn open_dhcp(device: &str, port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(device.as_bytes()))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(socket.into())
}

fn upstream_client_socket(device: &str) -> Option<UdpSocket> {
    match open_dhcp(device, CLIENT_PORT) {
        Ok(socket) => Some(socket),
        Err(err) => {
            warn!("Failed to bind port {CLIENT_PORT} on upstream {device}: {err}");
            None
        }
    }
}

enum Ready {
    Signal,
    Netlink,
    Packet {
        name: String,
        generation: u64,
        client_port: bool,
    },
}

pub struct Daemon {
    config_path: PathBuf,
    log_level_override: bool,
    signals: SignalFd,
    kernel: Kernel,
    interfaces: BTreeMap<String, Interface>,
    pending: HashMap<Transaction, Pending>,
    mirrored: HashMap<NeighborKey, Option<Client>>,
    generation: u64,
    sweep_interval: Duration,
    next_sweep: Instant,
    reconcile_at: Option<Instant>,
}

impl Daemon {
    pub fn new(config_path: PathBuf, log_level_override: bool, signals: SignalFd) -> Result<Self> {
        Ok(Self {
            config_path,
            log_level_override,
            signals,
            kernel: Kernel::new()?,
            interfaces: BTreeMap::new(),
            pending: HashMap::new(),
            mirrored: HashMap::new(),
            generation: 0,
            sweep_interval: DEFAULT_SWEEP,
            next_sweep: Instant::now() + DEFAULT_SWEEP,
            reconcile_at: None,
        })
    }

    pub fn reload(&mut self) -> Result<()> {
        let config::Config { global, interfaces } = config::read(&self.config_path)?;
        let links = self.kernel.links().context("list interfaces")?;
        let mut names = HashSet::new();
        let mut indices = HashSet::new();
        let enabled = interfaces.values().any(|value| {
            !value
                .as_ref()
                .and_then(|iface| iface.master)
                .unwrap_or(false)
        });
        let mut next = BTreeMap::new();
        for (name, settings) in interfaces {
            let settings = settings.unwrap_or_default();
            let device = settings
                .ifname
                .or_else(|| {
                    self.interfaces
                        .get(&name)
                        .map(|old| old.info.device.clone())
                })
                .unwrap_or_default();
            ensure!(
                config::valid_ifname(&device),
                "interface {name:?} has an invalid or missing ifname"
            );
            ensure!(
                names.insert(device.clone()),
                "ifname {device:?} is assigned to multiple relay interfaces"
            );
            let link = links.iter().find(|link| link.name == device);
            let index = link.map_or(0, |link| link.index);
            ensure!(
                index == 0 || indices.insert(index),
                "ifname {device:?} resolves to a device already configured"
            );
            let info = InterfaceInfo {
                device,
                index,
                enabled,
                running: link.is_some_and(|link| link.running),
                upstream: settings.master.unwrap_or(false),
                learn_routes: settings.arpproxy_routing.unwrap_or(true),
                address: self.address(index),
            };
            next.insert(
                name,
                Interface {
                    info,
                    listeners: None,
                },
            );
        }

        // Bind every required new socket before touching currently running services.
        for (name, iface) in &mut next {
            let reuse = self
                .interfaces
                .get(name)
                .is_some_and(|old| old.info.same_service(&iface.info) && old.listeners.is_some());
            if iface.info.running && iface.info.enabled && !reuse {
                self.generation += 1;
                iface.listeners = Some(
                    Listeners::open(&iface.info, self.generation).with_context(|| {
                        format!("DHCPv4 socket on {}:{SERVER_PORT}", iface.info.device)
                    })?,
                );
            }
        }

        let previous: Vec<_> = self
            .interfaces
            .iter()
            .map(|(name, iface)| (name.clone(), iface.info.clone()))
            .collect();
        for (name, old) in previous {
            let same = next
                .get(&name)
                .is_some_and(|iface| old.same_service(&iface.info));
            if !same {
                self.clear_mirrors(&old);
                self.disable(&name, &old);
                continue;
            }
            let iface = next.get_mut(&name).expect("matched interface");
            if old.learn_routes && !iface.info.learn_routes {
                for key in self.owned_routes(old.index) {
                    self.set_route(key, &old, false);
                }
            }
            if iface.listeners.is_none() {
                iface.listeners = self
                    .interfaces
                    .get_mut(&name)
                    .and_then(|iface| iface.listeners.take());
                if let Some(listeners) = iface.listeners.as_mut()
                    && old.upstream
                    && listeners.client.is_none()
                {
                    listeners.client = upstream_client_socket(&old.device);
                }
            }
        }
        self.interfaces = next;
        for iface in self.interfaces.values() {
            iface.info.configure_arp(iface.info.running);
        }
        self.reconcile_mirrors();
        if let Some(global) = global {
            if let Some(seconds) = global.stale_client_sweep_interval_seconds {
                let interval = Duration::from_secs(seconds);
                if self.sweep_interval != interval {
                    self.sweep_interval = interval;
                    self.next_sweep = Instant::now() + interval;
                }
            }
            if !self.log_level_override
                && let Some(level) = global.log_level
            {
                logging::set_level(level);
            }
        }
        Ok(())
    }

    pub fn run(&mut self) -> Result<()> {
        loop {
            for ready in self.poll_ready().context("wait for relay input")? {
                match ready {
                    Ready::Signal => {
                        while let Some(signal) = self.signals.read_signal()? {
                            match signal.ssi_signo as libc::c_int {
                                libc::SIGINT | libc::SIGTERM => return Ok(()),
                                libc::SIGHUP => {
                                    if let Err(err) = self.reload() {
                                        error!("Unable to reload relay configuration: {err:#}");
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Ready::Netlink => {
                        for event in self.kernel.events().context("read netlink events")? {
                            self.handle_event(event);
                        }
                    }
                    Ready::Packet {
                        name,
                        generation,
                        client_port,
                    } => self.read_dhcp(&name, generation, client_port),
                }
            }
            let now = Instant::now();
            if self.reconcile_at.is_some_and(|deadline| now >= deadline) {
                self.reconcile_at = None;
                for iface in self
                    .interfaces
                    .values()
                    .filter(|iface| iface.info.running && iface.info.enabled)
                {
                    iface.info.configure_arp(true);
                }
                self.reconcile_mirrors();
            }
            if now >= self.next_sweep {
                self.sweep();
                self.next_sweep = Instant::now() + self.sweep_interval;
            }
        }
    }

    fn poll_ready(&self) -> nix::Result<Vec<Ready>> {
        let mut fds = vec![
            PollFd::new(self.signals.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.kernel.monitor_fd(), PollFlags::POLLIN),
        ];
        let mut actions = vec![Ready::Signal, Ready::Netlink];
        for (name, iface) in &self.interfaces {
            let Some(listeners) = &iface.listeners else {
                continue;
            };
            for (client_port, socket) in [
                (false, Some(&listeners.server)),
                (true, listeners.client.as_ref()),
            ] {
                if let Some(socket) = socket {
                    fds.push(PollFd::new(socket.as_fd(), PollFlags::POLLIN));
                    actions.push(Ready::Packet {
                        name: name.clone(),
                        generation: listeners.generation,
                        client_port,
                    });
                }
            }
        }
        let deadline = self
            .reconcile_at
            .map_or(self.next_sweep, |time| time.min(self.next_sweep));
        let wait = deadline.saturating_duration_since(Instant::now());
        let millis = wait.as_millis().saturating_add(1).min(i32::MAX as u128);
        let timeout = PollTimeout::try_from(millis).expect("clamped poll timeout");
        match poll(&mut fds, timeout) {
            Err(Errno::EINTR) => Ok(Vec::new()),
            result => {
                result?;
                Ok(actions
                    .into_iter()
                    .zip(fds)
                    .filter_map(|(action, fd)| {
                        fd.revents()
                            .is_some_and(|events| !events.is_empty())
                            .then_some(action)
                    })
                    .collect())
            }
        }
    }

    fn read_dhcp(&mut self, name: &str, generation: u64, client_port: bool) {
        let mut buffer = [0; 2048];
        // Limit each dispatch so busy UDP sockets cannot starve signals or netlink.
        for _ in 0..32 {
            let Some(iface) = self.interfaces.get(name) else {
                return;
            };
            let Some(listeners) = iface
                .listeners
                .as_ref()
                .filter(|listeners| listeners.generation == generation)
            else {
                return;
            };
            let socket = if client_port {
                listeners.client.as_ref()
            } else {
                Some(&listeners.server)
            };
            let Some(socket) = socket else {
                return;
            };
            match socket.recv_from(&mut buffer) {
                Ok((size, SocketAddr::V4(source))) => {
                    let Some(packet) = Packet::parse(&buffer[..size]) else {
                        continue;
                    };
                    match (packet.op(), iface.info.upstream, source.port()) {
                        (BOOT_REQUEST, false, CLIENT_PORT) => self.client_request(name, &packet),
                        (BOOT_REPLY, true, SERVER_PORT) if dhcp::is_unicast(*source.ip()) => {
                            self.server_reply(name, &packet)
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
                Err(err) => {
                    debug!("Read DHCPv4 on {}: {err}", iface.info.device);
                    return;
                }
            }
        }
    }

    fn client_request(&mut self, name: &str, packet: &Packet<'_>) {
        if !packet.is_direct_request() {
            return;
        }
        let relinquished = match packet.kind {
            Kind::Release => Some(packet.ciaddr()),
            Kind::Decline => packet.requested(),
            Kind::Discover | Kind::Request | Kind::Inform => None,
            _ => return,
        };
        let iface = self.interfaces[name].info.clone();
        let client = packet.client();
        if let Some(address) = relinquished {
            let key = NeighborKey {
                index: iface.index,
                address,
            };
            if let Some(Some(owner)) = self.mirrored.get(&key) {
                if *owner != client {
                    return;
                }
                self.mirrored.remove(&key);
                self.mirror(&iface, key, false);
                self.delete_neighbor(key);
            }
        }
        let (mut payload, with_agent) = packet.request_payload(iface.index);
        if !with_agent {
            warn!("Cannot insert option 82 into DHCPv4 packet on {name}, relaying without it");
        }
        let now = Instant::now();
        let expect_reply = packet.kind.expects_reply();
        let ciaddr = packet.ciaddr();
        let address = if dhcp::is_unicast(ciaddr) {
            Some(ciaddr)
        } else {
            packet.requested()
        };
        for upstream in self
            .interfaces
            .values()
            .filter(|link| link.info.upstream && link.listeners.is_some())
        {
            let Some(giaddr) = upstream.info.address else {
                continue;
            };
            let key = packet.transaction(upstream.info.index);
            if expect_reply && !can_track(&mut self.pending, key, iface.index, now) {
                continue;
            }
            payload[24..28].copy_from_slice(&giaddr.octets());
            debug!(
                "Relaying DHCPv4-{:?} (giaddr {giaddr}) from {} to {}",
                packet.kind, iface.device, upstream.info.device
            );
            if upstream.send(Ipv4Addr::BROADCAST, SERVER_PORT, &payload) && expect_reply {
                self.pending.insert(
                    key,
                    Pending {
                        downstream: iface.index,
                        client: client.clone(),
                        kind: packet.kind,
                        giaddr,
                        server: packet.server_id(),
                        address,
                        expires: now + REQUEST_LIFETIME,
                    },
                );
            }
        }
    }

    fn server_reply(&mut self, name: &str, packet: &Packet<'_>) {
        let key = packet.transaction(self.interfaces[name].info.index);
        let Some(request) = self
            .pending
            .get(&key)
            .filter(|request| request.matches(packet, Instant::now()))
        else {
            return;
        };
        let Some(name) = self.interface_name(request.downstream) else {
            return;
        };
        if self.interfaces[name].listeners.is_none() {
            return;
        }
        let name = name.to_owned();
        let iface = self.interfaces[&name].info.clone();
        let payload = packet.reply_payload(iface.address);
        let mut destination = Ipv4Addr::BROADCAST;
        if packet.kind == Kind::Ack && request.kind == Kind::Request {
            let address = packet.yiaddr();
            let client = request.client.clone();
            let mac = client.mac;
            let neighbor = NeighborKey {
                index: iface.index,
                address,
            };
            info!(
                "DHCPv4-ack: {address} assigned to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} on {name}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
            if self.mirrored.insert(neighbor, Some(client)).is_none() {
                self.mirror(&iface, neighbor, true);
            }
            if let Err(err) = self.kernel.seed_neighbor(neighbor, mac) {
                debug!("seed neighbor {neighbor:?}: {err}");
            }
            if !packet.broadcast() {
                destination = address;
            }
        }
        if self.interfaces[&name].send(destination, CLIENT_PORT, &payload)
            && packet.kind != Kind::Offer
        {
            self.pending.retain(|transaction, request| {
                request.downstream != iface.index
                    || *transaction != packet.transaction(transaction.upstream)
            });
        }
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Link(link, removed) => self.link_event(link, removed),
            Event::Address(index) => {
                if let Some(name) = self.interface_name(index).map(str::to_owned) {
                    let address = self.address(index);
                    self.interfaces
                        .get_mut(&name)
                        .expect("known interface")
                        .info
                        .address = address;
                }
            }
            Event::Neighbor(neighbor) => self.neighbor_event(neighbor),
            Event::RouteDeleted(index) => {
                if self
                    .interface_name(index)
                    .is_some_and(|name| self.interfaces[name].info.enabled)
                {
                    self.reconcile_at
                        .get_or_insert_with(|| Instant::now() + RECONCILE_DELAY);
                }
            }
        }
    }

    fn link_event(&mut self, link: Link, removed: bool) {
        let name = self
            .interfaces
            .iter()
            .find_map(|(name, iface)| (iface.info.device == link.name).then(|| name.clone()));
        let Some(name) = name else {
            return;
        };
        let previous = self.interfaces[&name].info.clone();
        if removed && previous.index != link.index {
            return;
        }
        if !removed && previous.index == link.index && previous.running == link.running {
            return;
        }
        let replaced = removed || previous.index != link.index;
        if replaced || !link.running {
            self.disable(&name, &previous);
        }
        if replaced {
            self.clear_mirrors(&previous);
        }
        let index = if removed { 0 } else { link.index };
        let address = self.address(index);
        let iface = self.interfaces.get_mut(&name).expect("known interface");
        iface.info.index = index;
        iface.info.running = !removed && link.running;
        iface.info.address = address;
        if iface.info.running {
            iface.info.configure_arp(true);
            if iface.info.enabled && iface.listeners.is_none() {
                self.generation += 1;
                match Listeners::open(&iface.info, self.generation) {
                    Ok(listeners) => iface.listeners = Some(listeners),
                    Err(err) => error!("DHCPv4 socket on {}:{SERVER_PORT}: {err}", link.name),
                }
            }
            self.reconcile_mirrors();
        }
    }

    fn disable(&mut self, name: &str, info: &InterfaceInfo) {
        self.interfaces
            .get_mut(name)
            .expect("known interface")
            .listeners = None;
        self.pending.retain(|transaction, request| {
            transaction.upstream != info.index && request.downstream != info.index
        });
        info.configure_arp(false);
    }

    fn interface_name(&self, index: u32) -> Option<&str> {
        self.interfaces.iter().find_map(|(name, iface)| {
            (index != 0 && iface.info.index == index).then_some(name.as_str())
        })
    }

    fn address(&self, index: u32) -> Option<Ipv4Addr> {
        if index == 0 {
            return None;
        }
        match self.kernel.address(index) {
            Ok(address) => address,
            Err(err) => {
                debug!("list IPv4 addresses on ifindex {index}: {err}");
                None
            }
        }
    }

    fn mirror(&self, info: &InterfaceInfo, key: NeighborKey, add: bool) {
        for upstream in self
            .interfaces
            .values()
            .map(|iface| &iface.info)
            .filter(|upstream| {
                upstream.index != 0
                    && upstream.index != key.index
                    && upstream.upstream
                    && upstream.enabled
                    && (!add || upstream.running)
            })
        {
            if add {
                upstream.configure_arp(true);
            }
            self.proxy(
                NeighborKey {
                    index: upstream.index,
                    ..key
                },
                upstream,
                add,
            );
        }
        if info.learn_routes && !key.address.is_link_local() {
            self.set_route(key, info, add);
        }
    }

    fn proxy(&self, key: NeighborKey, info: &InterfaceInfo, add: bool) {
        if let Err(err) = self.kernel.proxy_neighbor(key, add) {
            warn!("proxy arp {} on {}: {err}", key.address, info.device);
        }
    }

    fn set_route(&self, key: NeighborKey, info: &InterfaceInfo, add: bool) {
        if let Err(err) = self.kernel.route(key, add) {
            warn!("route {}/32 via {}: {err}", key.address, info.device);
        }
    }

    fn owned_routes(&self, index: u32) -> Vec<NeighborKey> {
        if index == 0 {
            return Vec::new();
        }
        match self.kernel.owned_routes(index) {
            Ok(routes) => routes,
            Err(err) => {
                warn!("list routes on ifindex {index}: {err}");
                Vec::new()
            }
        }
    }

    fn delete_neighbor(&self, key: NeighborKey) {
        if let Err(err) = self.kernel.delete_neighbor(key) {
            debug!("delete neighbor {key:?}: {err}");
        }
    }

    fn clear_mirrors(&mut self, iface: &InterfaceInfo) {
        if iface.index == 0 {
            return;
        }
        let neighbors: Vec<_> = self.mirrored.keys().copied().collect();
        for key in neighbors {
            if key.index == iface.index {
                if matches!(self.mirrored.remove(&key), Some(Some(_))) {
                    self.delete_neighbor(key);
                }
                self.mirror(iface, key, false);
            } else if iface.upstream && iface.enabled {
                self.proxy(
                    NeighborKey {
                        index: iface.index,
                        ..key
                    },
                    iface,
                    false,
                );
            }
        }
        if iface.learn_routes {
            for key in self.owned_routes(iface.index) {
                self.mirror(iface, key, false);
            }
        }
    }

    fn reconcile_mirrors(&self) {
        for &key in self.mirrored.keys() {
            if let Some(name) = self.interface_name(key.index) {
                let info = &self.interfaces[name].info;
                if info.running && info.enabled {
                    self.mirror(info, key, true);
                }
            }
        }
    }

    fn neighbor_event(&mut self, neighbor: Neighbor) {
        let key = neighbor.key;
        let Some(name) = self.interface_name(key.index) else {
            return;
        };
        let info = &self.interfaces[name].info;
        if !info.enabled || !dhcp::is_unicast(key.address) {
            return;
        }
        if neighbor.failed() {
            if self.mirrored.remove(&key).is_some() {
                self.mirror(info, key, false);
            }
            self.delete_neighbor(key);
        } else if neighbor.resolved()
            && let std::collections::hash_map::Entry::Vacant(entry) = self.mirrored.entry(key)
        {
            entry.insert(None);
            self.mirror(info, key, true);
        }
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        self.pending.retain(|_, request| now < request.expires);
        for iface in self
            .interfaces
            .values()
            .filter(|iface| iface.info.enabled && iface.info.index != 0)
        {
            let info = &iface.info;
            let neighbors = match self.kernel.neighbors(info.index) {
                Ok(neighbors) => neighbors,
                Err(err) => {
                    debug!("sweep: list neighbors on {}: {err}", info.device);
                    continue;
                }
            };
            let mut live = HashSet::new();
            for neighbor in neighbors {
                let key = neighbor.key;
                if key.address.is_loopback() || key.address.is_multicast() {
                    continue;
                }
                if neighbor.failed() {
                    if self.mirrored.remove(&key).is_some() {
                        self.mirror(info, key, false);
                    }
                    self.delete_neighbor(key);
                } else if !key.address.is_link_local() {
                    live.insert(key);
                    if neighbor.stale()
                        && let Err(err) = self.kernel.probe_neighbor(key)
                    {
                        debug!("probe neighbor {key:?}: {err}");
                    }
                }
            }
            for key in self
                .owned_routes(info.index)
                .into_iter()
                .filter(|key| !live.contains(key))
            {
                self.mirrored.remove(&key);
                info!(
                    "Removing orphaned host route/proxy-ARP entry {} on {}",
                    key.address, info.device
                );
                self.mirror(info, key, false);
            }
        }
    }
}

fn can_track(
    pending: &mut HashMap<Transaction, Pending>,
    key: Transaction,
    downstream: u32,
    now: Instant,
) -> bool {
    let owner = pending
        .get(&key)
        .filter(|request| now < request.expires)
        .map(|request| request.downstream);
    if owner.is_none() && pending.len() >= MAX_PENDING {
        pending.retain(|_, request| now < request.expires);
    }
    admit_transaction(owner, downstream, pending.len())
}
