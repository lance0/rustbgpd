//! Kernel side of [`crate::local_hosts`]: one bridge FDB dump, then an
//! exact key lookup for every held host it did not show on its port.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use netlink_packet_route::AddressFamily;
use netlink_packet_route::neighbour::NeighbourMessage;
use rustbgpd_evpn::{EvpnInstance, EvpnInstanceId, LocalMacObservation, MacAddress};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::SharedLinkCache;
use super::fdb;
use super::link_cache_snapshot;
use super::links::LinkCache;
use super::notify::{self, HostRow, IpRow};
use super::request::{FdbRequest, LOOKUP_TIMEOUT};
use crate::error::DataplaneError;
use crate::local_hosts::{HostBinding, LocalHostChanges, LocalHostIps, LocalHostQuery, LocalHosts};
use crate::snapshot::vlan_rows_contain;

/// Longest one comparison may take, so a bridge with very many VLAN keys
/// or neighbor entries cannot hold the reader. The next one continues
/// where it stopped.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum `IpAdded` observations placed ahead of a newly learned MAC so
/// startup/re-learn emits MAC+IP directly without exceeding the originator's
/// per-MAC pending IP cap (`MAX_PENDING_IPS_PER_MAC = 16`).
const MAX_PRE_LEARNED_IPS: usize = 16;

/// Hosts that can wait for their MAC at the same time, the originator's
/// `MAX_PENDING_IP_BINDING_MACS`.
const MAX_WAITING_HOSTS: usize = 4096;

/// Kernel reads one comparison needs. Tests substitute a kernel whose dump
/// leaves out rows.
pub(super) trait HostSource {
    /// Pass every bridge FDB row of one complete dump to `row`.
    async fn dump(&mut self, row: impl FnMut(&NeighbourMessage)) -> Result<(), DataplaneError>;
    /// Pass every `AF_INET` or `AF_INET6` neighbor row of one complete dump to `row`.
    async fn dump_ips(
        &mut self,
        family: AddressFamily,
        deadline: Instant,
        row: impl FnMut(&NeighbourMessage),
    ) -> Result<(), DataplaneError>;
    /// Read one exact bridge FDB key; `None` means the kernel denied it.
    async fn lookup(
        &mut self,
        key: HostKey,
        mac: MacAddress,
    ) -> Result<Option<NeighbourMessage>, DataplaneError>;
    /// Read one exact `(ifindex, ip)` neighbor entry (`RTM_GETNEIGH`); `None`
    /// means the kernel returned `ENOENT`.
    async fn lookup_ip(
        &mut self,
        ifindex: u32,
        ip: IpAddr,
    ) -> Result<Option<NeighbourMessage>, DataplaneError>;
    /// Current ifindex of `bridge`, or `None` when it does not exist.
    async fn bridge_ifindex(&mut self, bridge: &str) -> Result<Option<u32>, DataplaneError>;
}

impl HostSource for FdbRequest {
    async fn dump(&mut self, mut row: impl FnMut(&NeighbourMessage)) -> Result<(), DataplaneError> {
        fdb::dump_bridge_rows(self, &mut (), |msg, ()| row(msg)).await
    }

    async fn dump_ips(
        &mut self,
        family: AddressFamily,
        deadline: Instant,
        mut row: impl FnMut(&NeighbourMessage),
    ) -> Result<(), DataplaneError> {
        fdb::dump_ip_rows(self, family, deadline, &mut (), |msg, ()| row(msg)).await
    }

    async fn lookup(
        &mut self,
        (bridge, vlan): HostKey,
        mac: MacAddress,
    ) -> Result<Option<NeighbourMessage>, DataplaneError> {
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        self.lookup_neighbour("bridge FDB", fdb::host_lookup(bridge, mac, vlan), deadline)
            .await
    }

    async fn lookup_ip(
        &mut self,
        ifindex: u32,
        ip: IpAddr,
    ) -> Result<Option<NeighbourMessage>, DataplaneError> {
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        let lookup = fdb::ip_neighbour_lookup(ifindex, ip);
        self.lookup_neighbour("IP neighbor", lookup, deadline).await
    }

    async fn bridge_ifindex(&mut self, bridge: &str) -> Result<Option<u32>, DataplaneError> {
        self.link_ifindex(bridge).await
    }
}

/// Answer comparison requests one at a time until the originator drops its
/// handle.
pub(super) async fn serve(
    mut source: impl HostSource,
    link_cache: SharedLinkCache,
    mut queries: mpsc::Receiver<LocalHostQuery>,
    resync_needed: Arc<Notify>,
    places: SharedHostPlaces,
) {
    let mut resume = Resume::default();
    let mut warned_no_ip_lookup = false;
    while let Some(query) = queries.recv().await {
        if query.reply.is_closed() {
            continue;
        }
        let cache = link_cache_snapshot(&link_cache).await;
        // The model and the Linux probe advance independently. A stable cache
        // can still describe the old selector for the entire comparison.
        if query.instances.iter().any(|instance| {
            !HostBinding::matches(
                cache
                    .configured_bridges
                    .get(&instance.id.as_u32())
                    .map(AsRef::as_ref),
                instance,
            )
        }) {
            let _ = query.reply.send(Err(DataplaneError::HostBindingPending));
            continue;
        }
        let mut result = read(
            &mut source,
            &cache,
            &query,
            &mut resume,
            &places,
            &mut warned_no_ip_lookup,
        )
        .await;
        if result.is_ok() && (resume.mac.is_some() || resume.ip.is_some()) {
            resync_needed.notify_one();
        }
        // Rows attributed through a port map that has changed since may
        // name the wrong VNI.
        if !link_cache_snapshot(&link_cache)
            .await
            .attributes_hosts_like(&cache)
        {
            result = Err(DataplaneError::Other(
                "bridge port map changed during the local host read".to_owned(),
            ));
        }
        let _ = query.reply.send(result);
    }
}

/// Where an event or a dump has shown host rows, per VNI.
#[derive(Debug, Default)]
pub(super) struct HostPlaces {
    /// A static row outlives its VLAN on the port, so the port's VLANs alone
    /// do not name every key, and a dump can leave the row out.
    vlans: BTreeMap<EvpnInstanceId, BTreeSet<u16>>,
    /// Device of the last IP row. An interrupted link dump can leave a live
    /// VLAN interface out, so only the kernel's answer for this device proves
    /// that it or an entry is gone.
    ip_devices: BTreeMap<EvpnInstanceId, u32>,
}

pub(super) type SharedHostPlaces = Arc<std::sync::Mutex<HostPlaces>>;

pub(super) fn remember_place(
    places: &SharedHostPlaces,
    vni: EvpnInstanceId,
    row: &NeighbourMessage,
) {
    let mut places = places.lock().unwrap_or_else(PoisonError::into_inner);
    if row.header.family != AddressFamily::Bridge {
        places.ip_devices.insert(vni, row.header.ifindex);
    } else if let Some(vlan) = notify::extract_vlan(row) {
        places.vlans.entry(vni).or_default().insert(vlan);
    }
}

/// Compare once. `resume` says what to look up first; it is set when the
/// time ran out before every entry was checked.
///
/// Only the row the bridge forwards by decides about a host. Rows under
/// other keys count when that key is free. A dump cannot prove that, so a
/// host it shows only there is looked up.
#[expect(
    clippy::too_many_lines,
    reason = "single pass shares one deadline, dump set, and resume cursor across MACs and IPs"
)]
async fn read(
    source: &mut impl HostSource,
    cache: &LinkCache,
    query: &LocalHostQuery,
    resume: &mut Resume,
    places: &SharedHostPlaces,
    warned_no_ip_lookup: &mut bool,
) -> LocalHostChanges {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut hosts = HostComparison::new(&query.held);
    source
        .dump(|row| match notify::host_row(row, cache) {
            HostRow::Live { vni, mac, ifindex } if query.instances.get(vni).is_some() => {
                hosts.live((vni, mac), ifindex, notify::forwards_by(row, cache));
                remember_place(places, vni, row);
            }
            _ => {}
        })
        .await?;
    let mut ips = IpComparison::new(&query.held_ips);
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        source
            .dump_ips(family, deadline, |row| match notify::ip_row(row, cache) {
                IpRow::Live { vni, mac, ip } if query.instances.get(vni).is_some() => {
                    ips.live(vni, mac, ip);
                    remember_place(places, vni, row);
                }
                IpRow::Revalidating { vni, mac, ip } if query.instances.get(vni).is_some() => {
                    ips.revalidating(vni, mac, ip);
                    remember_place(places, vni, row);
                }
                _ => {}
            })
            .await?;
    }

    let (mut mac_changes, mut unseen) = hosts.finish();
    if std::mem::take(&mut resume.ips_only) {
        // They stay unchecked, so another read has to follow.
        let first = unseen.first().map(|host| (host.vni, host.mac));
        resume.mac = resume.mac.or(first);
        unseen.clear();
    } else {
        let first = resume.mac.take();
        unseen.sort_by_key(|host| (Some((host.vni, host.mac)) < first, host.vni, host.mac));
    }

    let mut checked = 0usize;
    let mut keys = BTreeMap::new();
    'hosts: for (host_checked, host) in unseen.iter().enumerate() {
        let (vni, mac) = (host.vni, host.mac);
        let Some(instance) = query.instances.get(vni) else {
            continue;
        };
        if let Entry::Vacant(slot) = keys.entry(vni) {
            let seen = {
                let places = places.lock().unwrap_or_else(PoisonError::into_inner);
                places.vlans.get(&vni).cloned().unwrap_or_default()
            };
            slot.insert(host_keys(source, cache, instance, &seen).await?);
        }
        let mut keep = keys[&vni].is_none();
        let mut moved_to = None;
        for (position, &key) in keys[&vni].iter().flatten().enumerate() {
            // The first host always gets all its lookups, however slow they
            // are. An interrupted host is the first one of the next read.
            if checked > 0 && Instant::now() >= deadline {
                warn!(
                    checked,
                    left = unseen.len() - host_checked,
                    "local host read ran out of time; the next one continues"
                );
                resume.mac = Some((vni, mac));
                break 'hosts;
            }
            let Some(row) = source.lookup(key, mac).await? else {
                continue;
            };
            // The bridge forwards by the first key, so a row there decides.
            let forwards = position == 0;
            match notify::host_row(&row, cache) {
                HostRow::Live { ifindex, .. } if Some(ifindex) != host.held_on => {
                    moved_to.get_or_insert(ifindex);
                    if forwards || host.held_on.is_none() {
                        break;
                    }
                }
                HostRow::NotLocal if forwards => break,
                HostRow::NotLocal => {}
                // A controller's row, or one this inventory cannot
                // attribute, changes nothing, like live events.
                HostRow::Unproven if !forwards && host.held_on.is_none() => {}
                HostRow::Live { .. } | HostRow::Unproven => {
                    keep = true;
                    break;
                }
            }
        }
        checked += 1;
        if keep {
            continue;
        }
        if let Some(ifindex) = moved_to {
            mac_changes.push(LocalMacObservation::Learned { vni, mac, ifindex });
        } else if host.held_on.is_some() {
            mac_changes.push(LocalMacObservation::Aged { vni, mac });
        }
    }

    let mut live_macs: BTreeSet<HostId> = query
        .held
        .iter()
        .flat_map(|(&vni, macs)| macs.keys().map(move |&mac| (vni, mac)))
        .collect();
    let mut aged_macs = BTreeSet::new();
    for obs in &mac_changes {
        match *obs {
            LocalMacObservation::Learned { vni, mac, .. } => {
                live_macs.insert((vni, mac));
            }
            LocalMacObservation::Aged { vni, mac } => {
                live_macs.remove(&(vni, mac));
                aged_macs.insert((vni, mac));
            }
            _ => {}
        }
    }

    let (mut new_ips, mut unseen_ips) = ips.finish(&live_macs, &aged_macs);
    let mut ip_removed = Vec::new();
    let first = resume.ip.take();
    unseen_ips.sort_by_key(|&id| (Some(id) < first, id));
    let mut ip_devices = BTreeMap::new();
    'ips: for (idx, &(vni, held_mac, ip)) in unseen_ips.iter().enumerate() {
        if checked > 0 && Instant::now() >= deadline {
            warn!(
                checked,
                left = unseen_ips.len() - idx,
                "local host IP read ran out of time; the next one continues"
            );
            resume.ip = Some((vni, held_mac, ip));
            resume.ips_only = !unseen.is_empty();
            break;
        }
        checked += 1;
        let Some(instance) = query.instances.get(vni) else {
            continue;
        };
        if let Entry::Vacant(slot) = ip_devices.entry(vni) {
            let last = {
                let places = places.lock().unwrap_or_else(PoisonError::into_inner);
                places.ip_devices.get(&vni).copied()
            };
            slot.insert(ip_devices_of(source, cache, instance, last).await?);
        }
        let Some(devices) = &ip_devices[&vni] else {
            continue;
        };
        let mut moved_to = None;
        for &ifindex in devices {
            match source.lookup_ip(ifindex, ip).await {
                Ok(None) => {}
                Err(DataplaneError::Io(ref err)) if err.raw_os_error() == Some(libc::ENODEV) => {}
                // The answer is about this device, listed or not.
                Ok(Some(row)) => match notify::ip_row_of(vni, &row) {
                    IpRow::Live { mac, .. } | IpRow::Revalidating { mac, .. }
                        if mac == held_mac =>
                    {
                        continue 'ips;
                    }
                    IpRow::Live { mac, .. } => {
                        let listed = cache.ip_neighbour_vni(ifindex) == Some(vni.as_u32());
                        if listed && live_macs.contains(&(vni, mac)) {
                            moved_to = Some(mac);
                        }
                    }
                    IpRow::Revalidating { .. } | IpRow::Gone => {}
                    IpRow::Unproven => continue 'ips,
                },
                Err(DataplaneError::Io(ref err))
                    if err.raw_os_error() == Some(libc::EOPNOTSUPP) =>
                {
                    if !std::mem::replace(warned_no_ip_lookup, true) {
                        warn!(
                            "kernel does not support single-entry IP neighbor lookups \
                             (RTM_GETNEIGH requires Linux >= 5.0); keeping unseen held IPs"
                        );
                    }
                    break 'ips;
                }
                Err(err) => return Err(err),
            }
        }
        // No device has the binding any more.
        ip_removed.push((vni, held_mac, ip));
        if let Some(mac) = moved_to {
            new_ips.entry((vni, mac)).or_default().insert(ip);
        }
    }

    let changes = order_changes(query, mac_changes, ip_removed, new_ips);
    debug!(
        changes = changes.len(),
        looked_up_macs = unseen.len(),
        looked_up_ips = unseen_ips.len(),
        "compared local hosts and IPs with the kernel"
    );
    Ok(changes)
}

type HostId = (EvpnInstanceId, MacAddress);
type IpId = (EvpnInstanceId, MacAddress, IpAddr);

/// Where the next comparison goes on when one ran out of time.
#[derive(Debug, Default)]
struct Resume {
    mac: Option<HostId>,
    ip: Option<IpId>,
    /// The last read ran out of time for the IPs and also looked up MACs, so
    /// the next one leaves the MACs out. Otherwise the IPs may never get a turn.
    ips_only: bool,
}

/// Every device that can hold the IP entries of `instance`: none when the
/// kernel has none any more, or `None` when that is unknown. `last` is the
/// one where they were seen last.
async fn ip_devices_of(
    source: &mut impl HostSource,
    cache: &LinkCache,
    instance: &EvpnInstance,
    last: Option<u32>,
) -> Result<Option<Vec<u32>>, DataplaneError> {
    let listed = cache.ip_neighbour_devices(instance);
    if !listed.is_empty() {
        let mut devices = Vec::new();
        for (bridge_name, cached_ifindex) in listed {
            if let Some(name) = bridge_name {
                match source.bridge_ifindex(name).await? {
                    None => continue,
                    Some(live) if live != cached_ifindex => {
                        return Err(DataplaneError::Other(format!(
                            "bridge {name} changed ifindex during local host IP read"
                        )));
                    }
                    Some(_) => {}
                }
            }
            devices.push(cached_ifindex);
        }
        return Ok(Some(devices));
    }
    // The inventory has no device for this VNI. That proves nothing, so ask
    // the kernel about the last one, unless it belongs to another VNI now or
    // is listed on another bridge or VLAN. A link never changes either, so
    // the VNI moved. A bridge or VLAN that is not known proves nothing.
    if let Some(ifindex) = last {
        let vlan = instance.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16);
        let bridge = instance.bridge.as_ref();
        let bridge = bridge.and_then(|name| cache.bridges.get(name));
        let other_bridge = |listed| bridge.is_some_and(|bridge| bridge.ifindex != listed);
        let moved = cache
            .ip_neighbour_vni(ifindex)
            .is_some_and(|vni| vni != instance.id.as_u32())
            || cache.vlan_upper_link_infos.values().any(|upper| {
                upper.ifindex == ifindex
                    && (upper.vlan.is_some_and(|listed| vlan != Some(listed))
                        || upper.lower_ifindex.is_some_and(other_bridge))
            })
            || cache.bridges.values().any(|listed| {
                listed.ifindex == ifindex && (vlan.is_some() || other_bridge(ifindex))
            });
        return Ok(Some(if moved { vec![] } else { vec![ifindex] }));
    }
    if let Some(name) = instance.bridge.as_deref()
        && source.bridge_ifindex(name).await?.is_none()
    {
        return Ok(Some(vec![]));
    }
    Ok(None)
}

/// Held `(VNI, MAC, IP)` bindings checked off against one `AF_INET` + `AF_INET6`
/// neighbor dump.
struct IpComparison {
    held: BTreeMap<IpId, bool>,
    /// Valid (`Live`) rows from the dump: `(VNI, IP) -> MAC`.
    dumped_live: BTreeMap<(EvpnInstanceId, IpAddr), MacAddress>,
}

impl IpComparison {
    fn new(held_ips: &LocalHostIps) -> Self {
        Self {
            held: held_ips
                .iter()
                .flat_map(|(&vni, macs)| {
                    macs.iter().flat_map(move |(&mac, ips)| {
                        ips.iter().map(move |&ip| ((vni, mac, ip), false))
                    })
                })
                .collect(),
            dumped_live: BTreeMap::new(),
        }
    }

    fn live(&mut self, vni: EvpnInstanceId, mac: MacAddress, ip: IpAddr) {
        if let Some(seen) = self.held.get_mut(&(vni, mac, ip)) {
            *seen = true;
        }
        self.dumped_live.insert((vni, ip), mac);
    }

    fn revalidating(&mut self, vni: EvpnInstanceId, mac: MacAddress, ip: IpAddr) {
        if let Some(seen) = self.held.get_mut(&(vni, mac, ip)) {
            *seen = true;
        }
    }

    /// Return newly discovered `(VNI, MAC) -> IPs` (for uncontested live IPs on
    /// live MACs) and held `(VNI, MAC, IP)` entries that require single-entry
    /// lookup confirmation.
    fn finish(
        self,
        live_macs: &BTreeSet<HostId>,
        aged_macs: &BTreeSet<HostId>,
    ) -> (BTreeMap<HostId, BTreeSet<IpAddr>>, Vec<IpId>) {
        let mut unseen = Vec::new();
        let mut contested_ips = BTreeSet::new();
        for (&(vni, mac, ip), &seen) in &self.held {
            if aged_macs.contains(&(vni, mac)) {
                continue;
            }
            if !seen {
                unseen.push((vni, mac, ip));
                contested_ips.insert((vni, ip));
            }
        }
        let mut new_ips: BTreeMap<HostId, BTreeSet<IpAddr>> = BTreeMap::new();
        for ((vni, ip), mac) in self.dumped_live {
            if !live_macs.contains(&(vni, mac))
                || self.held.contains_key(&(vni, mac, ip))
                || contested_ips.contains(&(vni, ip))
            {
                continue;
            }
            new_ips.entry((vni, mac)).or_default().insert(ip);
        }
        (new_ips, unseen)
    }
}

/// Emit differences in strict dependency order:
/// 1. `Aged` (gone MACs)
/// 2. `IpRemoved` (gone or displaced IPs, strictly before any new `IpAdded`)
/// 3. Newly learned MACs paired with their new IPs (up to `MAX_PRE_LEARNED_IPS`
///    before `Learned` so startup emits MAC+IP directly without a MAC-only step,
///    and any overflow IPs right after `Learned`). IPs that already wait for
///    their MAC at the originator leave less room.
/// 4. Moved MACs (already held)
/// 5. Remaining `IpAdded` (for already-held MACs)
fn order_changes(
    query: &LocalHostQuery,
    mac_changes: Vec<LocalMacObservation>,
    ip_removed: Vec<IpId>,
    mut new_ips: BTreeMap<HostId, BTreeSet<IpAddr>>,
) -> Vec<LocalMacObservation> {
    let mut aged = Vec::new();
    let mut new_macs = Vec::new();
    let mut moved_macs = Vec::new();
    for obs in mac_changes {
        match obs {
            LocalMacObservation::Aged { .. } => aged.push(obs),
            LocalMacObservation::Learned { vni, mac, ifindex } => {
                let held = query.held.get(&vni);
                let was_held = held.is_some_and(|macs| macs.contains_key(&mac));
                if was_held {
                    moved_macs.push((vni, mac, ifindex));
                } else {
                    new_macs.push((vni, mac, ifindex));
                }
            }
            other => aged.push(other),
        }
    }
    let mut waiting: BTreeMap<HostId, usize> = BTreeMap::new();
    for (&vni, macs) in &query.held_ips {
        let held = query.held.get(&vni);
        for (&mac, ips) in macs {
            if held.is_none_or(|held| !held.contains_key(&mac)) {
                waiting.insert((vni, mac), ips.len());
            }
        }
    }
    let ip_count: usize = new_ips.values().map(BTreeSet::len).sum();
    let mut out = Vec::with_capacity(
        aged.len() + ip_removed.len() + new_macs.len() + moved_macs.len() + ip_count,
    );
    out.extend(aged);
    for (vni, mac, ip) in ip_removed {
        if let Entry::Occupied(mut left) = waiting.entry((vni, mac)) {
            *left.get_mut() -= 1;
            if *left.get() == 0 {
                left.remove();
            }
        }
        out.push(LocalMacObservation::IpRemoved {
            vni,
            mac: Some(mac),
            ip,
        });
    }
    for (vni, mac, ifindex) in new_macs {
        if let Some(ips) = new_ips.remove(&(vni, mac)) {
            let room = match waiting.get(&(vni, mac)) {
                Some(&ips) => MAX_PRE_LEARNED_IPS.saturating_sub(ips),
                None if waiting.len() < MAX_WAITING_HOSTS => MAX_PRE_LEARNED_IPS,
                None => 0,
            };
            let mut iter = ips.into_iter();
            for ip in iter.by_ref().take(room) {
                out.push(LocalMacObservation::IpAdded { vni, mac, ip });
            }
            out.push(LocalMacObservation::Learned { vni, mac, ifindex });
            for ip in iter {
                out.push(LocalMacObservation::IpAdded { vni, mac, ip });
            }
        } else {
            out.push(LocalMacObservation::Learned { vni, mac, ifindex });
        }
    }
    for (vni, mac, ifindex) in moved_macs {
        out.push(LocalMacObservation::Learned { vni, mac, ifindex });
    }
    for ((vni, mac), ips) in new_ips {
        for ip in ips {
            out.push(LocalMacObservation::IpAdded { vni, mac, ip });
        }
    }
    out
}

/// Held hosts checked off against the live rows of one dump.
struct HostComparison {
    /// Port, and whether the bridge forwards the host there.
    held: BTreeMap<HostId, (u32, bool)>,
    /// Other hosts: the port the bridge forwards to, or `None` when the dump
    /// showed only rows under other keys.
    new: BTreeMap<HostId, Option<u32>>,
}

/// A host the dump alone does not decide.
struct UnseenHost {
    vni: EvpnInstanceId,
    mac: MacAddress,
    held_on: Option<u32>,
}

impl HostComparison {
    fn new(held: &LocalHosts) -> Self {
        Self {
            held: held
                .iter()
                .flat_map(|(&vni, hosts)| {
                    hosts
                        .iter()
                        .map(move |(&mac, &ifindex)| ((vni, mac), (ifindex, false)))
                })
                .collect(),
            new: BTreeMap::new(),
        }
    }

    /// Record one live host row.
    fn live(&mut self, id: HostId, ifindex: u32, forwards: bool) {
        if let Some((port, seen)) = self.held.get_mut(&id) {
            *seen |= forwards && *port == ifindex;
        } else {
            let port = self.new.entry(id).or_default();
            if forwards {
                *port = Some(ifindex);
            }
        }
    }

    /// New hosts, then the hosts that need a lookup.
    fn finish(self) -> (Vec<LocalMacObservation>, Vec<UnseenHost>) {
        let mut new = Vec::new();
        let mut unseen = Vec::new();
        for ((vni, mac), (port, seen)) in self.held {
            if !seen {
                let held_on = Some(port);
                unseen.push(UnseenHost { vni, mac, held_on });
            }
        }
        for ((vni, mac), port) in self.new {
            if let Some(ifindex) = port {
                new.push(LocalMacObservation::Learned { vni, mac, ifindex });
            } else {
                let held_on = None;
                unseen.push(UnseenHost { vni, mac, held_on });
            }
        }
        (new, unseen)
    }
}

/// Bridge FDB key: bridge ifindex and VLAN.
pub(super) type HostKey = (u32, Option<u16>);

/// Every key that can hold a host of `instance`: none when the kernel has
/// no such bridge, or `None` when the bridge is unknown.
///
/// Forwarding on a VLAN-unaware bridge uses only the key without a VLAN, so
/// that one is first, but an operator's static entry also exists under each
/// VLAN its port had then. `seen` adds VLANs the ports no longer have.
async fn host_keys(
    source: &mut impl HostSource,
    cache: &LinkCache,
    instance: &EvpnInstance,
    seen: &BTreeSet<u16>,
) -> Result<Option<Vec<HostKey>>, DataplaneError> {
    let vni = instance.id.as_u32();
    // An instance without a configured bridge still learns hosts through
    // the bridge that carries its VXLAN device.
    let Some(name) = instance.bridge.as_ref().or_else(|| {
        cache
            .bridges
            .iter()
            .find(|(_, bridge)| bridge.vxlan.as_ref().is_some_and(|vxlan| vxlan.vni == vni))
            .map(|(name, _)| name)
    }) else {
        return Ok(None);
    };
    let Some(ifindex) = source.bridge_ifindex(name).await? else {
        return Ok(Some(Vec::new()));
    };
    if let Some(vlan) = instance.bridge_vlan {
        return Ok(Some(vec![(ifindex, Some(vlan.as_u16()))]));
    }
    let bridge = cache
        .bridges
        .get(name)
        .filter(|bridge| bridge.ifindex == ifindex && cache.vlan_inventory_error.is_none())
        .ok_or_else(|| {
            DataplaneError::Other(format!("no current VLAN inventory for bridge {name}"))
        })?;
    let vlans = (1..=4094).filter(|&vlan| {
        seen.contains(&vlan)
            || bridge
                .port_vlan_inventory
                .iter()
                .any(|port| !port.is_vxlan && vlan_rows_contain(&port.vlans, vlan))
    });
    Ok(Some(
        std::iter::once(None)
            .chain(vlans.map(Some))
            .map(|vlan| (ifindex, vlan))
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
    };
    use rustbgpd_evpn::{
        BridgeVlan, EvpnInstanceId, EvpnInstanceTable, RouteDistinguisher, RouteTarget,
    };
    use tokio::sync::{Mutex, Notify};

    use super::notify::tests::{cache_for, neigh_msg, with_vlan};
    use super::*;
    use crate::local_hosts::LocalHostReader;
    use crate::snapshot::{KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo};

    const VXLAN: u32 = 11;
    const PORT: u32 = 22;
    const OTHER_PORT: u32 = 23;
    const BRIDGE: u32 = 99;
    const VLAN_UPPER: u32 = 109;
    /// The only host port of `br-a`, the bridge `BRIDGE + 1`.
    const FOREIGN_PORT: u32 = 101;

    fn vni() -> EvpnInstanceId {
        EvpnInstanceId::new(100).unwrap()
    }

    fn mac(last: u8) -> MacAddress {
        MacAddress::new([2, 0, 0, 0, 0, last])
    }

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn v6(last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, last))
    }

    fn ip_row_msg(
        ifindex: u32,
        ip: IpAddr,
        mac_opt: Option<MacAddress>,
        state: NeighbourState,
        flags: NeighbourFlags,
    ) -> NeighbourMessage {
        let mut msg = NeighbourMessage::default();
        msg.header.family = match ip {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        msg.header.ifindex = ifindex;
        msg.header.state = state;
        msg.header.flags = flags;
        msg.attributes
            .push(NeighbourAttribute::Destination(match ip {
                IpAddr::V4(a) => NeighbourAddress::Inet(a),
                IpAddr::V6(a) => NeighbourAddress::Inet6(a),
            }));
        if let Some(m) = mac_opt {
            msg.attributes
                .push(NeighbourAttribute::LinkLayerAddress(m.octets().to_vec()));
        }
        msg
    }

    fn ip_live(ifindex: u32, ip: IpAddr, last: u8) -> NeighbourMessage {
        ip_row_msg(
            ifindex,
            ip,
            Some(mac(last)),
            NeighbourState::Reachable,
            NeighbourFlags::empty(),
        )
    }

    fn ip_added(last: u8, ip: IpAddr) -> LocalMacObservation {
        LocalMacObservation::IpAdded {
            vni: vni(),
            mac: mac(last),
            ip,
        }
    }

    fn ip_removed(last: u8, ip: IpAddr) -> LocalMacObservation {
        LocalMacObservation::IpRemoved {
            vni: vni(),
            mac: Some(mac(last)),
            ip,
        }
    }

    fn row(port: u32, last: u8) -> NeighbourMessage {
        neigh_msg(
            AddressFamily::Bridge,
            port,
            NeighbourFlags::Controller,
            Some(mac(last).octets().to_vec()),
        )
    }

    fn permanent(mut row: NeighbourMessage) -> NeighbourMessage {
        row.header.state = NeighbourState::Permanent;
        row
    }

    fn learned(last: u8, ifindex: u32) -> LocalMacObservation {
        LocalMacObservation::Learned {
            vni: vni(),
            mac: mac(last),
            ifindex,
        }
    }

    fn aged(last: u8) -> LocalMacObservation {
        LocalMacObservation::Aged {
            vni: vni(),
            mac: mac(last),
        }
    }

    /// A kernel whose dump can leave rows out while exact lookups stay
    /// right, which is what Linux does when rows are deleted mid-dump.
    struct FakeKernel {
        rows: Vec<NeighbourMessage>,
        omitted: Vec<(MacAddress, u32)>,
        omitted_after_first_dump: Vec<(MacAddress, u32)>,
        /// Rows deleted between the dump and the lookups.
        deleted: Vec<NeighbourMessage>,
        ip_rows: Vec<NeighbourMessage>,
        omitted_ips: Vec<IpAddr>,
        /// Optional override for single-entry `RTM_GETNEIGH` IP lookups
        /// (defaults to `ip_rows` when `None`).
        ip_lookup_rows: Option<Vec<NeighbourMessage>>,
        ip_dump_fails: bool,
        ip_lookup_error: Option<i32>,
        ip_lookup_time: Duration,
        ip_lookups: Arc<AtomicUsize>,
        lookup_time: Duration,
        dump_fails: bool,
        dumps_before_failure: Option<u32>,
        lookup_fails: bool,
        bridge: Option<u32>,
        /// Inventory published while the dump runs.
        publish: Option<(SharedLinkCache, LinkCache)>,
    }

    impl FakeKernel {
        fn new(rows: Vec<NeighbourMessage>) -> Self {
            Self {
                rows,
                omitted: Vec::new(),
                omitted_after_first_dump: Vec::new(),
                deleted: Vec::new(),
                ip_rows: Vec::new(),
                omitted_ips: Vec::new(),
                ip_lookup_rows: None,
                ip_dump_fails: false,
                ip_lookup_error: None,
                ip_lookup_time: Duration::ZERO,
                ip_lookups: Arc::new(AtomicUsize::new(0)),
                lookup_time: Duration::ZERO,
                dump_fails: false,
                dumps_before_failure: None,
                lookup_fails: false,
                bridge: Some(BRIDGE),
                publish: None,
            }
        }
    }

    fn row_ip(row: &NeighbourMessage) -> Option<IpAddr> {
        row.attributes.iter().find_map(|attr| match attr {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
            _ => None,
        })
    }
    impl HostSource for FakeKernel {
        async fn dump(
            &mut self,
            mut row: impl FnMut(&NeighbourMessage),
        ) -> Result<(), DataplaneError> {
            for msg in self.rows.iter().chain(&self.deleted) {
                if !self
                    .omitted
                    .contains(&(notify::extract_mac(msg).unwrap(), msg.header.ifindex))
                {
                    row(msg);
                }
            }
            self.omitted.append(&mut self.omitted_after_first_dump);
            if let Some((published, cache)) = self.publish.take() {
                *published.lock().await = Arc::new(cache);
            }
            if let Some(left) = &mut self.dumps_before_failure {
                self.dump_fails = *left == 0;
                *left = left.saturating_sub(1);
            }
            if self.dump_fails {
                return Err(DataplaneError::Other("interrupted".to_owned()));
            }
            Ok(())
        }

        async fn dump_ips(
            &mut self,
            family: AddressFamily,
            _deadline: Instant,
            mut row: impl FnMut(&NeighbourMessage),
        ) -> Result<(), DataplaneError> {
            tokio::task::yield_now().await;
            if self.ip_dump_fails {
                return Err(DataplaneError::Other("ip dump interrupted".to_owned()));
            }
            for msg in &self.ip_rows {
                if msg.header.family != family {
                    continue;
                }
                if row_ip(msg).is_some_and(|ip| self.omitted_ips.contains(&ip)) {
                    continue;
                }
                row(msg);
            }
            Ok(())
        }

        async fn lookup(
            &mut self,
            (bridge, vlan): HostKey,
            mac: MacAddress,
        ) -> Result<Option<NeighbourMessage>, DataplaneError> {
            assert!([BRIDGE, BRIDGE + 1].contains(&bridge));
            tokio::time::sleep(self.lookup_time).await;
            if self.lookup_fails {
                return Err(DataplaneError::Other("no answer".to_owned()));
            }
            Ok(self
                .rows
                .iter()
                .find(|row| {
                    (row.header.ifindex == FOREIGN_PORT) == (bridge != BRIDGE)
                        && notify::extract_mac(row) == Some(mac)
                        && notify::extract_vlan(row) == vlan
                })
                .cloned())
        }

        async fn lookup_ip(
            &mut self,
            ifindex: u32,
            ip: IpAddr,
        ) -> Result<Option<NeighbourMessage>, DataplaneError> {
            self.ip_lookups.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(self.ip_lookup_time).await;
            if let Some(errno) = self.ip_lookup_error {
                return Err(std::io::Error::from_raw_os_error(errno).into());
            }
            let rows = self.ip_lookup_rows.as_ref().unwrap_or(&self.ip_rows);
            Ok(rows
                .iter()
                .find(|msg| msg.header.ifindex == ifindex && row_ip(msg) == Some(ip))
                .cloned())
        }

        async fn bridge_ifindex(&mut self, bridge: &str) -> Result<Option<u32>, DataplaneError> {
            tokio::task::yield_now().await;
            if bridge == "br-a" {
                return Ok(Some(BRIDGE + 1));
            }
            assert_eq!(bridge, "br100");
            Ok(self.bridge)
        }
    }

    /// `br100` (VNI 100) with two host ports that carry VLAN 1.
    fn cache() -> LinkCache {
        let mut cache = cache_for(100, VXLAN, PORT);
        cache.set_host_bindings(&instances());
        cache.bridge_port_to_vni.insert(OTHER_PORT, 100);
        let bridge = cache.bridges.get_mut("br100").unwrap();
        bridge.ce_port_ifindexes.push(OTHER_PORT);
        bridge.port_vlan_inventory = [PORT, OTHER_PORT]
            .map(|ifindex| KernelBridgePortVlanInfo {
                ifindex,
                name: None,
                is_vxlan: false,
                vlans: vec![KernelBridgeVlanInfo {
                    vid: 1,
                    flags: KernelBridgeVlanFlags::default(),
                }],
                vlan_tunnels: Vec::new(),
            })
            .to_vec();
        cache
    }

    fn instance(vni: u8) -> EvpnInstance {
        EvpnInstance::new(
            EvpnInstanceId::new(vni.into()).unwrap(),
            RouteDistinguisher::new([0, 0, 0, 1, 0, 0, 0, vni]),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: vni.into(),
            }],
            "10.0.0.1".parse().unwrap(),
            Some("br100".to_owned()),
            false,
        )
        .unwrap()
    }

    fn instances() -> Arc<EvpnInstanceTable> {
        let mut table = EvpnInstanceTable::new();
        table.insert(instance(100)).unwrap();
        Arc::new(table)
    }

    async fn request_with_ips(
        reader: &LocalHostReader,
        instances: Arc<EvpnInstanceTable>,
        held: &LocalHosts,
        held_ips: &LocalHostIps,
    ) -> LocalHostChanges {
        reader
            .request(instances, held.clone(), held_ips.clone())
            .expect("idle reader accepts a request")
            .await
            .expect("reader replies")
    }

    async fn request(
        reader: &LocalHostReader,
        instances: Arc<EvpnInstanceTable>,
        held: &LocalHosts,
    ) -> LocalHostChanges {
        request_with_ips(reader, instances, held, &LocalHostIps::new()).await
    }

    /// Run one comparison through the reader task.
    async fn compare_with_ips_in(
        shared: SharedLinkCache,
        table: Arc<EvpnInstanceTable>,
        kernel: FakeKernel,
        held: &[(u8, u32)],
        held_ips: &[(u8, IpAddr)],
    ) -> LocalHostChanges {
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));
        let held = held.iter().map(|&(last, port)| (mac(last), port)).collect();
        let mut ip_map: BTreeMap<MacAddress, BTreeSet<IpAddr>> = BTreeMap::new();
        for &(last, ip) in held_ips {
            ip_map.entry(mac(last)).or_default().insert(ip);
        }
        request_with_ips(
            &reader,
            table,
            &BTreeMap::from([(vni(), held)]),
            &BTreeMap::from([(vni(), ip_map)]),
        )
        .await
    }

    async fn compare_in(
        shared: SharedLinkCache,
        kernel: FakeKernel,
        held: &[(u8, u32)],
    ) -> LocalHostChanges {
        compare_with_ips_in(shared, instances(), kernel, held, &[]).await
    }

    async fn compare(kernel: FakeKernel, held: &[(u8, u32)]) -> LocalHostChanges {
        compare_in(Arc::new(Mutex::new(Arc::new(cache()))), kernel, held).await
    }

    async fn compare_ips(
        kernel: FakeKernel,
        held: &[(u8, u32)],
        held_ips: &[(u8, IpAddr)],
    ) -> LocalHostChanges {
        compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(cache()))),
            instances(),
            kernel,
            held,
            held_ips,
        )
        .await
    }

    /// Linux can leave untouched rows out of a dump that completes
    /// cleanly. Withdrawing them would cut off live hosts, and no later
    /// event would bring them back.
    #[tokio::test]
    async fn held_host_omitted_by_the_dump_is_kept_when_its_key_exists() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 1), row(PORT, 2)]);
        kernel.omitted = vec![(mac(1), PORT)];
        let changes = compare(kernel, &[(1, PORT), (2, PORT), (3, PORT)])
            .await
            .unwrap();
        assert_eq!(changes, vec![aged(3)], "only the absent host is gone");
    }

    #[tokio::test]
    async fn new_and_moved_hosts_are_learned_and_unchanged_ones_are_silent() {
        let kernel = FakeKernel::new(vec![
            row(PORT, 1),
            row(OTHER_PORT, 2),
            row(PORT, 3),
            permanent(row(PORT, 4)),
            neigh_msg(
                AddressFamily::Bridge,
                PORT,
                NeighbourFlags::ExtLearned,
                Some(mac(5).octets().to_vec()),
            ),
            neigh_msg(
                AddressFamily::Bridge,
                PORT,
                NeighbourFlags::Own,
                Some(mac(6).octets().to_vec()),
            ),
        ]);
        let changes = compare(kernel, &[(1, PORT), (2, PORT)]).await.unwrap();
        assert_eq!(changes, vec![learned(3, PORT), learned(2, OTHER_PORT)]);
    }

    #[tokio::test]
    async fn failed_dump_or_lookup_changes_nothing() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 2)]);
        kernel.dump_fails = true;
        assert!(compare(kernel, &[(1, PORT)]).await.is_err());

        let mut kernel = FakeKernel::new(vec![row(PORT, 2)]);
        kernel.lookup_fails = true;
        assert!(compare(kernel, &[(1, PORT)]).await.is_err());
    }

    #[tokio::test]
    async fn key_used_by_an_interface_or_the_vxlan_port_ends_the_host() {
        let kernel = FakeKernel::new(vec![permanent(row(PORT, 1)), row(VXLAN, 2)]);
        let changes = compare(kernel, &[(1, PORT), (2, PORT)]).await.unwrap();
        assert_eq!(changes, vec![aged(1), aged(2)]);
    }

    /// Live events leave a held host alone when a controller takes over its
    /// row, for example an Ethernet Segment peer's host.
    #[tokio::test]
    async fn controller_row_keeps_a_held_host() {
        let mut controller = row(PORT, 1);
        controller.header.flags |= NeighbourFlags::ExtLearned;
        let changes = compare(FakeKernel::new(vec![controller]), &[(1, PORT)])
            .await
            .unwrap();
        assert!(changes.is_empty(), "{changes:?}");
    }

    /// rtnetlink does not report an interrupted link dump, so a live port
    /// can be missing from the inventory.
    #[tokio::test]
    async fn host_on_a_port_missing_from_the_inventory_is_kept() {
        let mut partial = cache();
        partial.bridge_port_to_vni.remove(&PORT);
        let changes = compare_in(
            Arc::new(Mutex::new(Arc::new(partial))),
            FakeKernel::new(vec![row(PORT, 1)]),
            &[(1, PORT)],
        )
        .await
        .unwrap();
        assert!(changes.is_empty(), "{changes:?}");
    }

    /// An operator's static entry under a VLAN can name another port than
    /// the key the bridge forwards by. The latter decides, in either dump
    /// order and whichever port is held.
    #[tokio::test]
    async fn forwarding_row_decides_between_two_ports() {
        let forwarding = row(OTHER_PORT, 1);
        let leftover = with_vlan(row(PORT, 1), 1);
        for rows in [
            [forwarding.clone(), leftover.clone()],
            [leftover, forwarding],
        ] {
            for (held, omitted, expected) in [
                (None, None, Some(learned(1, OTHER_PORT))),
                (Some(PORT), None, Some(learned(1, OTHER_PORT))),
                (Some(PORT), Some(PORT), Some(learned(1, OTHER_PORT))),
                (Some(OTHER_PORT), None, None),
                (Some(OTHER_PORT), Some(OTHER_PORT), None),
            ] {
                let mut kernel = FakeKernel::new(rows.to_vec());
                kernel.omitted.extend(omitted.map(|port| (mac(1), port)));
                let on: Vec<_> = held.map(|port| (1, port)).into_iter().collect();
                let changes = compare(kernel, &on).await.unwrap();
                assert_eq!(changes, Vec::from_iter(expected), "{held:?} {omitted:?}");
            }
        }
    }

    /// Without a forwarding row, static rows on two ports are equal. The
    /// held port stays, so that the host does not change every minute.
    #[tokio::test]
    async fn static_rows_on_two_ports_keep_the_held_port() {
        for ports in [[PORT, OTHER_PORT], [OTHER_PORT, PORT]] {
            let mut two_vlans = cache();
            let bridge = two_vlans.bridges.get_mut("br100").unwrap();
            let mut vlan_2 = bridge.port_vlan_inventory[0].vlans[0];
            vlan_2.vid = 2;
            bridge.port_vlan_inventory[0].vlans.push(vlan_2);
            let kernel = FakeKernel::new(vec![
                with_vlan(row(ports[0], 1), 1),
                with_vlan(row(ports[1], 1), 2),
            ]);
            let shared = Arc::new(Mutex::new(Arc::new(two_vlans)));
            let changes = compare_in(shared, kernel, &[(1, PORT)]).await.unwrap();
            assert_eq!(changes, Vec::new(), "{ports:?}");
        }
    }

    /// A leftover row of a remote VTEP or a controller under one VLAN says
    /// nothing about the local static entry under another. A controller's
    /// row that the bridge forwards by does.
    #[tokio::test]
    async fn static_row_counts_next_to_a_leftover_vxlan_row() {
        let rows = || vec![with_vlan(row(VXLAN, 1), 1), with_vlan(row(PORT, 1), 2)];
        let new = compare(FakeKernel::new(rows()), &[]).await.unwrap();
        assert_eq!(new, vec![learned(1, PORT)]);
        let held = compare(FakeKernel::new(rows()), &[(1, PORT)]).await;
        assert_eq!(held.unwrap(), Vec::new());

        let mut controller = row(OTHER_PORT, 1);
        controller.header.flags |= NeighbourFlags::ExtLearned;
        let leftover = with_vlan(controller.clone(), 1);
        for (controller, expected) in [(leftover, vec![learned(1, PORT)]), (controller, Vec::new())]
        {
            let rows = vec![controller, with_vlan(row(PORT, 1), 2)];
            let new = compare(FakeKernel::new(rows), &[]).await.unwrap();
            assert_eq!(new, expected);
        }
    }

    /// The bridge forwards by the key without a VLAN, so a leftover static
    /// row under a VLAN must not bring the host back every minute.
    #[tokio::test]
    async fn interface_address_wins_over_a_leftover_vlan_row() {
        for interface in [OTHER_PORT, BRIDGE] {
            let rows = || vec![with_vlan(row(PORT, 1), 1), permanent(row(interface, 1))];
            let new = compare(FakeKernel::new(rows()), &[]).await.unwrap();
            assert_eq!(new, Vec::new(), "{interface}");
            for held_on in [PORT, OTHER_PORT] {
                let changes = compare(FakeKernel::new(rows()), &[(1, held_on)]).await;
                assert_eq!(changes.unwrap(), vec![aged(1)], "{interface}");
            }
        }
    }

    /// The dump can leave out the row the bridge forwards by and still show
    /// a leftover one. That is no proof of a local host.
    #[tokio::test]
    async fn leftover_row_does_not_replace_an_omitted_forwarding_row() {
        let leftover = || with_vlan(row(PORT, 1), 1);
        for (forwarding, held, expected) in [
            (row(VXLAN, 1), None, None),
            (row(VXLAN, 1), Some(PORT), Some(aged(1))),
            (row(OTHER_PORT, 1), None, Some(learned(1, OTHER_PORT))),
            (row(OTHER_PORT, 1), Some(PORT), Some(learned(1, OTHER_PORT))),
        ] {
            let mut kernel = FakeKernel::new(vec![leftover(), forwarding.clone()]);
            kernel.omitted = vec![(mac(1), forwarding.header.ifindex)];
            let on: Vec<_> = held.map(|port| (1, port)).into_iter().collect();
            let changes = compare(kernel, &on).await.unwrap();
            assert_eq!(changes, Vec::from_iter(expected), "{forwarding:?} {held:?}");
        }
    }

    /// Handle one live event, and return what it left behind.
    async fn after_event(
        shared: &SharedLinkCache,
        row: NeighbourMessage,
    ) -> (SharedHostPlaces, LocalMacObservation) {
        let places = SharedHostPlaces::default();
        let (events, rx) = futures::channel::mpsc::unbounded();
        let event = netlink_packet_core::NetlinkMessage::from(
            netlink_packet_route::RouteNetlinkMessage::NewNeighbour(row),
        );
        events
            .unbounded_send((event, netlink_sys::SocketAddr::new(0, 0)))
            .unwrap();
        drop(events);
        let (tx, mut observations) = mpsc::channel(1);
        super::super::notify_loop(
            rx,
            Arc::clone(shared),
            tx,
            mpsc::channel(1).0,
            Arc::new(|_| {}),
            Arc::default(),
            Arc::clone(&places),
            Arc::default(),
        )
        .await;
        let observation = observations
            .recv()
            .await
            .expect("an observation")
            .observation;
        (places, observation)
    }

    /// A host can be known from an event only, under a VLAN that its port
    /// lost before the first dump, and that dump can leave its row out.
    #[tokio::test]
    async fn host_known_from_an_event_under_a_removed_vlan_is_kept() {
        let host = with_vlan(row(PORT, 1), 5);
        let shared = Arc::new(Mutex::new(Arc::new(cache())));
        let (places, observation) = after_event(&shared, host.clone()).await;
        assert_eq!(observation, learned(1, PORT));

        let mut kernel = FakeKernel::new(vec![host]);
        kernel.omitted = vec![(mac(1), PORT)];
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(kernel, shared, queries, needed, places));
        let held = LocalHosts::from([(vni(), BTreeMap::from([(mac(1), PORT)]))]);
        let changes = request(&reader, instances(), &held).await.unwrap();
        assert_eq!(changes, Vec::new());
    }

    #[tokio::test]
    async fn move_omitted_by_the_dump_is_found_by_its_key() {
        let mut kernel = FakeKernel::new(vec![row(OTHER_PORT, 1)]);
        kernel.omitted = vec![(mac(1), OTHER_PORT)];
        let changes = compare(kernel, &[(1, PORT)]).await.unwrap();
        assert_eq!(changes, vec![learned(1, OTHER_PORT)]);
    }

    /// On a VLAN-unaware bridge a static entry can exist under a VLAN key
    /// only. The event rule ignores a permanent row under that key, so the
    /// comparison is what ends the host.
    #[tokio::test]
    async fn static_vlan_host_on_an_unaware_bridge_follows_its_vlan_key() {
        let mut live = FakeKernel::new(vec![with_vlan(row(PORT, 1), 1)]);
        live.omitted = vec![(mac(1), PORT)];
        assert_eq!(compare(live, &[(1, PORT)]).await.unwrap(), Vec::new());

        let replaced = FakeKernel::new(vec![permanent(with_vlan(row(PORT, 1), 1))]);
        assert_eq!(
            compare(replaced, &[(1, PORT)]).await.unwrap(),
            vec![aged(1)]
        );
    }

    #[tokio::test]
    async fn bridge_state_decides_between_gone_and_unreadable() {
        let mut deleted = FakeKernel::new(Vec::new());
        deleted.bridge = None;
        assert_eq!(compare(deleted, &[(1, PORT)]).await.unwrap(), vec![aged(1)]);

        let mut recreated = FakeKernel::new(Vec::new());
        recreated.bridge = Some(BRIDGE + 1);
        assert!(compare(recreated, &[(1, PORT)]).await.is_err());

        let mut unreadable = cache();
        unreadable.vlan_inventory_error = Some("refused".to_owned());
        let shared = Arc::new(Mutex::new(Arc::new(unreadable)));
        assert!(
            compare_in(shared, FakeKernel::new(Vec::new()), &[(1, PORT)])
                .await
                .is_err()
        );
    }

    /// A remote MAC programmed on a VLAN-unaware bridge has a row per VLAN.
    /// When the host moves here, the kernel moves only the row it forwards
    /// by and leaves the others on the VXLAN port.
    #[tokio::test]
    async fn host_that_moved_here_from_a_remote_vtep_is_learned() {
        let rows = || vec![with_vlan(row(VXLAN, 1), 1), row(PORT, 1)];
        assert_eq!(
            compare(FakeKernel::new(rows()), &[]).await.unwrap(),
            vec![learned(1, PORT)]
        );
        assert_eq!(
            compare(FakeKernel::new(rows()), &[(1, PORT)])
                .await
                .unwrap(),
            Vec::new()
        );
    }

    /// A static row outlives its VLAN on the port. Once a dump has shown it,
    /// later ones may leave it out without ending the host.
    #[tokio::test]
    async fn host_under_a_removed_vlan_is_found_by_that_key() {
        let mut kernel = FakeKernel::new(vec![with_vlan(row(OTHER_PORT, 1), 5)]);
        kernel.omitted_after_first_dump = vec![(mac(1), OTHER_PORT)];
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(cache())));
        tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));
        let on = |port| LocalHosts::from([(vni(), BTreeMap::from([(mac(1), port)]))]);
        for (port, expected) in [
            (PORT, vec![learned(1, OTHER_PORT)]),
            (OTHER_PORT, Vec::new()),
        ] {
            let changes = request(&reader, instances(), &on(port)).await.unwrap();
            assert_eq!(changes, expected);
        }
    }

    /// Every row the dump showed has a key, so a lookup decides even when
    /// the row was deleted right after the dump.
    #[tokio::test]
    async fn row_deleted_after_the_dump_ends_a_held_host() {
        let mut kernel = FakeKernel::new(Vec::new());
        kernel.deleted = vec![with_vlan(row(OTHER_PORT, 1), 5)];
        let changes = compare(kernel, &[(1, PORT)]).await.unwrap();
        assert_eq!(changes, vec![aged(1)]);
    }

    /// With more lookups than fit in one read, each read returns what it
    /// proved, says nothing about the rest, and the next one gets further,
    /// even past hosts that are kept and so need a lookup every time.
    #[tokio::test(start_paused = true)]
    async fn read_out_of_time_returns_what_it_proved_and_the_next_one_continues() {
        let live: Vec<u8> = (1..=6).collect();
        let mut kernel =
            FakeKernel::new(live.iter().map(|&m| with_vlan(row(PORT, m), 1)).collect());
        kernel.omitted = live.iter().map(|&m| (mac(m), PORT)).collect();
        // Two keys per host: ten seconds each, so six hosts per read.
        kernel.lookup_time = Duration::from_secs(5);
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(cache())));
        tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));

        let mut held = LocalHosts::from([(vni(), (1..=15).map(|m| (mac(m), PORT)).collect())]);
        for (left, unfinished) in [(15, true), (9, true), (6, true), (6, false)] {
            for change in request(&reader, instances(), &held).await.unwrap() {
                let LocalMacObservation::Aged { mac: gone, .. } = change else {
                    panic!("unexpected {change:?}");
                };
                assert!(!live.iter().any(|&m| mac(m) == gone), "{gone} is live");
                held.get_mut(&vni()).unwrap().remove(&gone);
            }
            assert_eq!(held[&vni()].len(), left);
            let again = tokio::time::timeout(Duration::ZERO, reader.resync_needed()).await;
            assert_eq!(again.is_ok(), unfinished, "{left} hosts left");
        }
    }

    /// One host can need thousands of lookups. The time also runs out in
    /// the middle of them, and the next read does that host first. A host
    /// that needs more than the whole time still gets its decision.
    #[tokio::test(start_paused = true)]
    async fn host_with_very_many_keys_is_decided_by_the_next_read() {
        // 41 and 82 seconds per host.
        for (lookup_ms, longest) in [(10, 61), (20, 83)] {
            let mut every_vlan = cache();
            let bridge = every_vlan.bridges.get_mut("br100").unwrap();
            let vlan = bridge.port_vlan_inventory[0].vlans[0];
            bridge.port_vlan_inventory[0].vlans = (1..=4094)
                .map(|vid| KernelBridgeVlanInfo { vid, ..vlan })
                .collect();
            let mut kernel = FakeKernel::new(Vec::new());
            kernel.lookup_time = Duration::from_millis(lookup_ms);
            let needed = Arc::new(Notify::new());
            let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
            let shared = Arc::new(Mutex::new(Arc::new(every_vlan)));
            tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));
            let both = (1..=2).map(|m| (mac(m), PORT)).collect();
            let mut held = LocalHosts::from([(vni(), both)]);
            for gone in [1, 2] {
                let start = Instant::now();
                let changes = request(&reader, instances(), &held).await.unwrap();
                assert_eq!(changes, vec![aged(gone)]);
                assert!(start.elapsed() < Duration::from_secs(longest));
                held.get_mut(&vni()).unwrap().remove(&mac(gone));
            }
        }
    }

    /// One MAC can be a host in two VLANs of a VLAN-aware bridge. Each
    /// instance looks up its own VLAN only.
    #[tokio::test]
    async fn same_mac_in_two_vlans_is_decided_per_vlan() {
        let mut aware = cache();
        aware.bridge_port_to_vni.clear();
        aware.bridge_ports_requiring_vlan_attribution.insert(PORT);
        aware.bridge_port_vlan_to_vni = HashMap::from([((PORT, 10), 100), ((PORT, 20), 200)]);
        aware.bridges.get_mut("br100").unwrap().vlan_filtering = true;
        let mut table = EvpnInstanceTable::new();
        let mut held = LocalHosts::new();
        for (vni, vlan) in [(100, 10), (200, 20)] {
            let instance = instance(vni).with_bridge_vlan(Some(BridgeVlan::new(vlan).unwrap()));
            held.insert(instance.id, BTreeMap::from([(mac(1), PORT)]));
            table.insert(instance).unwrap();
        }
        aware.set_host_bindings(&table);
        let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 20)]);
        kernel.omitted = vec![(mac(1), PORT)];
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(aware)));
        tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));
        let changes = request(&reader, Arc::new(table), &held).await.unwrap();
        assert_eq!(changes, vec![aged(1)]);
    }

    /// The port map can name VNIs that are not configured instances.
    #[tokio::test]
    async fn rows_of_an_unconfigured_vni_are_ignored() {
        let mut other = cache();
        other.bridge_port_to_vni.insert(OTHER_PORT, 200);
        let shared = Arc::new(Mutex::new(Arc::new(other)));
        let kernel = FakeKernel::new(vec![row(PORT, 1), row(OTHER_PORT, 2)]);
        let changes = compare_in(shared, kernel, &[]).await.unwrap();
        assert_eq!(changes, vec![learned(1, PORT)]);
    }

    #[tokio::test]
    async fn port_map_change_during_the_read_changes_nothing() {
        let shared: SharedLinkCache = Arc::new(Mutex::new(Arc::new(cache())));
        let mut moved = cache();
        moved.bridge_port_to_vni = HashMap::from([(PORT, 200), (OTHER_PORT, 100)]);
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        kernel.publish = Some((Arc::clone(&shared), moved));
        assert!(compare_in(shared, kernel, &[]).await.is_err());
    }

    /// A dump that fails after an unfinished read must leave the next start
    /// to the originator's ten-second retry.
    #[tokio::test(start_paused = true)]
    async fn failed_read_after_an_unfinished_one_does_not_ask_for_another() {
        let mut kernel = FakeKernel::new(Vec::new());
        kernel.lookup_time = Duration::from_secs(31);
        kernel.dumps_before_failure = Some(1);
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(
            kernel,
            Arc::new(Mutex::new(Arc::new(cache()))),
            queries,
            needed,
            Arc::default(),
        ));
        let held = LocalHosts::from([(vni(), (1..=3).map(|m| (mac(m), PORT)).collect())]);
        for finished in [true, false, false] {
            let result = request(&reader, instances(), &held).await;
            assert_eq!(result.is_ok(), finished);
            let again = tokio::time::timeout(Duration::ZERO, reader.resync_needed()).await;
            assert_eq!(again.is_ok(), finished);
        }
    }

    /// Startup discovers pre-learned IPv4 + IPv6 bindings, places up to 16
    /// `IpAdded` ahead of `Learned` (overflow after), and ignores invalid /
    /// `ExtLearned` / link-local / unheld `DELAY`/`PROBE` rows.
    #[tokio::test]
    async fn prelearned_ips_are_ordered_around_learned_and_filtered() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 1), row(PORT, 2)]);
        // Host 1 has 18 IPs (16 pre-learned + 2 overflow) plus filtered noise.
        for i in 1..=18u8 {
            kernel.ip_rows.push(ip_live(BRIDGE, v4(i), 1));
        }
        kernel.ip_rows.push(ip_live(BRIDGE, v6(1), 2));
        // Filtered rows that must never be originated:
        kernel.ip_rows.push(ip_row_msg(
            BRIDGE,
            v4(50),
            Some(mac(2)),
            NeighbourState::Delay,
            NeighbourFlags::empty(),
        ));
        kernel.ip_rows.push(ip_row_msg(
            BRIDGE,
            v4(51),
            Some(mac(2)),
            NeighbourState::Probe,
            NeighbourFlags::empty(),
        ));
        kernel.ip_rows.push(ip_row_msg(
            BRIDGE,
            v4(52),
            Some(mac(2)),
            NeighbourState::Failed,
            NeighbourFlags::empty(),
        ));
        kernel.ip_rows.push(ip_row_msg(
            BRIDGE,
            v4(53),
            Some(mac(2)),
            NeighbourState::Reachable,
            NeighbourFlags::ExtLearned,
        ));
        kernel
            .ip_rows
            .push(ip_live(BRIDGE, "fe80::1".parse().unwrap(), 2));
        // IP for an unknown MAC is not emitted.
        kernel.ip_rows.push(ip_live(BRIDGE, v4(54), 9));

        let changes = compare_ips(kernel, &[], &[]).await.unwrap();
        let mut expected = Vec::new();
        for i in 1..=16u8 {
            expected.push(ip_added(1, v4(i)));
        }
        expected.push(learned(1, PORT));
        expected.push(ip_added(1, v4(17)));
        expected.push(ip_added(1, v4(18)));
        expected.push(ip_added(2, v6(1)));
        expected.push(learned(2, PORT));
        assert_eq!(changes, expected);
    }

    /// VLAN-aware bridges read IP neighbors from the validated VLAN upper
    /// device and ignore neighbors on the bridge itself.
    #[tokio::test]
    async fn vlan_aware_ip_comparison_uses_vlan_upper_only() {
        let mut aware = cache();
        aware.bridge_port_to_vni.clear();
        aware.bridge_ports_requiring_vlan_attribution.insert(PORT);
        aware.bridge_port_vlan_to_vni.insert((PORT, 10), 100);
        aware.ip_neighbour_vlan_upper_to_vni.insert(VLAN_UPPER, 100);
        aware.bridges.get_mut("br100").unwrap().vlan_filtering = true;
        let mut table = EvpnInstanceTable::new();
        table
            .insert(instance(100).with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())))
            .unwrap();

        aware.set_host_bindings(&table);
        let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 10)]);
        kernel.ip_rows = vec![
            ip_live(VLAN_UPPER, v4(10), 1),
            ip_live(BRIDGE, v4(99), 1), // must be ignored on vlan_filtering bridge
        ];
        let changes = compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(aware))),
            Arc::new(table),
            kernel,
            &[(1, PORT)],
            &[(1, v4(11))], // absent on VLAN_UPPER -> removed via lookup
        )
        .await
        .unwrap();
        assert_eq!(changes, vec![ip_removed(1, v4(11)), ip_added(1, v4(10))]);
    }

    /// Dump omission, `DELAY`, and `PROBE` all keep a held IP; only `ENOENT`
    /// or `FAILED` on single-entry lookup withdraws it.
    #[tokio::test]
    async fn omitted_and_revalidating_ips_are_kept_while_absent_and_failed_withdraw() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        kernel.ip_rows = vec![
            ip_live(BRIDGE, v4(1), 1),
            ip_row_msg(
                BRIDGE,
                v4(2),
                Some(mac(1)),
                NeighbourState::Delay,
                NeighbourFlags::empty(),
            ),
            ip_row_msg(
                BRIDGE,
                v4(3),
                Some(mac(1)),
                NeighbourState::Probe,
                NeighbourFlags::empty(),
            ),
            ip_row_msg(
                BRIDGE,
                v4(4),
                None,
                NeighbourState::Failed,
                NeighbourFlags::empty(),
            ),
        ];
        // Omit v4(1) and v4(3) from dump so both are confirmed via lookup.
        kernel.omitted_ips = vec![v4(1), v4(3)];
        let changes = compare_ips(
            kernel,
            &[(1, PORT)],
            &[
                (1, v4(1)),
                (1, v4(2)),
                (1, v4(3)),
                (1, v4(4)),
                (1, v4(5)), // ENOENT
            ],
        )
        .await
        .unwrap();
        assert_eq!(changes, vec![ip_removed(1, v4(4)), ip_removed(1, v4(5))]);
    }

    /// A dump showing an IP on a different MAC never withdraws on its own:
    /// single-entry lookup decides whether the IP moved or stayed.
    #[tokio::test]
    async fn moved_ip_requires_lookup_confirmation_before_withdrawing_old_mac() {
        // Case A: dump shows mac(2), but lookup still shows mac(1) -> keep mac(1).
        let mut kept = FakeKernel::new(vec![row(PORT, 1), row(PORT, 2)]);
        kept.ip_rows = vec![ip_live(BRIDGE, v4(10), 2)];
        kept.ip_lookup_rows = Some(vec![ip_live(BRIDGE, v4(10), 1)]);
        let changes = compare_ips(kept, &[(1, PORT), (2, PORT)], &[(1, v4(10))])
            .await
            .unwrap();
        assert!(
            changes.is_empty(),
            "stale dump must not withdraw: {changes:?}"
        );

        // Case B: dump and lookup both show mac(2) -> IpRemoved(1) before IpAdded(2).
        let mut moved = FakeKernel::new(vec![row(PORT, 1), row(PORT, 2)]);
        moved.ip_rows = vec![ip_live(BRIDGE, v4(10), 2)];
        let changes = compare_ips(moved, &[(1, PORT), (2, PORT)], &[(1, v4(10))])
            .await
            .unwrap();
        assert_eq!(changes, vec![ip_removed(1, v4(10)), ip_added(2, v4(10))]);
    }

    /// A generic IP lookup error aborts the read without changes; `EOPNOTSUPP`
    /// (kernels < 5.0) keeps unseen held IPs and still returns discovered ones.
    #[tokio::test]
    async fn ip_lookup_error_fails_while_eopnotsupp_keeps_held_ips() {
        let mut err_kernel = FakeKernel::new(vec![row(PORT, 1)]);
        err_kernel.ip_lookup_error = Some(libc::EIO);
        assert!(
            compare_ips(err_kernel, &[(1, PORT)], &[(1, v4(1))])
                .await
                .is_err()
        );

        let mut old_kernel = FakeKernel::new(vec![row(PORT, 1)]);
        old_kernel.ip_rows = vec![ip_live(BRIDGE, v4(2), 1)];
        old_kernel.ip_lookup_error = Some(libc::EOPNOTSUPP);
        let changes = compare_ips(old_kernel, &[(1, PORT)], &[(1, v4(1))])
            .await
            .unwrap();
        assert_eq!(
            changes,
            vec![ip_added(1, v4(2))],
            "EOPNOTSUPP must keep unseen held IPs and still report new ones"
        );
    }

    /// An aged MAC skips IP lookups and frees its IP for a live MAC in the
    /// same read (`Aged` before `IpAdded`).
    #[tokio::test]
    async fn aged_mac_skips_ip_lookup_and_hands_off_ip() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 2)]);
        kernel.ip_rows = vec![ip_live(BRIDGE, v4(10), 2)];
        let lookups = Arc::clone(&kernel.ip_lookups);
        let changes = compare_ips(kernel, &[(1, PORT), (2, PORT)], &[(1, v4(10))])
            .await
            .unwrap();
        assert_eq!(changes, vec![aged(1), ip_added(2, v4(10))]);
        assert_eq!(lookups.load(Ordering::Relaxed), 0);
    }

    /// When IP lookups outrun the 60s deadline, the reader returns proved
    /// changes, keeps unchecked IPs, and resumes on the next pass.
    #[tokio::test(start_paused = true)]
    async fn incomplete_ip_read_keeps_unchecked_ips_and_resumes() {
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        // 1..=6 are live (omitted from dump), 7..=15 are gone.
        let live: Vec<u8> = (1..=6).collect();
        kernel.ip_rows = live.iter().map(|&i| ip_live(BRIDGE, v4(i), 1)).collect();
        kernel.omitted_ips = live.iter().map(|&i| v4(i)).collect();
        // 10s per IP lookup -> 6 lookups per 60s read.
        kernel.ip_lookup_time = Duration::from_secs(10);

        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(
            kernel,
            Arc::new(Mutex::new(Arc::new(cache()))),
            queries,
            needed,
            Arc::default(),
        ));
        let held = LocalHosts::from([(vni(), BTreeMap::from([(mac(1), PORT)]))]);
        let mut held_ips = LocalHostIps::from([(
            vni(),
            BTreeMap::from([(mac(1), (1..=15).map(v4).collect())]),
        )]);
        for (left, unfinished) in [(15, true), (9, true), (6, true), (6, false)] {
            for change in request_with_ips(&reader, instances(), &held, &held_ips)
                .await
                .unwrap()
            {
                let LocalMacObservation::IpRemoved { ip, .. } = change else {
                    panic!("unexpected {change:?}");
                };
                assert!(!live.iter().any(|&i| v4(i) == ip), "{ip} is live");
                held_ips
                    .get_mut(&vni())
                    .unwrap()
                    .get_mut(&mac(1))
                    .unwrap()
                    .remove(&ip);
            }
            assert_eq!(held_ips[&vni()][&mac(1)].len(), left);
            let again = tokio::time::timeout(Duration::ZERO, reader.resync_needed()).await;
            assert_eq!(again.is_ok(), unfinished, "{left} IPs left");
        }
    }

    #[tokio::test]
    async fn vlan_upper_map_change_during_read_changes_nothing() {
        let shared: SharedLinkCache = Arc::new(Mutex::new(Arc::new(cache())));
        let mut moved = cache();
        moved.ip_neighbour_vlan_upper_to_vni.insert(VLAN_UPPER, 100);
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        kernel.publish = Some((Arc::clone(&shared), moved));
        assert!(compare_in(shared, kernel, &[]).await.is_err());
    }

    /// Scale check: 10,000 hosts with 2 IPs each (20,000 IPs). Startup emits
    /// 30,000 observations (2 `IpAdded` before each `Learned`), and steady-state
    /// second read emits 0 observations with 0 single-entry IP lookups.
    #[tokio::test]
    async fn ten_thousand_hosts_with_two_ips_each() {
        const HOSTS: u32 = 10_000;
        let mut rows = Vec::with_capacity(HOSTS as usize);
        let mut ip_rows = Vec::with_capacity((HOSTS * 2) as usize);
        let mut steady_macs = BTreeMap::new();
        let mut steady_ips = BTreeMap::new();
        for i in 0..HOSTS {
            let b = i.to_be_bytes();
            let host_mac = MacAddress::new([2, 0, b[0], b[1], b[2], b[3]]);
            let mut fdb = neigh_msg(
                AddressFamily::Bridge,
                PORT,
                NeighbourFlags::Controller,
                Some(host_mac.octets().to_vec()),
            );
            fdb.header.state = NeighbourState::Reachable;
            rows.push(fdb);
            let ip4 = IpAddr::V4(Ipv4Addr::new(10, b[1], b[2], b[3]));
            let ip6 = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([b[0], b[1]]),
                u16::from_be_bytes([b[2], b[3]]),
            ));
            ip_rows.push(ip_row_msg(
                BRIDGE,
                ip4,
                Some(host_mac),
                NeighbourState::Reachable,
                NeighbourFlags::empty(),
            ));
            ip_rows.push(ip_row_msg(
                BRIDGE,
                ip6,
                Some(host_mac),
                NeighbourState::Reachable,
                NeighbourFlags::empty(),
            ));
            steady_macs.insert(host_mac, PORT);
            steady_ips.insert(host_mac, BTreeSet::from([ip4, ip6]));
        }
        let mut kernel = FakeKernel::new(rows);
        kernel.ip_rows = ip_rows;
        let ip_lookups = Arc::clone(&kernel.ip_lookups);
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(
            kernel,
            Arc::new(Mutex::new(Arc::new(cache()))),
            queries,
            needed,
            Arc::default(),
        ));

        let t0 = std::time::Instant::now();
        let startup = request_with_ips(
            &reader,
            instances(),
            &LocalHosts::new(),
            &LocalHostIps::new(),
        )
        .await
        .unwrap();
        let startup_elapsed = t0.elapsed();
        assert_eq!(startup.len(), (HOSTS * 3) as usize);
        // Spot-check ordering: each triple is [IpAdded, IpAdded, Learned] for the same MAC.
        for chunk in startup.as_chunks::<3>().0 {
            match (&chunk[0], &chunk[1], &chunk[2]) {
                (
                    LocalMacObservation::IpAdded { mac: m0, .. },
                    LocalMacObservation::IpAdded { mac: m1, .. },
                    LocalMacObservation::Learned { mac: m2, .. },
                ) => assert_eq!((m0, m1), (m2, m2)),
                other => panic!("expected [IpAdded, IpAdded, Learned], got {other:?}"),
            }
        }

        let t1 = std::time::Instant::now();
        let steady = request_with_ips(
            &reader,
            instances(),
            &LocalHosts::from([(vni(), steady_macs)]),
            &LocalHostIps::from([(vni(), steady_ips)]),
        )
        .await
        .unwrap();
        let steady_elapsed = t1.elapsed();
        assert_eq!(steady, Vec::new());
        assert_eq!(ip_lookups.load(Ordering::Relaxed), 0);
        eprintln!(
            "10k hosts x 2 IPs reader: startup={startup_elapsed:?} ({} msgs), steady={steady_elapsed:?} (0 msgs, 0 lookups)",
            startup.len()
        );
    }

    fn vlan_aware_cache_and_table(upper: bool) -> (LinkCache, Arc<EvpnInstanceTable>) {
        let mut aware = cache();
        aware.bridge_port_to_vni.clear();
        aware.bridge_ports_requiring_vlan_attribution.insert(PORT);
        aware.bridge_port_vlan_to_vni.insert((PORT, 10), 100);
        if upper {
            aware.ip_neighbour_vlan_upper_to_vni.insert(VLAN_UPPER, 100);
            aware
                .vlan_upper_links
                .insert((BRIDGE, 10), Some(VLAN_UPPER));
        }
        aware.bridges.get_mut("br100").unwrap().vlan_filtering = true;
        let mut table = EvpnInstanceTable::new();
        table
            .insert(instance(100).with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())))
            .unwrap();
        aware.set_host_bindings(&table);
        (aware, Arc::new(table))
    }

    /// Removing a VLAN upper ends its held IPs (the remembered ifindex returns
    /// `ENODEV`), while duplicate uppers still fail closed.
    #[tokio::test]
    async fn removed_vlan_upper_ends_its_held_ips_and_duplicate_upper_fails_closed() {
        // Case 1: read 1 sees the upper (remembering its ifindex); read 2 sees
        // the upper gone from the inventory and the kernel answers ENODEV.
        let (aware_with_upper, table) = vlan_aware_cache_and_table(true);
        let (aware_without_upper, _) = vlan_aware_cache_and_table(false);
        let shared = Arc::new(Mutex::new(Arc::new(aware_with_upper)));
        let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 10)]);
        kernel.ip_rows = vec![ip_live(VLAN_UPPER, v4(1), 1)];
        // Read 1 finds v4(1) in the dump (0 lookups) and remembers VLAN_UPPER;
        // Read 2 drops VLAN_UPPER from LinkCache and hits ENODEV on lookup.
        kernel.ip_lookup_error = Some(libc::ENODEV);
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let ip_lookups = Arc::clone(&kernel.ip_lookups);
        tokio::spawn(serve(
            kernel,
            Arc::clone(&shared),
            queries,
            needed,
            Arc::default(),
        ));
        let held_macs = LocalHosts::from([(vni(), BTreeMap::from([(mac(1), PORT)]))]);
        let held_ips =
            LocalHostIps::from([(vni(), BTreeMap::from([(mac(1), BTreeSet::from([v4(1)]))]))]);
        assert_eq!(
            request_with_ips(&reader, Arc::clone(&table), &held_macs, &held_ips)
                .await
                .unwrap(),
            Vec::new()
        );
        assert_eq!(ip_lookups.load(Ordering::Relaxed), 0);
        *shared.lock().await = Arc::new(aware_without_upper);
        let changes = request_with_ips(&reader, Arc::clone(&table), &held_macs, &held_ips)
            .await
            .unwrap();
        assert_eq!(ip_lookups.load(Ordering::Relaxed), 1);
        assert_eq!(changes, vec![ip_removed(1, v4(1))]);

        // Case 2: duplicate VLAN uppers (ambiguous) must keep held IPs.
        let (mut dup_aware, table) = vlan_aware_cache_and_table(false);
        dup_aware.vlan_upper_links.insert((BRIDGE, 10), None);
        let kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 10)]);
        let changes = compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(dup_aware))),
            table,
            kernel,
            &[(1, PORT)],
            &[(1, v4(1))],
        )
        .await
        .unwrap();
        assert_eq!(changes, Vec::new());
    }

    /// An interrupted link dump can leave a live VLAN interface out. The IP is
    /// known from an event only, so no read has seen its device before.
    #[tokio::test]
    async fn vlan_upper_missing_from_the_inventory_is_asked_for_its_ips() {
        let ip = ip_live(VLAN_UPPER, v4(1), 1);
        let gone = || vec![ip_removed(1, v4(1))];
        let answer = |state, flags| ip_row_msg(VLAN_UPPER, v4(1), Some(mac(2)), state, flags);
        let none = NeighbourFlags::empty();
        for (rows, error, changes) in [
            (vec![ip.clone()], None, vec![]),
            (vec![], None, gone()),
            (vec![], Some(libc::ENODEV), gone()),
            (vec![answer(NeighbourState::Failed, none)], None, gone()),
            (vec![answer(NeighbourState::Delay, none)], None, gone()),
            // Only a listed device can give another host a new IP.
            (vec![ip_live(VLAN_UPPER, v4(1), 2)], None, gone()),
            (
                vec![answer(
                    NeighbourState::Reachable,
                    NeighbourFlags::ExtLearned,
                )],
                None,
                vec![],
            ),
        ] {
            let (listed, table) = vlan_aware_cache_and_table(true);
            let shared = Arc::new(Mutex::new(Arc::new(listed)));
            let (places, observation) = after_event(&shared, ip.clone()).await;
            assert_eq!(observation, ip_added(1, v4(1)));
            *shared.lock().await = Arc::new(vlan_aware_cache_and_table(false).0);

            let mut kernel =
                FakeKernel::new([1, 2].map(|last| with_vlan(row(PORT, last), 10)).to_vec());
            let kernel_rows = rows.clone();
            kernel.ip_rows = rows;
            kernel.ip_lookup_error = error;
            let needed = Arc::new(Notify::new());
            let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
            tokio::spawn(serve(kernel, shared, queries, needed, places));
            let macs = BTreeMap::from([(mac(1), PORT), (mac(2), PORT)]);
            let macs = LocalHosts::from([(vni(), macs)]);
            let ips = BTreeMap::from([(mac(1), BTreeSet::from([v4(1)]))]);
            let ips = LocalHostIps::from([(vni(), ips)]);
            let found = request_with_ips(&reader, table, &macs, &ips).await;
            assert_eq!(found.unwrap(), changes, "{error:?} {kernel_rows:?}");
        }
    }

    /// A reload gives VLAN 10 to VNI 200, and VNI 100 has no VLAN interface
    /// now. Entries on the old one belong to VNI 200, whichever MAC they name.
    #[tokio::test]
    async fn ips_on_a_device_of_another_vni_end() {
        for host in [1, 2] {
            let (first, _) = vlan_aware_cache_and_table(true);
            let shared = Arc::new(Mutex::new(Arc::new(first)));
            let (places, _) = after_event(&shared, ip_live(VLAN_UPPER, v4(1), 1)).await;
            let (mut second, _) = vlan_aware_cache_and_table(true);
            second.bridge_port_vlan_to_vni = HashMap::from([((PORT, 10), 200), ((PORT, 20), 100)]);
            second.ip_neighbour_vlan_upper_to_vni = HashMap::from([(VLAN_UPPER, 200)]);
            let mut table = EvpnInstanceTable::new();
            for (vni, vlan) in [(100, 20), (200, 10)] {
                let vlan = BridgeVlan::new(vlan).unwrap();
                table
                    .insert(instance(vni).with_bridge_vlan(Some(vlan)))
                    .unwrap();
            }

            second.set_host_bindings(&table);
            *shared.lock().await = Arc::new(second);
            let hosts = [1, 2].map(|last| with_vlan(row(PORT, last), 20));
            let mut kernel = FakeKernel::new(hosts.to_vec());
            kernel.ip_rows = vec![ip_live(VLAN_UPPER, v4(1), host)];
            let needed = Arc::new(Notify::new());
            let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
            tokio::spawn(serve(kernel, shared, queries, needed, places));
            let macs = BTreeMap::from([(mac(1), PORT), (mac(2), PORT)]);
            let macs = LocalHosts::from([(vni(), macs)]);
            let ips = BTreeMap::from([(mac(1), BTreeSet::from([v4(1)]))]);
            let ips = LocalHostIps::from([(vni(), ips)]);
            let found = request_with_ips(&reader, Arc::new(table), &macs, &ips).await;
            assert_eq!(found.unwrap(), vec![ip_removed(1, v4(1))], "{host}");
        }
    }

    /// While the link inventory still lists a removed VLAN upper, the kernel
    /// answers `RTM_GETNEIGH` with `ENODEV`. That must withdraw the held IP
    /// without failing the read or blocking MAC differences.
    #[tokio::test]
    async fn enodev_ip_lookup_removes_ip_without_blocking_mac_differences() {
        let (aware, table) = vlan_aware_cache_and_table(true);
        let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 10)]);
        kernel.ip_lookup_error = Some(libc::ENODEV);
        let changes = compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(aware))),
            table,
            kernel,
            &[(1, PORT), (2, PORT)],
            &[(1, v4(1))],
        )
        .await
        .unwrap();
        assert_eq!(changes, vec![aged(2), ip_removed(1, v4(1))]);
    }

    /// When two non-filtering bridges both carry a VXLAN device with the same
    /// VNI, the IP lookup must use the instance's configured bridge rather
    /// than whichever bridge appears first in the map.
    #[tokio::test]
    async fn ip_lookup_uses_configured_bridge_when_two_bridges_share_vni() {
        let mut two = cache();
        let mut other = two.bridges["br100"].clone();
        other.ifindex = BRIDGE + 1;
        two.bridges.insert("br-a".to_owned(), other);
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        kernel.ip_rows = vec![ip_live(BRIDGE, v4(1), 1)];
        kernel.omitted_ips = vec![v4(1)];
        let changes = compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(two))),
            instances(),
            kernel,
            &[(1, PORT)],
            &[(1, v4(1))],
        )
        .await
        .unwrap();
        assert_eq!(changes, Vec::new());
    }

    /// A reload moves VNI 100 to a VLAN or bridge without a VLAN interface.
    /// No VNI uses the old place now, and its device stays.
    #[tokio::test]
    async fn ips_on_the_device_of_the_previous_place_end() {
        const BRIDGE_200: u32 = 200;
        // Device, its listed VLAN and bridge, the configured VLAN and bridge.
        for (device, vlan, lower, new_vlan, new_bridge, ends) in [
            (VLAN_UPPER, Some(10), Some(BRIDGE), Some(20), "br100", true),
            (VLAN_UPPER, Some(10), Some(BRIDGE), Some(10), "br200", true),
            (BRIDGE, Some(10), Some(BRIDGE), Some(20), "br100", true),
            (BRIDGE, Some(10), Some(BRIDGE), None, "br200", true),
            // The old place, or one that is not known, proves nothing.
            (VLAN_UPPER, Some(10), Some(BRIDGE), Some(10), "br100", false),
            (BRIDGE, Some(10), Some(BRIDGE), None, "br100", false),
            (VLAN_UPPER, None, Some(BRIDGE), Some(20), "br100", false),
            (VLAN_UPPER, Some(10), None, Some(10), "br200", false),
            (VLAN_UPPER, Some(10), Some(BRIDGE), Some(10), "none", false),
        ] {
            let first = if device == BRIDGE {
                cache()
            } else {
                vlan_aware_cache_and_table(true).0
            };
            let shared = Arc::new(Mutex::new(Arc::new(first)));
            let (places, observation) = after_event(&shared, ip_live(device, v4(1), 1)).await;
            assert_eq!(observation, ip_added(1, v4(1)));

            let mac_vlan = new_vlan.unwrap_or(1);
            let (mut second, _) = vlan_aware_cache_and_table(false);
            second.bridge_port_vlan_to_vni = HashMap::from([((PORT, mac_vlan), 100)]);
            let mut other = second.bridges["br100"].clone();
            other.ifindex = BRIDGE_200;
            second.bridges.insert("br200".to_owned(), other);
            second.vlan_upper_link_infos.insert(
                "br100.10".to_owned(),
                crate::snapshot::KernelVlanUpperLinkInfo {
                    ifindex: VLAN_UPPER,
                    name: "br100.10".to_owned(),
                    altnames: vec![],
                    up: true,
                    bridge: None,
                    lower_ifindex: lower,
                    vlan,
                },
            );
            let mut moved = instance(100)
                .with_bridge_vlan(new_vlan.map(|vlan| BridgeVlan::new(vlan.into()).unwrap()));
            moved.bridge = Some(new_bridge.to_owned());
            let mut table = EvpnInstanceTable::new();
            table.insert(moved).unwrap();

            second.set_host_bindings(&table);
            *shared.lock().await = Arc::new(second);
            // The host uses the same MAC in both places.
            let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), mac_vlan)]);
            kernel.ip_rows = vec![ip_live(device, v4(1), 1)];
            let needed = Arc::new(Notify::new());
            let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
            tokio::spawn(serve(kernel, shared, queries, needed, places));
            let macs = LocalHosts::from([(vni(), BTreeMap::from([(mac(1), PORT)]))]);
            let ips = BTreeMap::from([(mac(1), BTreeSet::from([v4(1)]))]);
            let ips = LocalHostIps::from([(vni(), ips)]);
            let found = request_with_ips(&reader, Arc::new(table), &macs, &ips).await;
            let expected = if ends {
                vec![ip_removed(1, v4(1))]
            } else {
                vec![]
            };
            let case = (device, vlan, lower, new_vlan, new_bridge);
            assert_eq!(found.unwrap(), expected, "{case:?}");
        }
    }

    /// Two bridges without VLAN filtering can carry the same VNI, for example
    /// on two UDP ports. Only the configured one holds the IPs of the VNI.
    #[tokio::test]
    async fn ips_on_another_bridge_with_the_same_vni_do_not_count() {
        const FOREIGN: u32 = BRIDGE + 1;
        let aware = || instance(100).with_bridge_vlan(Some(BridgeVlan::new(10).unwrap()));
        let any_bridge = || {
            let mut instance = instance(100);
            instance.bridge = None;
            instance
        };
        for (instance, counts) in [
            (instance(100), false),
            (aware(), false),
            // Without a configured bridge, the one with the VNI counts.
            (any_bridge(), true),
        ] {
            let mut two = cache();
            let mut other = two.bridges["br100"].clone();
            other.ifindex = FOREIGN;
            two.bridges.insert("br-a".to_owned(), other);
            let vlan = instance.bridge_vlan.is_some();
            two.bridges.get_mut("br100").unwrap().vlan_filtering = vlan;
            if instance.bridge.is_none() {
                two.bridges.remove("br100");
            }
            let mut table = EvpnInstanceTable::new();
            table.insert(instance.clone()).unwrap();
            two.configured_bridges.clear();
            let mut two_before = two.clone();
            two.bind_local_mac_vlan_attribution(&table);
            assert_eq!(two.attributes_hosts_like(&two_before), counts);
            // A new inventory keeps the configured bridges.
            two_before.inherit_local_mac_vlan_attribution_from(&two);
            two = two_before;
            if vlan {
                // Its IPs are on a VLAN interface, so the bridge itself never
                // counts, also while its VLAN filtering is off.
                let mut unfiltered = two.clone();
                unfiltered.bridges.get_mut("br100").unwrap().vlan_filtering = false;
                assert_eq!(unfiltered.ip_neighbour_vni(BRIDGE), None);
                two.bridge_ports_requiring_vlan_attribution.insert(PORT);
                two.bridge_port_vlan_to_vni.insert((PORT, 10), 100);
                two.ip_neighbour_vlan_upper_to_vni.insert(VLAN_UPPER, 100);
            }

            let event = notify::classify_neigh(
                notify::NeighEventKind::New,
                &ip_live(FOREIGN, v4(1), 1),
                &two,
            );
            assert_eq!(event.is_some(), counts, "{instance:?}");

            let host = if vlan {
                with_vlan(row(PORT, 1), 10)
            } else {
                row(PORT, 1)
            };
            let mut kernel = FakeKernel::new(vec![host]);
            kernel.ip_rows = vec![
                ip_live(FOREIGN, v4(1), 1),
                ip_row_msg(
                    FOREIGN,
                    v4(2),
                    Some(mac(1)),
                    NeighbourState::Delay,
                    NeighbourFlags::empty(),
                ),
                ip_live(FOREIGN, v4(3), 1),
            ];
            let changes = compare_with_ips_in(
                Arc::new(Mutex::new(Arc::new(two))),
                Arc::new(table),
                kernel,
                &[(1, PORT)],
                &[(1, v4(1)), (1, v4(2))],
            )
            .await
            .unwrap();
            let expected = if counts {
                vec![ip_added(1, v4(3))]
            } else {
                vec![ip_removed(1, v4(1)), ip_removed(1, v4(2))]
            };
            assert_eq!(changes, expected, "{instance:?}");
        }
    }

    fn vlan_cache() -> LinkCache {
        let mut cache = cache();
        let bridge = cache.bridges.get_mut("br100").unwrap();
        bridge.vlan_filtering = true;
        bridge.vlans = [10u16, 30]
            .map(|vid| KernelBridgeVlanInfo {
                vid,
                flags: KernelBridgeVlanFlags::default(),
            })
            .to_vec();
        bridge.vxlan_ports = bridge.vxlan.iter().cloned().collect();
        bridge.port_vlan_inventory = [PORT, OTHER_PORT]
            .map(|ifindex| KernelBridgePortVlanInfo {
                ifindex,
                name: None,
                is_vxlan: false,
                vlans: [10u16, 30]
                    .map(|vid| KernelBridgeVlanInfo {
                        vid,
                        flags: KernelBridgeVlanFlags::default(),
                    })
                    .to_vec(),
                vlan_tunnels: Vec::new(),
            })
            .to_vec();
        bridge.port_vlan_inventory.push(KernelBridgePortVlanInfo {
            ifindex: VXLAN,
            name: None,
            is_vxlan: true,
            vlans: [10u16, 30]
                .map(|vid| KernelBridgeVlanInfo {
                    vid,
                    flags: KernelBridgeVlanFlags::default(),
                })
                .to_vec(),
            vlan_tunnels: Vec::new(),
        });
        cache
    }

    #[tokio::test]
    async fn changing_bridge_vlan_withdraws_hosts_only_on_the_old_vlan() {
        let unbound = vlan_cache();
        let hosts = [
            with_vlan(row(PORT, 1), 10),
            with_vlan(row(PORT, 2), 30),
            with_vlan(row(PORT, 3), 10),
            with_vlan(row(PORT, 3), 30),
        ];
        let kernel = FakeKernel::new(hosts.to_vec());
        let shared = Arc::new(Mutex::new(Arc::new(unbound.clone())));
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(
            kernel,
            Arc::clone(&shared),
            queries,
            Arc::clone(&needed),
            Arc::default(),
        ));
        let mut held = LocalHosts::new();

        let mut table10 = EvpnInstanceTable::new();
        table10
            .insert(instance(100).with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())))
            .unwrap();
        let mut cache10 = unbound.clone();
        cache10.bind_local_mac_vlan_attribution(&table10);
        super::super::publish_link_cache(&mut *shared.lock().await, Arc::new(cache10), &needed);
        tokio::time::timeout(Duration::ZERO, reader.resync_needed())
            .await
            .expect("the first publish asks for a comparison");
        let changes = reader
            .request(Arc::new(table10.clone()), held.clone(), LocalHostIps::new())
            .expect("reader idle")
            .await
            .expect("read")
            .expect("comparison");
        assert_eq!(changes, vec![learned(1, PORT), learned(3, PORT)]);
        held.insert(vni(), BTreeMap::from([(mac(1), PORT), (mac(3), PORT)]));

        let mut table30 = EvpnInstanceTable::new();
        table30
            .insert(instance(100).with_bridge_vlan(Some(BridgeVlan::new(30).unwrap())))
            .unwrap();
        // A replacement can request a comparison before the new probe publishes.
        let stale = reader
            .request(
                Arc::new(table30.clone()),
                LocalHosts::new(),
                LocalHostIps::new(),
            )
            .expect("reader idle")
            .await
            .expect("read");
        assert!(
            matches!(stale, Err(DataplaneError::HostBindingPending)),
            "unexpected VLAN comparison: {stale:?}"
        );
        let mut cache30 = unbound.clone();
        cache30.bind_local_mac_vlan_attribution(&table30);
        super::super::publish_link_cache(&mut *shared.lock().await, Arc::new(cache30), &needed);
        tokio::time::timeout(Duration::from_secs(1), reader.resync_needed())
            .await
            .expect("the VLAN 30 publish asks for a new comparison");
        let changes = reader
            .request(Arc::new(table30), held, LocalHostIps::new())
            .expect("reader idle")
            .await
            .expect("read")
            .expect("comparison");
        assert_eq!(
            changes,
            vec![aged(1), learned(2, PORT)],
            "host only on the old VLAN is withdrawn; host3 stays"
        );
    }

    #[test]
    fn bridge_vlan_add_and_remove_change_mac_attribution() {
        let mut cache = vlan_cache();
        let mut none = EvpnInstanceTable::new();
        none.insert(instance(100)).unwrap();
        cache.bind_local_mac_vlan_attribution(&none);
        assert!(
            !cache
                .bridge_ports_requiring_vlan_attribution
                .contains(&PORT)
        );
        assert_eq!(cache.bridge_port_to_vni.get(&PORT), Some(&100));

        let mut vlan10 = EvpnInstanceTable::new();
        vlan10
            .insert(instance(100).with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())))
            .unwrap();
        cache.bind_local_mac_vlan_attribution(&vlan10);
        assert!(
            cache
                .bridge_ports_requiring_vlan_attribution
                .contains(&PORT)
        );
        assert_eq!(cache.bridge_port_vlan_to_vni.get(&(PORT, 10)), Some(&100));
        assert_eq!(cache.bridge_port_vlan_to_vni.get(&(PORT, 30)), None);

        cache.bind_local_mac_vlan_attribution(&none);
        assert!(
            !cache
                .bridge_ports_requiring_vlan_attribution
                .contains(&PORT)
        );
        assert_eq!(cache.bridge_port_vlan_to_vni.get(&(PORT, 10)), None);
        assert_eq!(cache.bridge_port_to_vni.get(&PORT), Some(&100));
    }

    /// Two bridges carry the VNI, and host 3 is on both. The first config and
    /// each reload move the held hosts to the bridge they name.
    #[tokio::test]
    async fn hosts_follow_the_configured_bridge_across_reloads() {
        let mut unbound = cache();
        unbound.configured_bridges.clear();
        let mut foreign = unbound.bridges["br100"].clone();
        foreign.ifindex = BRIDGE + 1;
        foreign.ce_port_ifindexes = vec![FOREIGN_PORT];
        unbound.bridges.insert("br-a".to_owned(), foreign);
        unbound.bridge_port_to_vni.insert(FOREIGN_PORT, 100);

        let hosts = [(PORT, 1), (FOREIGN_PORT, 2), (PORT, 3), (FOREIGN_PORT, 3)];
        let kernel = FakeKernel::new(hosts.map(|(port, last)| row(port, last)).to_vec());
        let shared = Arc::new(Mutex::new(Arc::new(unbound.clone())));
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(
            kernel,
            Arc::clone(&shared),
            queries,
            Arc::clone(&needed),
            Arc::default(),
        ));

        // Only a query without a bridge selector may use the unbound inventory.
        let mut held = LocalHosts::new();
        assert!(request(&reader, instances(), &held).await.is_err());
        let mut any_bridge = instance(100);
        any_bridge.bridge = None;
        let mut any = EvpnInstanceTable::new();
        any.insert(any_bridge).unwrap();
        let changes = request(&reader, Arc::new(any), &held).await.unwrap();
        let both = [
            learned(1, PORT),
            learned(2, FOREIGN_PORT),
            learned(3, FOREIGN_PORT),
        ];
        assert_eq!(changes, both);
        held.insert(
            vni(),
            BTreeMap::from([
                (mac(1), PORT),
                (mac(2), FOREIGN_PORT),
                (mac(3), FOREIGN_PORT),
            ]),
        );

        for (bridge, expected, now) in [
            (
                "br100",
                vec![aged(2), learned(3, PORT)],
                [(mac(1), PORT), (mac(3), PORT)],
            ),
            (
                "br-a",
                vec![aged(1), learned(2, FOREIGN_PORT), learned(3, FOREIGN_PORT)],
                [(mac(2), FOREIGN_PORT), (mac(3), FOREIGN_PORT)],
            ),
            (
                "br100",
                vec![aged(2), learned(1, PORT), learned(3, PORT)],
                [(mac(1), PORT), (mac(3), PORT)],
            ),
        ] {
            let mut named = instance(100);
            named.bridge = Some(bridge.to_owned());
            let mut table = EvpnInstanceTable::new();
            table.insert(named).unwrap();
            assert!(
                request(&reader, Arc::new(table.clone()), &LocalHosts::new())
                    .await
                    .is_err()
            );
            let mut bound = unbound.clone();
            bound.bind_local_mac_vlan_attribution(&table);
            super::super::publish_link_cache(&mut *shared.lock().await, Arc::new(bound), &needed);
            tokio::time::timeout(Duration::ZERO, reader.resync_needed())
                .await
                .expect("the new bridge asks for a comparison");

            let changes = request(&reader, Arc::new(table), &held).await.unwrap();
            assert_eq!(changes, expected, "{bridge}");
            held.insert(vni(), BTreeMap::from(now));
        }
    }

    /// Without a configured bridge, every bridge with the VNI can hold its
    /// IPs, so only all of them together prove that one is gone.
    #[tokio::test]
    async fn missing_ip_is_looked_up_on_every_bridge_that_counts() {
        const OTHER: u32 = BRIDGE + 1;
        let mut two = cache();
        let mut other = two.bridges["br100"].clone();
        other.ifindex = OTHER;
        two.bridges.insert("br-a".to_owned(), other);
        let mut any_bridge = instance(100);
        any_bridge.bridge = None;
        let mut table = EvpnInstanceTable::new();
        table.insert(any_bridge).unwrap();
        two.set_host_bindings(&table);

        let mut kernel = FakeKernel::new([1, 2].map(|last| row(PORT, last)).to_vec());
        let (failed, none) = (NeighbourState::Failed, NeighbourFlags::empty());
        kernel.ip_rows = vec![
            ip_live(OTHER, v4(1), 1),
            ip_row_msg(BRIDGE, v4(1), None, failed, none),
            ip_live(BRIDGE, v4(2), 1),
            ip_live(OTHER, v4(2), 2),
            // 3 is gone, and 4 moved.
            ip_live(OTHER, v4(4), 2),
        ];
        kernel.omitted_ips = (1..=4).map(v4).collect();
        let changes = compare_with_ips_in(
            Arc::new(Mutex::new(Arc::new(two))),
            Arc::new(table),
            kernel,
            &[(1, PORT), (2, PORT)],
            &[1, 2, 3, 4].map(|last| (1, v4(last))),
        )
        .await;
        let gone = [3, 4].map(|last| ip_removed(1, v4(last)));
        assert_eq!(
            changes.unwrap(),
            [&gone[..], &[ip_added(2, v4(4))]].concat()
        );
    }

    /// Rows that every dump leaves out cost lookups in every read. Neither
    /// MACs nor IPs may use up the time of all reads.
    #[tokio::test(start_paused = true)]
    async fn slow_lookups_of_one_kind_do_not_starve_the_other() {
        let second = Duration::from_secs(1);
        for (hosts, mac_time, ip_time) in [
            (200, second, Duration::ZERO),
            (200, Duration::ZERO, second),
            // The MACs alone fit into a read, but leave no time for the IPs.
            (58, second, second),
        ] {
            let mut kernel = FakeKernel::new((1..=hosts).map(|last| row(PORT, last)).collect());
            kernel.omitted = (1..=hosts).map(|last| (mac(last), PORT)).collect();
            kernel.ip_rows = (1..=200).map(|last| ip_live(BRIDGE, v4(last), 1)).collect();
            kernel.omitted_ips = (1..=200).map(v4).collect();
            (kernel.lookup_time, kernel.ip_lookup_time) = (mac_time, ip_time);
            let needed = Arc::new(Notify::new());
            let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
            tokio::spawn(serve(
                kernel,
                Arc::new(Mutex::new(Arc::new(cache()))),
                queries,
                needed,
                Arc::default(),
            ));
            // The last host and the last IP are gone.
            let macs = (1..=hosts + 1).map(|last| (mac(last), PORT)).collect();
            let macs = LocalHosts::from([(vni(), macs)]);
            let ips = BTreeMap::from([(mac(1), (1..=201).map(v4).collect())]);
            let ips = LocalHostIps::from([(vni(), ips)]);
            let mut found = BTreeSet::new();
            for _ in 0..8 {
                let changes = request_with_ips(&reader, instances(), &macs, &ips).await;
                found.extend(changes.unwrap().iter().map(|change| format!("{change:?}")));
            }
            let expected =
                [aged(hosts + 1), ip_removed(1, v4(201))].map(|change| format!("{change:?}"));
            assert_eq!(
                found,
                BTreeSet::from(expected),
                "{hosts} {mac_time:?} {ip_time:?}"
            );
        }
    }

    /// A read that leaves the MACs out asks for another one, even if it gets
    /// through all IPs. Otherwise a lost removal waits for the next minute.
    #[tokio::test(start_paused = true)]
    async fn read_without_the_macs_is_followed_by_one_with_them() {
        use futures::FutureExt;

        let mut kernel = FakeKernel::new((1..=58).map(|last| row(PORT, last)).collect());
        kernel.omitted = (1..=58).map(|last| (mac(last), PORT)).collect();
        kernel.ip_rows = (1..=40).map(|last| ip_live(BRIDGE, v4(last), 1)).collect();
        kernel.omitted_ips = (1..=40).map(v4).collect();
        kernel.lookup_time = Duration::from_secs(1);
        kernel.ip_lookup_time = Duration::from_secs(1);
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(cache())));
        tokio::spawn(serve(
            kernel,
            shared,
            queries,
            Arc::clone(&needed),
            Arc::default(),
        ));
        let mut macs: BTreeMap<_, _> = (1..=58).map(|last| (mac(last), PORT)).collect();
        let ips = BTreeMap::from([(mac(1), (1..=40).map(v4).collect())]);
        let ips = LocalHostIps::from([(vni(), ips)]);
        // Host 59 goes away unseen after the first read.
        for (read, changes) in [vec![], vec![], vec![aged(59)]].into_iter().enumerate() {
            let held = LocalHosts::from([(vni(), macs.clone())]);
            let found = request_with_ips(&reader, instances(), &held, &ips).await;
            assert_eq!(found.unwrap(), changes, "read {read}");
            assert!(needed.notified().now_or_never().is_some(), "read {read}");
            macs.insert(mac(59), PORT);
        }
    }

    /// The originator holds at most 16 IPs of a host without a MAC yet, and
    /// 4096 such hosts. IPs beyond that come after the MAC, or they are lost.
    #[tokio::test]
    async fn waiting_ips_leave_less_room_before_the_mac() {
        // 14 IPs wait, and two of them are gone: room for four.
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        kernel.ip_rows = (3..=20).map(|ip| ip_live(BRIDGE, v4(ip), 1)).collect();
        let waiting: Vec<_> = (1..=14).map(|ip| (1, v4(ip))).collect();
        let changes = compare_ips(kernel, &[], &waiting).await.unwrap();
        let mut expected: Vec<_> = [1, 2].map(|ip| ip_removed(1, v4(ip))).into();
        expected.extend((15..=18).map(|ip| ip_added(1, v4(ip))));
        expected.push(learned(1, PORT));
        expected.extend((19..=20).map(|ip| ip_added(1, v4(ip))));
        assert_eq!(changes, expected);

        // All 4096 places are taken by other hosts.
        let ip = |n: u16| IpAddr::from([10, 0, n.to_be_bytes()[0], n.to_be_bytes()[1]]);
        let other = |n: u16| MacAddress::new([2, 0, 0, 1, n.to_be_bytes()[0], n.to_be_bytes()[1]]);
        let mut kernel = FakeKernel::new(vec![row(PORT, 1)]);
        let hosts = u16::try_from(MAX_WAITING_HOSTS).unwrap();
        kernel.ip_rows = (0..hosts)
            .map(|n| {
                let (state, flags) = (NeighbourState::Reachable, NeighbourFlags::empty());
                ip_row_msg(BRIDGE, ip(n), Some(other(n)), state, flags)
            })
            .collect();
        kernel.ip_rows.push(ip_live(BRIDGE, v4(1), 1));
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(cache())));
        tokio::spawn(serve(kernel, shared, queries, needed, Arc::default()));
        let waiting = (0..hosts).map(|n| (other(n), BTreeSet::from([ip(n)])));
        let waiting = LocalHostIps::from([(vni(), waiting.collect())]);
        let changes = request_with_ips(&reader, instances(), &LocalHosts::new(), &waiting).await;
        assert_eq!(changes.unwrap(), [learned(1, PORT), ip_added(1, v4(1))]);
    }
}
