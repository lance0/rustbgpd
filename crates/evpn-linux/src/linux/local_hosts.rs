//! Kernel side of [`crate::local_hosts`]: one bridge FDB dump, then an
//! exact key lookup for every held host it did not show on its port.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::neighbour::NeighbourMessage;
use rustbgpd_evpn::{EvpnInstance, EvpnInstanceId, LocalMacObservation, MacAddress};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::SharedLinkCache;
use super::fdb;
use super::link_cache_snapshot;
use super::links::LinkCache;
use super::notify::{self, HostRow};
use super::request::FdbRequest;
use crate::error::DataplaneError;
use crate::local_hosts::{LocalHostChanges, LocalHostQuery, LocalHosts};
use crate::snapshot::vlan_rows_contain;

/// Longest one comparison may take, so a bridge with very many VLAN keys
/// cannot hold the reader. The next one continues where it stopped.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Kernel reads one comparison needs. Tests substitute a kernel whose dump
/// leaves out rows.
pub(super) trait HostSource {
    /// Pass every bridge FDB row of one complete dump to `row`.
    async fn dump(&mut self, row: impl FnMut(&NeighbourMessage)) -> Result<(), DataplaneError>;
    /// Read one exact key; `None` means the kernel denied it.
    async fn lookup(
        &mut self,
        key: HostKey,
        mac: MacAddress,
    ) -> Result<Option<NeighbourMessage>, DataplaneError>;
    /// Current ifindex of `bridge`, or `None` when it does not exist.
    async fn bridge_ifindex(&mut self, bridge: &str) -> Result<Option<u32>, DataplaneError>;
}

impl HostSource for FdbRequest {
    async fn dump(&mut self, mut row: impl FnMut(&NeighbourMessage)) -> Result<(), DataplaneError> {
        fdb::dump_bridge_rows(self, &mut (), |msg, ()| row(msg)).await
    }

    async fn lookup(
        &mut self,
        (bridge, vlan): HostKey,
        mac: MacAddress,
    ) -> Result<Option<NeighbourMessage>, DataplaneError> {
        self.lookup_neighbour("bridge FDB", fdb::host_lookup(bridge, mac, vlan))
            .await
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
) {
    let mut resume = None;
    while let Some(query) = queries.recv().await {
        if query.reply.is_closed() {
            continue;
        }
        let cache = link_cache_snapshot(&link_cache).await;
        let mut result = read(&mut source, &cache, &query, &mut resume).await;
        if result.is_ok() && resume.is_some() {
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

/// Compare once. `resume` is the host to look up first; it is set when the
/// time ran out before every host was checked.
async fn read(
    source: &mut impl HostSource,
    cache: &LinkCache,
    query: &LocalHostQuery,
    resume: &mut Option<HostId>,
) -> LocalHostChanges {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut hosts = HostComparison::new(&query.held);
    source
        .dump(|row| match notify::host_row(row, cache) {
            HostRow::Live { vni, mac, ifindex } if query.instances.get(vni).is_some() => {
                hosts.live(vni, mac, ifindex);
            }
            HostRow::Elsewhere { vni, mac } => hosts.not_local(vni, mac),
            _ => {}
        })
        .await?;
    let (mut changes, mut unseen) = hosts.finish();
    unseen.sort_by_key(|host| (Some((host.vni, host.mac)) < *resume, host.vni, host.mac));
    *resume = None;

    let mut keys = BTreeMap::new();
    for (checked, host) in unseen.iter().enumerate() {
        let (vni, mac) = (host.vni, host.mac);
        // Check at least one host, so that every comparison gets further.
        if checked > 0 && Instant::now() >= deadline {
            warn!(
                checked,
                left = unseen.len() - checked,
                "local host read ran out of time; the next one continues"
            );
            *resume = Some((vni, mac));
            break;
        }
        let Some(instance) = query.instances.get(vni) else {
            continue;
        };
        if let Entry::Vacant(slot) = keys.entry(vni) {
            slot.insert(host_keys(source, cache, instance).await?);
        }
        let mut keep = keys[&vni].is_none();
        let mut moved_to = None;
        let mut gone = false;
        for &key in keys[&vni].iter().flatten() {
            let Some(row) = source.lookup(key, mac).await? else {
                continue;
            };
            match notify::host_row(&row, cache) {
                HostRow::Live { ifindex, .. } if Some(ifindex) != host.held_on => {
                    moved_to.get_or_insert(ifindex);
                    if host.held_on.is_none() {
                        break;
                    }
                }
                // A live row found by an earlier key wins: the first key is
                // the one the bridge forwards by.
                HostRow::Elsewhere { .. } => {
                    gone = true;
                    break;
                }
                HostRow::NotLocal => {}
                // A controller's row, or one this inventory cannot
                // attribute, leaves the host as it is, like live events do.
                HostRow::Live { .. } | HostRow::Unproven => {
                    keep = true;
                    break;
                }
            }
        }
        if keep {
            continue;
        }
        // A static row outlives its VLAN on the port, and then no key here
        // finds it. The dump showed it, like the rows of new hosts. If it
        // was deleted since, its live event wins over this difference.
        if !gone {
            moved_to = moved_to.or(host.elsewhere);
        }
        if let Some(ifindex) = moved_to {
            changes.push(LocalMacObservation::Learned { vni, mac, ifindex });
        } else if host.held_on.is_some() {
            changes.push(LocalMacObservation::Aged { vni, mac });
        }
    }
    debug!(
        changes = changes.len(),
        looked_up = unseen.len(),
        "compared local hosts with the kernel bridge FDB"
    );
    Ok(changes)
}

type HostId = (EvpnInstanceId, MacAddress);

/// Held hosts checked off against the live rows of one dump.
struct HostComparison {
    /// Port, and whether the dump showed the host on it.
    held: BTreeMap<HostId, (u32, bool)>,
    elsewhere: BTreeMap<HostId, u32>,
    /// MACs a row gives to something other than a local host.
    not_local: BTreeSet<HostId>,
}

/// A host the dump alone does not decide.
struct UnseenHost {
    vni: EvpnInstanceId,
    mac: MacAddress,
    held_on: Option<u32>,
    /// Port the dump showed it on, other than `held_on`.
    elsewhere: Option<u32>,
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
            elsewhere: BTreeMap::new(),
            not_local: BTreeSet::new(),
        }
    }

    /// Record one live host row. One host can have several rows, because a
    /// VLAN-unaware bridge keeps static entries per VLAN.
    fn live(&mut self, vni: EvpnInstanceId, mac: MacAddress, ifindex: u32) {
        match self.held.get_mut(&(vni, mac)) {
            Some((port, seen)) if *port == ifindex => *seen = true,
            _ => {
                self.elsewhere.insert((vni, mac), ifindex);
            }
        }
    }

    /// Record a row that gives the MAC to something other than a local host.
    /// Another row of the same MAC may still be live: a host that moved here
    /// from a remote VTEP leaves the VTEP's per-VLAN rows behind.
    fn not_local(&mut self, vni: EvpnInstanceId, mac: MacAddress) {
        self.not_local.insert((vni, mac));
    }

    /// Hosts that are new beyond doubt, then the hosts that need a lookup:
    /// held ones the dump did not show on their port, and any with rows
    /// that contradict each other.
    fn finish(mut self) -> (Vec<LocalMacObservation>, Vec<UnseenHost>) {
        let mut unseen: Vec<_> = self
            .held
            .iter()
            .filter(|(id, (_, seen))| !seen || self.not_local.contains(id))
            .map(|(id, &(held_on, _))| UnseenHost {
                vni: id.0,
                mac: id.1,
                held_on: Some(held_on),
                elsewhere: self.elsewhere.get(id).copied(),
            })
            .collect();
        self.elsewhere.retain(|id, _| !self.held.contains_key(id));
        let disputed = |id: &HostId, _: &mut u32| self.not_local.contains(id);
        unseen.extend(
            self.elsewhere
                .extract_if(.., disputed)
                .map(|((vni, mac), port)| UnseenHost {
                    vni,
                    mac,
                    held_on: None,
                    elsewhere: Some(port),
                }),
        );
        let new = self
            .elsewhere
            .into_iter()
            .map(|((vni, mac), ifindex)| LocalMacObservation::Learned { vni, mac, ifindex })
            .collect();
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
/// VLAN of its port.
async fn host_keys(
    source: &mut impl HostSource,
    cache: &LinkCache,
    instance: &EvpnInstance,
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
        bridge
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
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;

    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};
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

    fn vni() -> EvpnInstanceId {
        EvpnInstanceId::new(100).unwrap()
    }

    fn mac(last: u8) -> MacAddress {
        MacAddress::new([2, 0, 0, 0, 0, last])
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
        /// Rows deleted between the dump and the lookups.
        deleted: Vec<NeighbourMessage>,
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
                deleted: Vec::new(),
                lookup_time: Duration::ZERO,
                dump_fails: false,
                dumps_before_failure: None,
                lookup_fails: false,
                bridge: Some(BRIDGE),
                publish: None,
            }
        }
    }

    fn row_vlan(row: &NeighbourMessage) -> Option<u16> {
        use netlink_packet_route::neighbour::NeighbourAttribute;
        row.attributes.iter().find_map(|attr| match attr {
            NeighbourAttribute::Vlan(vlan) => Some(*vlan),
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

        async fn lookup(
            &mut self,
            (bridge, vlan): HostKey,
            mac: MacAddress,
        ) -> Result<Option<NeighbourMessage>, DataplaneError> {
            assert_eq!(bridge, BRIDGE);
            tokio::time::sleep(self.lookup_time).await;
            if self.lookup_fails {
                return Err(DataplaneError::Other("no answer".to_owned()));
            }
            Ok(self
                .rows
                .iter()
                .find(|row| notify::extract_mac(row) == Some(mac) && row_vlan(row) == vlan)
                .cloned())
        }

        async fn bridge_ifindex(&mut self, bridge: &str) -> Result<Option<u32>, DataplaneError> {
            assert_eq!(bridge, "br100");
            tokio::task::yield_now().await;
            Ok(self.bridge)
        }
    }

    /// `br100` (VNI 100) with two host ports that carry VLAN 1.
    fn cache() -> LinkCache {
        let mut cache = cache_for(100, VXLAN, PORT);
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

    async fn request(
        reader: &LocalHostReader,
        instances: Arc<EvpnInstanceTable>,
        held: &LocalHosts,
    ) -> LocalHostChanges {
        reader
            .request(instances, held.clone())
            .expect("idle reader accepts a request")
            .await
            .expect("reader replies")
    }

    /// Run one comparison through the reader task.
    async fn compare_in(
        shared: SharedLinkCache,
        kernel: FakeKernel,
        held: &[(u8, u32)],
    ) -> LocalHostChanges {
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        tokio::spawn(serve(kernel, shared, queries, needed));
        let held = held.iter().map(|&(last, port)| (mac(last), port)).collect();
        request(&reader, instances(), &BTreeMap::from([(vni(), held)])).await
    }

    async fn compare(kernel: FakeKernel, held: &[(u8, u32)]) -> LocalHostChanges {
        compare_in(Arc::new(Mutex::new(Arc::new(cache()))), kernel, held).await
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

    #[tokio::test]
    async fn host_with_two_rows_stays_on_the_held_port() {
        for rows in [[PORT, OTHER_PORT], [OTHER_PORT, PORT]] {
            for omit_held_row in [false, true] {
                let mut kernel =
                    FakeKernel::new(vec![row(rows[0], 1), with_vlan(row(rows[1], 1), 1)]);
                if omit_held_row {
                    kernel.omitted = vec![(mac(1), PORT)];
                }
                let changes = compare(kernel, &[(1, PORT)]).await.unwrap();
                assert!(changes.is_empty(), "{rows:?} {omit_held_row}: {changes:?}");
            }
        }
    }

    /// The bridge forwards by the key without a VLAN, so a leftover static
    /// row under a VLAN must not bring the host back every minute.
    #[tokio::test]
    async fn interface_address_wins_over_a_leftover_vlan_row() {
        let rows = || vec![with_vlan(row(PORT, 1), 1), permanent(row(OTHER_PORT, 1))];
        assert_eq!(
            compare(FakeKernel::new(rows()), &[]).await.unwrap(),
            Vec::new()
        );
        for held_on in [PORT, OTHER_PORT] {
            let changes = compare(FakeKernel::new(rows()), &[(1, held_on)]).await;
            assert_eq!(changes.unwrap(), vec![aged(1)]);
        }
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

    /// A static row outlives its VLAN on the port, so no key finds it. The
    /// host goes to the port the dump showed, as it would if it were new.
    #[tokio::test]
    async fn host_only_the_dump_saw_moves_to_that_port() {
        let mut kernel = FakeKernel::new(Vec::new());
        kernel.deleted = vec![row(OTHER_PORT, 1)];
        let changes = compare(kernel, &[(1, PORT), (2, PORT)]).await.unwrap();
        assert_eq!(changes, vec![learned(1, OTHER_PORT), aged(2)]);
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
        tokio::spawn(serve(kernel, shared, queries, needed));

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
        let mut kernel = FakeKernel::new(vec![with_vlan(row(PORT, 1), 20)]);
        kernel.omitted = vec![(mac(1), PORT)];
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let shared = Arc::new(Mutex::new(Arc::new(aware)));
        tokio::spawn(serve(kernel, shared, queries, needed));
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
        ));
        let held = LocalHosts::from([(vni(), (1..=3).map(|m| (mac(m), PORT)).collect())]);
        for finished in [true, false, false] {
            let result = request(&reader, instances(), &held).await;
            assert_eq!(result.is_ok(), finished);
            let again = tokio::time::timeout(Duration::ZERO, reader.resync_needed()).await;
            assert_eq!(again.is_ok(), finished);
        }
    }
}
