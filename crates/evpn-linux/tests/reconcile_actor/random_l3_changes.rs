//! Random Type 5 changes in two IP-VRFs: Router MACs that change, swap or go
//! to another VTEP, gateways that move, failed, refused and unanswered writes,
//! rows of another program, and restarts.

use super::*;
use rustbgpd_evpn::ip_vrf::RemoteIpPrefixKind;
use rustbgpd_evpn_linux::L3FdbDst;
use rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget;
use std::collections::BTreeSet;

/// VNI, table and L3VXLAN ifindex of each IP-VRF.
const VRFS: [(u32, u32, u32); 2] = [(101, 201, 42), (102, 202, 43)];
const PREFIXES: usize = 4;
const VTEPS: usize = 3;

/// What a prefix needs in the kernel.
#[derive(Clone, Copy)]
struct Hop {
    next_hop: IpAddr,
    router_mac: MacAddress,
    dst: L3FdbDst,
}

/// By index of the IP-VRF and of the prefix.
type Want = BTreeMap<(usize, usize), Hop>;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn mac(&mut self, base: u8, n: usize) -> MacAddress {
        mac(base + u8::try_from(self.below(n)).unwrap())
    }
}

fn vrf_id(vrf: usize) -> IpVrfId {
    IpVrfId::new(VRFS[vrf].0).unwrap()
}

fn prefix(i: usize) -> EvpnIpPrefixValue {
    let second = 60 + u8::try_from(i).unwrap();
    EvpnIpPrefixValue::V4(Ipv4Prefix::new([10, second, 0, 0].into(), 16))
}

fn vtep(i: usize) -> IpAddr {
    ipa(&format!("10.0.0.{}", 2 + i))
}

fn ip_vrfs() -> IpVrfTable {
    let mut vrfs = IpVrfTable::new();
    for (vni, table_id, _) in VRFS {
        let vrf = IpVrf::new(
            format!("vrf{vni}"),
            IpVrfId::new(vni).unwrap(),
            format!("65000:{vni}").parse().unwrap(),
            vec![format!("65000:{vni}").parse().unwrap()],
            ipa("10.0.0.1"),
            l3_local_mac(),
            format!("vrf{vni}"),
            format!("l3vxlan{vni}"),
            table_id,
        );
        vrfs.insert(vrf.unwrap()).unwrap();
    }
    vrfs
}

fn spawn(reap_deferral: u64) -> Harness {
    let h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(reap_deferral),
        ..ReconcileActorConfig::for_tests()
    });
    for (vrf, (_, table_id, ifindex)) in VRFS.into_iter().enumerate() {
        h.handle.set_ip_vrf_status(
            vrf_id(vrf),
            IpVrfStatus::Ready {
                vrf_ifindex: ifindex + 100,
                l3vxlan_ifindex: ifindex,
                table_id,
                local_vtep_ip: ipa("10.0.0.1"),
                router_mac: l3_local_mac(),
            },
        );
        h.handle.set_l3vxlan_ifindex(vrf_id(vrf), ifindex);
    }
    h
}

fn intent(generation: u64, want: &Want) -> Arc<DataplaneIntent> {
    let mut table = RemoteIpPrefixTable::new();
    for (&(vrf, i), hop) in want {
        let mut entry =
            RemoteIpPrefixEntry::single(prefix(i), hop.dst.vtep, VRFS[vrf].0, hop.router_mac);
        if let Some(vni) = hop.dst.vni {
            entry.kind = RemoteIpPrefixKind::Gateway {
                route_via: hop.next_hop,
                l2vni: EvpnInstanceId::new(vni).unwrap(),
            };
        }
        table.insert_resolved(vrf_id(vrf), entry);
    }
    l3_intent(generation, ip_vrfs(), table)
}

/// The senders: VTEPs with a Router MAC each, and gateways with a MAC behind
/// one of the VTEPs.
struct World {
    router_macs: [MacAddress; VTEPS],
    before: [MacAddress; VTEPS],
    gateways: [(MacAddress, usize); 2],
    /// The sender of each prefix: a VTEP, a gateway, or none.
    senders: BTreeMap<(usize, usize), usize>,
    /// Only the MACs change, not the senders.
    senders_stay: bool,
}

impl World {
    fn new(r: &mut Rng) -> Self {
        let router_macs = [mac(0x50), mac(0x51), mac(0x52)];
        let keys = (0..VRFS.len()).flat_map(|vrf| (0..PREFIXES).map(move |i| (vrf, i)));
        Self {
            router_macs,
            before: router_macs,
            gateways: [(mac(0x70), 0), (mac(0x71), 1)],
            senders: keys.map(|key| (key, r.below(VTEPS + 4))).collect(),
            senders_stay: r.one_in(2),
        }
    }

    fn change(&mut self, r: &mut Rng) {
        self.before = self.router_macs;
        match r.below(5) {
            0 | 1 => self.router_macs[r.below(VTEPS)] = r.mac(0x50, 5),
            2 => self.router_macs.swap(r.below(VTEPS), r.below(VTEPS)),
            3 => self.gateways[r.below(2)] = (r.mac(0x70, 3), r.below(VTEPS)),
            _ => self.gateways.swap(0, 1),
        }
        for sender in self.senders.values_mut() {
            if !self.senders_stay && r.one_in(4) {
                *sender = r.below(VTEPS + 4);
            }
        }
    }

    /// Sometimes a part of the prefixes still has the Router MAC from before.
    fn want(&self, r: &mut Rng) -> Want {
        let partial = r.one_in(4);
        let hop = |sender: usize, r: &mut Rng| {
            if sender < VTEPS {
                let late = partial && r.one_in(2);
                let macs = if late {
                    &self.before
                } else {
                    &self.router_macs
                };
                return Some(Hop {
                    next_hop: vtep(sender),
                    router_mac: macs[sender],
                    dst: vtep(sender).into(),
                });
            }
            let &(router_mac, behind) = self.gateways.get(sender - VTEPS)?;
            Some(Hop {
                next_hop: ipa(&format!("10.1.0.{sender}")),
                router_mac,
                dst: L3FdbDst {
                    vtep: vtep(behind),
                    vni: Some(300),
                },
            })
        };
        let hops = self.senders.iter();
        hops.filter_map(|(&key, &sender)| Some((key, hop(sender, r)?)))
            .collect()
    }
}

/// A write that the change from `old` to `new` may do.
fn random_write(r: &mut Rng, old: &Want, new: &Want) -> Option<DataplaneOp> {
    let remove = r.one_in(3);
    let hops = if remove { old } else { new };
    let nth = r.below(hops.len().max(1));
    let (&(vrf, i), hop) = hops.iter().nth(nth)?;
    let (_, table_id, l3vxlan_ifindex) = VRFS[vrf];
    let (vrf_id, next_hop, router_mac) = (vrf_id(vrf), hop.next_hop, hop.router_mac);
    Some(match (remove, r.below(5)) {
        (false, 0 | 1) => DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac,
            dst: hop.dst,
        },
        (false, 2 | 3) => DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        (false, _) => DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix: prefix(i),
            table_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        (true, 0..3) => DataplaneOp::RemoveL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac,
        },
        (true, 3) => DataplaneOp::RemoveL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
        },
        (true, _) => DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix: prefix(i),
            table_id,
            l3vxlan_ifindex,
            next_hop,
        },
    })
}

/// The kernel rows, each with its ownership mark.
#[derive(Debug, PartialEq)]
struct Rows {
    routes: BTreeMap<(u32, EvpnIpPrefixValue), (IpAddr, bool)>,
    neighbors: BTreeMap<(u32, IpAddr), (MacAddress, bool)>,
    fdb: BTreeMap<(u32, MacAddress), (L3FdbDst, bool)>,
}

impl Rows {
    fn of(h: &InMemoryHandle) -> Self {
        let routes = h.l3_routes().into_iter();
        let neighbors = h.l3_neighbors().into_iter();
        let fdb = h.l3_vxlan_fdb().into_iter();
        Self {
            routes: routes
                .map(|(key, row)| (key, (row.next_hop, row.marked)))
                .collect(),
            neighbors: neighbors
                .map(|(key, row)| (key, (row.router_mac, row.marked)))
                .collect(),
            fdb: fdb
                .map(|(key, row)| match row.target {
                    InMemoryL3VxlanFdbTarget::SingleDst { dst } => (key, (dst, row.marked)),
                    InMemoryL3VxlanFdbTarget::Nhg { .. } => panic!("no group was asked for"),
                })
                .collect(),
        }
    }

    fn apply(&mut self, op: &DataplaneOp) {
        match *op {
            DataplaneOp::AddRemoteIpRoute {
                table_id,
                prefix,
                next_hop,
                ..
            } => {
                self.routes.insert((table_id, prefix), (next_hop, true));
            }
            DataplaneOp::RemoveRemoteIpRoute {
                table_id, prefix, ..
            } => {
                self.routes.remove(&(table_id, prefix));
            }
            DataplaneOp::AddL3Neighbor {
                l3vxlan_ifindex,
                next_hop,
                router_mac,
                ..
            } => {
                let row = (l3vxlan_ifindex, next_hop);
                self.neighbors.insert(row, (router_mac, true));
            }
            DataplaneOp::RemoveL3Neighbor {
                l3vxlan_ifindex,
                next_hop,
                ..
            } => {
                self.neighbors.remove(&(l3vxlan_ifindex, next_hop));
            }
            DataplaneOp::AddL3VxlanFdb {
                l3vxlan_ifindex,
                router_mac,
                dst,
                ..
            } => {
                self.fdb.insert((l3vxlan_ifindex, router_mac), (dst, true));
            }
            DataplaneOp::RemoveL3VxlanFdb {
                l3vxlan_ifindex,
                router_mac,
                ..
            } => {
                self.fdb.remove(&(l3vxlan_ifindex, router_mac));
            }
            _ => panic!("not an op of this test: {op:?}"),
        }
    }

    /// Our routes and FDB rows send no prefix to a VTEP that is not one of its
    /// next hop, whoever has the neighbor. A foreign neighbor of a next hop in
    /// `broken` can be wrong.
    fn check(
        &self,
        vteps: &BTreeMap<(u32, IpAddr), BTreeSet<IpAddr>>,
        broken: &BTreeSet<(u32, IpAddr)>,
        context: &str,
    ) {
        for (&(table_id, prefix), &(next_hop, ours)) in &self.routes {
            let vrf = VRFS.iter().find(|vrf| vrf.1 == table_id).unwrap();
            let Some(&(router_mac, marked)) = self.neighbors.get(&(vrf.2, next_hop)) else {
                continue;
            };
            if !marked && broken.contains(&(vrf.2, next_hop)) {
                continue;
            }
            let Some(&(dst, true)) = self.fdb.get(&(vrf.2, router_mac)) else {
                continue;
            };
            assert!(
                !ours || vteps[&(vrf.2, next_hop)].contains(&dst.vtep),
                "{context}: {prefix:?} via {next_hop} goes to {dst:?}"
            );
        }
    }
}

/// Rows of another program.
#[derive(Default)]
struct Foreign {
    fdb: Vec<(u32, MacAddress)>,
    neighbors: BTreeMap<(u32, IpAddr), MacAddress>,
}

impl Foreign {
    fn add(&mut self, r: &mut Rng, h: &InMemoryHandle) {
        let ifindex = VRFS[r.below(2)].2;
        if r.one_in(2) {
            let router_mac = r.mac(0x50, 5);
            h.pre_load_l3_vxlan_fdb(ifindex, router_mac, ipa("10.9.9.9"), false);
            self.fdb.push((ifindex, router_mac));
        } else {
            let row = (ifindex, vtep(r.below(VTEPS)));
            // Half of them keep the Router MAC that is there.
            let there = h.l3_neighbors().get(&row).map(|row| row.router_mac);
            let router_mac = there.filter(|_| r.one_in(2)).unwrap_or(mac(9));
            h.pre_load_l3_neighbor(ifindex, row.1, router_mac, false);
            self.neighbors.insert(row, router_mac);
        }
    }

    fn check(&self, rows: &Rows, context: &str) {
        for key in &self.fdb {
            let expected = (ipa("10.9.9.9").into(), false);
            assert_eq!(rows.fdb.get(key), Some(&expected), "{context}");
        }
        for (key, router_mac) in &self.neighbors {
            let expected = (*router_mac, false);
            assert_eq!(rows.neighbors.get(key), Some(&expected), "{context}");
        }
    }

    fn remove(&mut self, h: &InMemoryHandle) {
        for (ifindex, router_mac) in self.fdb.drain(..) {
            let _ = h.force_remove_l3_vxlan_fdb(ifindex, router_mac);
        }
        for (ifindex, next_hop) in std::mem::take(&mut self.neighbors).into_keys() {
            h.force_remove_l3_neighbor(ifindex, next_hop);
        }
    }
}

/// After every single write, no prefix goes to a wrong VTEP, also after a restart
/// or when the removal of a route fails. Rows of another program always stay. When all is quiet again, the kernel holds what a
/// daemon that starts with the last table writes, and nothing is reported.
#[tokio::test(start_paused = true)]
async fn random_changes_end_like_a_fresh_start() {
    for seed in 1..=1000_u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut h = spawn(150);
        let mut world = World::new(&mut r);
        let mut foreign = Foreign::default();
        let mut want = Want::new();
        // Of each next hop: the VTEP itself, or all that a gateway was behind.
        let mut vteps: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        // Next hops of a foreign neighbor that the table wanted meanwhile.
        let mut broken = BTreeSet::new();
        let mut settled = true;
        for step in 1..=7 {
            let context = format!("seed {seed} step {step}");
            world.change(&mut r);
            let old = std::mem::replace(&mut want, world.want(&mut r));
            for (&(vrf, _), hop) in &want {
                let known = vteps.entry((VRFS[vrf].2, hop.next_hop)).or_default();
                known.insert(hop.dst.vtep);
            }
            for _ in 0..r.below(3) {
                let Some(op) = random_write(&mut r, &old, &want) else {
                    continue;
                };
                match r.below(5) {
                    0 | 1 => h.handle.inject_failure_io(Some(op)),
                    2 => h.handle.inject_failure_permission_denied(Some(op)),
                    3 => h.handle.inject_lost_reply(op, true),
                    _ => h.handle.inject_lost_reply(op, false),
                }
            }
            if r.one_in(6) {
                foreign.add(&mut r, &h.handle);
            }
            broken.retain(|row| foreign.neighbors.contains_key(row));
            let running = old.iter().filter(|_| !settled);
            let hops = want.iter().chain(running);
            let hops = hops.map(|(&(vrf, _), hop)| (VRFS[vrf].2, hop.next_hop));
            broken.extend(hops.filter(|row| foreign.neighbors.contains_key(row)));
            let mut rows = Rows::of(&h.handle);
            let written = h.handle.l3_op_log().len();
            h.intent_tx.send(intent(step, &want)).unwrap();
            // Sometimes the next change comes before this one is done.
            settled = !r.one_in(4);
            if settled {
                wait_for_generation(&mut h, step).await;
                for _ in 0..r.below(3) {
                    next_periodic_report(&mut h).await;
                }
            }
            for op in &h.handle.l3_op_log()[written..] {
                rows.apply(op);
                rows.check(&vteps, &broken, &format!("{context} after {op:?}"));
            }
            assert_eq!(rows, Rows::of(&h.handle), "{context}");
            foreign.check(&rows, &context);
            if r.one_in(3) {
                foreign.remove(&h.handle);
            }
            if r.one_in(8) {
                let kernel = h.crash();
                h = spawn([0, 150][r.below(2)]);
                copy_l3_kernel_state(&kernel, &h.handle);
            }
        }
        foreign.remove(&h.handle);
        h.intent_tx.send(intent(8, &want)).unwrap();
        let mut report = wait_for_generation(&mut h, 8).await;
        for _ in 0..12 {
            report = next_periodic_report(&mut h).await;
        }
        let mut reasons = report.ip_vrf_install_drop_counts.keys();
        assert!(
            !reasons.any(|(_, reason)| reason == "router_mac_not_updated"),
            "seed {seed}"
        );
        let mut fresh = spawn(150);
        fresh.intent_tx.send(intent(1, &want)).unwrap();
        wait_for_generation(&mut fresh, 1).await;
        let expected = Rows::of(&fresh.handle);
        assert_eq!(Rows::of(&h.handle), expected, "seed {seed}");
        h.crash();
        fresh.crash();
    }
}

#[path = "router_mac_moves.rs"]
mod router_mac_moves;
