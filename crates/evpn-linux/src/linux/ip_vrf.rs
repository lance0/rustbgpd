//! IP-VRF and L3 VXLAN device inventory (Gate 9, ADR-0058 §3 + §7).
//!
//! Companion to [`crate::linux::links`]: that module covers
//! bridge-and-L2-VXLAN topology for L2 EVPN. This one covers the L3
//! side — VRF master devices and the L3 VXLAN devices enslaved to them
//! for symmetric Interface-less IRB (RFC 9136 §4.4.2).
//!
//! The dump is a single pass over every netlink-reported link. We pick
//! out:
//!
//! - **VRF kind links** (`InfoKind::Vrf`) — the master device an IP-VRF
//!   configuration references via `vrf_device`. The dump captures
//!   ifindex, administrative UP flag, and `IFLA_VRF_TABLE`.
//! - **VXLAN kind links** (`InfoKind::Vxlan`) — both L2 and L3 VXLANs
//!   appear here; we index every one by `IFLA_IFNAME` and the caller
//!   asks for the one matching `l3vxlan_device`. The probe's seven
//!   predicates (ADR-0058 §3.3–§3.7) decide whether it's actually a
//!   well-formed L3 VXLAN — this layer just observes.
//!
//! ## Why a dedicated pass
//!
//! [`crate::linux::links::dump_links`] traverses every link too, but
//! indexes bridges and their attached VXLAN ports. L3 VXLANs have a
//! VRF master, not a bridge, so they never make it into that cache.
//! Trying to fold both shapes into one cache would have entangled the
//! L2 and L3 representations on what is supposed to be a kernel-free
//! data layer; a second, narrowly-scoped pass keeps the boundary clean.
//! The wire dump itself is cheap relative to the probe / reconcile
//! cycle that consumes it (one extra `RTM_GETLINK`).
//!
//! ## "Up" semantics
//!
//! Linux VRF master devices commonly report `OperState::Unknown` even
//! when administratively up (the kernel doesn't drive an oper-state
//! machine for them). The probe therefore reads the administrative
//! `IFF_UP` flag from the link header instead of `IFLA_OPERSTATE` —
//! same convention `ip link` itself uses for the UP/DOWN column.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoVrf, InfoVxlan, LinkAttribute, LinkFlags, LinkInfo, LinkMessage,
};
use tokio::time::Instant;

use rustbgpd_evpn::MacAddress;
use rustbgpd_evpn::ip_vrf::{IpVrfKernelSnapshot, L3VxlanObservation, VrfObservation};

use super::request::FdbRequest;
use crate::error::DataplaneError;

/// All VRF / L3 VXLAN devices observed in one netlink link dump,
/// indexed by `IFLA_IFNAME`.
///
/// The reconciler builds one of these per pass and uses
/// [`Self::snapshot_for`] to compose the kernel-free
/// [`IpVrfKernelSnapshot`] that the readiness probe consumes.
#[derive(Debug, Clone, Default)]
pub(crate) struct IpVrfObservations {
    vrfs: HashMap<String, VrfObservation>,
    vxlans: HashMap<String, L3VxlanObservation>,
    /// Every interface index the link dump reported, of any link kind.
    /// The L3 adoption census publishes this as authoritative proof of
    /// which devices exist; a failed or truncated dump returns an
    /// error instead of an `IpVrfObservations`, so this set is only
    /// ever read from a complete inventory.
    pub(crate) link_ifindexes: BTreeSet<u32>,
}

impl IpVrfObservations {
    /// Compose the per-IP-VRF kernel-free snapshot for the configured
    /// device-name pair. Each side returns `None` when the kernel did
    /// not return a link with that name in this dump pass — which is
    /// structurally distinct from "the device exists but doesn't match
    /// the configuration" and produces a different `IpVrfNotReady`
    /// variant downstream.
    pub(crate) fn snapshot_for(
        &self,
        vrf_device: &str,
        l3vxlan_device: &str,
    ) -> IpVrfKernelSnapshot {
        IpVrfKernelSnapshot {
            vrf: self.vrfs.get(vrf_device).copied(),
            l3vxlan: self.vxlans.get(l3vxlan_device).copied(),
        }
    }

    /// `IFLA_IFNAME` → `ifindex` map for every observed VXLAN device.
    /// Used by the per-IP-VRF route dump (slice 6a) to recognize
    /// routes whose output device is the IP-VRF's own L3 VXLAN and
    /// filter them.
    pub(crate) fn vxlan_name_to_ifindex(&self) -> HashMap<String, u32> {
        self.vxlans
            .iter()
            .map(|(name, obs)| (name.clone(), obs.ifindex))
            .collect()
    }

    /// Whether any observed VRF master device is bound to `table_id`.
    ///
    /// A prior-table census must not read rows in a table another
    /// kernel VRF device still owns; an unset (`0`) attribute is not a
    /// binding.
    pub(crate) fn binds_table(&self, table_id: u32) -> bool {
        crate::l3_adoption::prior_table_bound(table_id, self.vrfs.values().map(|vrf| vrf.table_id))
    }
}

/// Walk every netlink-reported link and pick out VRF + VXLAN devices.
///
/// Returns observations keyed by `IFLA_IFNAME`. Empty when no
/// VRF/VXLAN devices exist on the host (a host with only L2 bridges
/// and no L3 configuration still legitimately reaches this code path
/// — Gate 9 is opt-in via `[[evpn_ip_vrfs]]`).
///
/// # Errors
///
/// A missing, silent, or incomplete link dump is not a device inventory:
/// it surfaces as [`DataplaneError::Unconfirmed`] and publishes nothing.
pub(crate) async fn dump_ip_vrf_observations(
    request: &mut FdbRequest,
    deadline: Instant,
) -> Result<IpVrfObservations, DataplaneError> {
    let mut out = IpVrfObservations::default();
    request
        .dump(
            "IP-VRF links",
            RouteNetlinkMessage::GetLink(LinkMessage::default()).into(),
            |row| matches!(row, RouteNetlinkMessage::NewLink(_)),
            deadline,
            &mut out,
            |row, out| {
                if let RouteNetlinkMessage::NewLink(link) = row {
                    ingest_link_message(link, out);
                }
            },
        )
        .await?;
    Ok(out)
}

/// Classify one `LinkMessage` and, if it is a VRF or VXLAN, record
/// the appropriate observation. Public-in-crate so the test module
/// can drive it against synthesized messages without a kernel.
pub(crate) fn ingest_link_message(msg: &LinkMessage, out: &mut IpVrfObservations) {
    // The census's absence proof needs every link, not just VRF /
    // VXLAN kinds: an ifindex reused by an unrelated device is still
    // a live device, so it must never read as absent.
    out.link_ifindexes.insert(msg.header.index);
    let Parsed {
        name,
        kind,
        master,
        mac,
        vrf_table_id,
        vxlan_vni,
        vxlan_local_vtep_ip,
    } = parse_link_message(msg);

    let Some(name) = name else { return };
    let up = msg.header.flags.contains(LinkFlags::Up);
    let ifindex = msg.header.index;

    match kind {
        Some(LinkKind::Vrf) => {
            out.vrfs.insert(
                name,
                VrfObservation {
                    ifindex,
                    up,
                    table_id: vrf_table_id.unwrap_or(0),
                },
            );
        }
        Some(LinkKind::Vxlan) => {
            out.vxlans.insert(
                name,
                L3VxlanObservation {
                    ifindex,
                    up,
                    vni: vxlan_vni.unwrap_or(0),
                    local_vtep_ip: vxlan_local_vtep_ip,
                    master_ifindex: master,
                    mac,
                },
            );
        }
        _ => {}
    }
}

struct Parsed {
    name: Option<String>,
    kind: Option<LinkKind>,
    master: Option<u32>,
    mac: Option<MacAddress>,
    vrf_table_id: Option<u32>,
    vxlan_vni: Option<u32>,
    vxlan_local_vtep_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkKind {
    Vrf,
    Vxlan,
}

fn parse_link_message(msg: &LinkMessage) -> Parsed {
    let mut parsed = Parsed {
        name: None,
        kind: None,
        master: None,
        mac: None,
        vrf_table_id: None,
        vxlan_vni: None,
        vxlan_local_vtep_ip: None,
    };
    for attr in &msg.attributes {
        match attr {
            LinkAttribute::IfName(n) => parsed.name = Some(n.clone()),
            LinkAttribute::Controller(idx) => parsed.master = Some(*idx),
            LinkAttribute::Address(bytes) => {
                if let Ok(arr) = <[u8; 6]>::try_from(bytes.as_slice()) {
                    parsed.mac = Some(MacAddress::new(arr));
                }
            }
            LinkAttribute::LinkInfo(infos) => {
                for info in infos {
                    match info {
                        LinkInfo::Kind(InfoKind::Vrf) => parsed.kind = Some(LinkKind::Vrf),
                        LinkInfo::Kind(InfoKind::Vxlan) => parsed.kind = Some(LinkKind::Vxlan),
                        LinkInfo::Data(InfoData::Vrf(items)) => {
                            parsed.vrf_table_id = items.iter().find_map(|item| match item {
                                InfoVrf::TableId(id) => Some(*id),
                                _ => None,
                            });
                        }
                        LinkInfo::Data(InfoData::Vxlan(items)) => {
                            let (vni, local_vtep_ip) = extract_vxlan_fields(items);
                            parsed.vxlan_vni = Some(vni);
                            parsed.vxlan_local_vtep_ip = local_vtep_ip;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    parsed
}

fn extract_vxlan_fields(items: &[InfoVxlan]) -> (u32, Option<IpAddr>) {
    let mut vni: u32 = 0;
    let mut local: Option<IpAddr> = None;
    for item in items {
        match item {
            InfoVxlan::Id(v) => vni = *v,
            InfoVxlan::Local(addr) => local = Some(IpAddr::V4(*addr)),
            InfoVxlan::Local6(addr) => local = Some(IpAddr::V6(*addr)),
            _ => {}
        }
    }
    (vni, local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::link::{LinkHeader, LinkMessage};

    fn vrf_msg(
        ifindex: u32,
        name: &str,
        up: bool,
        table_id_attr: Option<u32>,
        mac: Option<[u8; 6]>,
    ) -> LinkMessage {
        let header = LinkHeader {
            index: ifindex,
            flags: if up {
                LinkFlags::Up
            } else {
                LinkFlags::empty()
            },
            ..LinkHeader::default()
        };
        let mut msg = LinkMessage::default();
        msg.header = header;
        msg.attributes.push(LinkAttribute::IfName(name.to_string()));
        if let Some(bytes) = mac {
            msg.attributes.push(LinkAttribute::Address(bytes.to_vec()));
        }
        let mut infos: Vec<LinkInfo> = vec![LinkInfo::Kind(InfoKind::Vrf)];
        if let Some(t) = table_id_attr {
            infos.push(LinkInfo::Data(InfoData::Vrf(vec![InfoVrf::TableId(t)])));
        }
        msg.attributes.push(LinkAttribute::LinkInfo(infos));
        msg
    }

    fn vxlan_msg(
        ifindex: u32,
        name: &str,
        up: bool,
        vni: Option<u32>,
        local: Option<IpAddr>,
        master: Option<u32>,
        mac: Option<[u8; 6]>,
    ) -> LinkMessage {
        let header = LinkHeader {
            index: ifindex,
            flags: if up {
                LinkFlags::Up
            } else {
                LinkFlags::empty()
            },
            ..LinkHeader::default()
        };
        let mut msg = LinkMessage::default();
        msg.header = header;
        msg.attributes.push(LinkAttribute::IfName(name.to_string()));
        if let Some(m) = master {
            msg.attributes.push(LinkAttribute::Controller(m));
        }
        if let Some(bytes) = mac {
            msg.attributes.push(LinkAttribute::Address(bytes.to_vec()));
        }
        let mut data_items: Vec<InfoVxlan> = Vec::new();
        if let Some(v) = vni {
            data_items.push(InfoVxlan::Id(v));
        }
        if let Some(IpAddr::V4(v4)) = local {
            data_items.push(InfoVxlan::Local(v4));
        }
        if let Some(IpAddr::V6(v6)) = local {
            data_items.push(InfoVxlan::Local6(v6));
        }
        let infos = vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(data_items)),
        ];
        msg.attributes.push(LinkAttribute::LinkInfo(infos));
        msg
    }

    #[test]
    fn vrf_message_yields_observation_with_table_id_and_up_flag() {
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vrf_msg(
                11,
                "vrf-blue",
                /*up=*/ true,
                Some(5000),
                Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ),
            &mut out,
        );
        let obs = out
            .vrfs
            .get("vrf-blue")
            .copied()
            .expect("vrf-blue observation");
        assert_eq!(obs.ifindex, 11);
        assert!(obs.up);
        assert_eq!(obs.table_id, 5000);
        // A VRF observation doesn't carry a MAC — the predicate uses
        // the L3 VXLAN's MAC for the Router MAC check.
        assert_eq!(out.vxlans.len(), 0);
    }

    #[test]
    fn vrf_without_iff_up_flag_is_reported_as_down() {
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vrf_msg(11, "vrf-blue", /*up=*/ false, Some(5000), None),
            &mut out,
        );
        let obs = out.vrfs.get("vrf-blue").copied().expect("observation");
        assert!(!obs.up);
    }

    #[test]
    fn vrf_without_table_id_attribute_records_table_zero() {
        // Probe should then report VrfTableIdMismatch{observed:0,…}
        // instead of treating the malformed device as "no VRF".
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vrf_msg(11, "vrf-blue", true, /*table_id_attr=*/ None, None),
            &mut out,
        );
        let obs = out.vrfs.get("vrf-blue").copied().expect("observation");
        assert_eq!(obs.table_id, 0);
    }

    #[test]
    fn binds_table_matches_observed_vrf_master_only() {
        let mut out = IpVrfObservations::default();
        ingest_link_message(&vrf_msg(11, "vrf-blue", true, Some(5000), None), &mut out);
        assert!(out.binds_table(5000));
        assert!(!out.binds_table(5001));
        // An unset IFLA_VRF_TABLE is not a binding.
        assert!(!out.binds_table(0));
    }

    #[test]
    fn vxlan_message_yields_observation_with_vni_local_master_mac() {
        let local = IpAddr::V4("10.0.0.1".parse().unwrap());
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vxlan_msg(
                12,
                "vni5000",
                true,
                Some(5000),
                Some(local),
                Some(11),
                Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ),
            &mut out,
        );
        let obs = out.vxlans.get("vni5000").copied().expect("observation");
        assert_eq!(obs.ifindex, 12);
        assert!(obs.up);
        assert_eq!(obs.vni, 5000);
        assert_eq!(obs.local_vtep_ip, Some(local));
        assert_eq!(obs.master_ifindex, Some(11));
        assert_eq!(
            obs.mac,
            Some(MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]))
        );
    }

    #[test]
    fn vxlan_without_local_attribute_reports_no_local_vtep() {
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vxlan_msg(12, "vni5000", true, Some(5000), None, Some(11), None),
            &mut out,
        );
        let obs = out.vxlans.get("vni5000").copied().expect("observation");
        assert_eq!(obs.local_vtep_ip, None);
        assert_eq!(obs.mac, None);
    }

    #[test]
    fn vxlan_with_ipv6_local_records_v6_variant() {
        let local = IpAddr::V6("2001:db8::1".parse().unwrap());
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vxlan_msg(12, "vni5000", true, Some(5000), Some(local), Some(11), None),
            &mut out,
        );
        let obs = out.vxlans.get("vni5000").copied().expect("observation");
        assert_eq!(obs.local_vtep_ip, Some(local));
    }

    #[test]
    fn vxlan_without_master_attribute_records_none_master() {
        let mut out = IpVrfObservations::default();
        ingest_link_message(
            &vxlan_msg(
                12,
                "vni5000",
                true,
                Some(5000),
                None,
                /*master=*/ None,
                None,
            ),
            &mut out,
        );
        let obs = out.vxlans.get("vni5000").copied().expect("observation");
        assert_eq!(obs.master_ifindex, None);
    }

    #[test]
    fn unrelated_link_kinds_are_ignored() {
        // A bridge or dummy link must not appear in either map, but
        // its ifindex is still part of the complete link inventory.
        let mut msg = LinkMessage::default();
        msg.header.index = 99;
        msg.attributes
            .push(LinkAttribute::IfName("br0".to_string()));
        msg.attributes
            .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
                InfoKind::Bridge,
            )]));
        let mut out = IpVrfObservations::default();
        ingest_link_message(&msg, &mut out);
        assert_eq!(out.vrfs.len(), 0);
        assert_eq!(out.vxlans.len(), 0);
        assert_eq!(out.link_ifindexes, BTreeSet::from([99]));
    }

    #[test]
    fn snapshot_for_returns_none_sides_when_devices_missing() {
        let out = IpVrfObservations::default();
        let snap = out.snapshot_for("vrf-blue", "vni5000");
        assert!(snap.vrf.is_none());
        assert!(snap.l3vxlan.is_none());
    }

    #[test]
    fn snapshot_for_returns_observations_when_both_devices_present() {
        let local = IpAddr::V4("10.0.0.1".parse().unwrap());
        let mut out = IpVrfObservations::default();
        ingest_link_message(&vrf_msg(11, "vrf-blue", true, Some(5000), None), &mut out);
        ingest_link_message(
            &vxlan_msg(
                12,
                "vni5000",
                true,
                Some(5000),
                Some(local),
                Some(11),
                Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ),
            &mut out,
        );
        let snap = out.snapshot_for("vrf-blue", "vni5000");
        let v = snap.vrf.expect("vrf side");
        let l = snap.l3vxlan.expect("l3vxlan side");
        assert_eq!(v.ifindex, 11);
        assert_eq!(l.ifindex, 12);
        assert_eq!(l.master_ifindex, Some(11));
    }

    #[test]
    fn snapshot_for_picks_up_only_the_named_devices() {
        // Two configured IP-VRFs in the same dump — name lookup must
        // route each to its own snapshot.
        let mut out = IpVrfObservations::default();
        ingest_link_message(&vrf_msg(11, "vrf-blue", true, Some(5000), None), &mut out);
        ingest_link_message(&vrf_msg(21, "vrf-red", true, Some(6000), None), &mut out);
        ingest_link_message(
            &vxlan_msg(12, "vni5000", true, Some(5000), None, Some(11), None),
            &mut out,
        );
        ingest_link_message(
            &vxlan_msg(22, "vni6000", true, Some(6000), None, Some(21), None),
            &mut out,
        );

        let blue = out.snapshot_for("vrf-blue", "vni5000");
        let red = out.snapshot_for("vrf-red", "vni6000");
        assert_eq!(blue.vrf.unwrap().ifindex, 11);
        assert_eq!(blue.l3vxlan.unwrap().ifindex, 12);
        assert_eq!(red.vrf.unwrap().ifindex, 21);
        assert_eq!(red.l3vxlan.unwrap().ifindex, 22);
    }

    #[test]
    fn snapshot_with_mismatched_pair_keeps_both_observations_intact() {
        // Operator points l3vxlan_device at vni6000 but the configured
        // vrf_device is vrf-blue. The observation layer doesn't care
        // — it just composes by name. The probe is what decides the
        // master-ifindex mismatch downstream.
        let mut out = IpVrfObservations::default();
        ingest_link_message(&vrf_msg(11, "vrf-blue", true, Some(5000), None), &mut out);
        ingest_link_message(
            &vxlan_msg(
                22,
                "vni6000",
                true,
                Some(6000),
                None,
                /*master=*/ Some(21),
                None,
            ),
            &mut out,
        );
        let snap = out.snapshot_for("vrf-blue", "vni6000");
        assert_eq!(snap.vrf.unwrap().ifindex, 11);
        assert_eq!(snap.l3vxlan.unwrap().master_ifindex, Some(21));
        // The probe (not this layer) will surface L3VxlanNotInVrf
        // because master=21 != configured vrf_ifindex=11.
    }
}

/// LAN-3905 slice 3: the L3 read path is bounded and never publishes an
/// incomplete link inventory.
#[cfg(test)]
mod read_deadline_controls {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;
    use tokio::time::{Duration, timeout};

    const READ_DEADLINE: Duration = Duration::from_secs(30);

    /// Poll `future` once so its request is admitted, then leave it pending.
    async fn poll_once<F: Future + ?Sized>(mut future: Pin<&mut F>) {
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(_) => panic!("read completed before the connection was lost"),
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_link_dump_is_bounded_and_publishes_nothing() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let outcome = timeout(
            READ_DEADLINE * 2,
            dump_ip_vrf_observations(&mut request, Instant::now() + READ_DEADLINE),
        )
        .await
        .expect("silent IP-VRF link dump outlived its deadline");
        assert!(
            matches!(outcome, Err(DataplaneError::Unconfirmed(_))),
            "silent link dump: {outcome:?}"
        );
        drop(connection);
    }

    #[tokio::test(start_paused = true)]
    async fn disconnected_link_dump_does_not_publish_an_inventory() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let mut read = Box::pin(dump_ip_vrf_observations(
            &mut request,
            Instant::now() + READ_DEADLINE,
        ));
        poll_once(read.as_mut()).await;
        drop(connection);
        let outcome = read.await;
        assert!(
            matches!(
                outcome,
                Err(DataplaneError::Unconfirmed(_) | DataplaneError::Io(_))
            ),
            "disconnected link dump published an inventory: {outcome:?}"
        );
    }
}
