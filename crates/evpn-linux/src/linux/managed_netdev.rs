//! ADR-0091 managed-netdev link lifecycle helpers.
//!
//! The reconciler decides when a bridge is desired or safely orphaned.
//! This module owns the Linux netlink mechanics: create the link, apply
//! the durable `IFLA_ALT_IFNAME` ownership stamp, and delete only after a
//! fresh dump proves the expected stamp is still present.

use std::net::IpAddr;

use netlink_packet_route::link::{
    AfSpecBridge, BridgeVlanInfoFlags, BridgeVlanTunnelInfo, InfoVxlan, LinkAttribute, LinkMessage,
    Prop,
};
use rtnetlink::{
    LinkBridge, LinkBridgePort, LinkBridgeVlan, LinkMessageBuilder, LinkUnspec, LinkVlan, LinkVrf,
    LinkVxlan,
};
use rustbgpd_evpn::{
    ManagedL3VxlanNetdevSpec, ManagedSvdVxlanBinding, ManagedSvdVxlanNetdevSpec,
    ManagedVlanUpperNetdevSpec, ManagedVrfNetdevSpec, ManagedVxlanNetdevSpec,
    parse_ownership_stamp,
};

use crate::dataplane::DataplaneOp;
use crate::error::DataplaneError;

use super::links::{self, BridgeLink};
use super::request::{FdbRequest, LinkWrite};
use crate::snapshot::{
    KernelVlanUpperLinkInfo, KernelVrfLinkInfo, KernelVxlanLinkInfo, svd_tunnel_bindings,
    svd_vlan_bindings_present, vlan_rows_contain,
};

const ERRNO_EEXIST: i32 = libc::EEXIST;
const ERRNO_ENODEV: i32 = libc::ENODEV;
const ERRNO_ENOENT: i32 = libc::ENOENT;

pub(super) async fn apply_managed_netdev_op(
    dp: &mut super::LinuxDataplane,
    op: &DataplaneOp,
) -> Option<Result<(), DataplaneError>> {
    let request = &mut dp.fdb_request;
    match op {
        DataplaneOp::CreateManagedBridge {
            name,
            vlan_filtering,
            ownership_stamp,
        } => Some(create_bridge(request, name, *vlan_filtering, ownership_stamp).await),
        DataplaneOp::RemoveManagedBridge {
            name,
            ownership_stamp,
        } => Some(remove_bridge(request, name, ownership_stamp).await),
        DataplaneOp::CreateManagedVxlan {
            name,
            spec,
            ownership_stamp,
        } => Some(create_vxlan(request, &dp.link_cache, name, spec, ownership_stamp).await),
        DataplaneOp::RemoveManagedVxlan {
            name,
            ownership_stamp,
        } => Some(remove_vxlan(request, name, ownership_stamp).await),
        DataplaneOp::CreateManagedSvdVxlan {
            name,
            spec,
            ownership_stamp,
        } => Some(create_svd_vxlan(request, &dp.link_cache, name, spec, ownership_stamp).await),
        DataplaneOp::RemoveManagedSvdVxlan {
            name,
            ownership_stamp,
        } => Some(remove_svd_vxlan(request, name, ownership_stamp).await),
        DataplaneOp::CreateManagedVrf {
            name,
            spec,
            ownership_stamp,
        } => Some(create_vrf(request, name, spec, ownership_stamp).await),
        DataplaneOp::RemoveManagedVrf {
            name,
            ownership_stamp,
        } => Some(remove_vrf(request, name, ownership_stamp).await),
        DataplaneOp::CreateManagedL3Vxlan {
            name,
            spec,
            ownership_stamp,
        } => Some(create_l3vxlan(request, &dp.link_cache, name, spec, ownership_stamp).await),
        DataplaneOp::RemoveManagedL3Vxlan {
            name,
            ownership_stamp,
        } => Some(remove_l3vxlan(request, name, ownership_stamp).await),
        DataplaneOp::CreateManagedVlanUpper {
            name,
            spec,
            ownership_stamp,
        } => Some(create_vlan_upper(request, &dp.link_cache, name, spec, ownership_stamp).await),
        DataplaneOp::RemoveManagedVlanUpper {
            name,
            ownership_stamp,
        } => Some(remove_vlan_upper(request, name, ownership_stamp).await),
        _ => None,
    }
}

async fn create_bridge(
    request: &mut FdbRequest,
    name: &str,
    vlan_filtering: bool,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_bridge_state(request, name).await?;
    if let Some(bridge) = fresh.bridge.as_ref() {
        return adopt_existing_bridge(request, name, bridge, vlan_filtering, ownership_stamp).await;
    }
    if fresh.name_exists {
        return Err(foreign_link_collision(name));
    }

    let created = add_link(
        request,
        LinkBridge::new(name).vlan_filtering(vlan_filtering).build(),
        "managed bridge create",
    )
    .await?;

    fresh = fresh_bridge_state(request, name).await?;
    let Some(bridge) = fresh.bridge.as_ref() else {
        return if fresh.name_exists {
            Err(foreign_link_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed bridge {name} vanished after create"
            )))
        };
    };

    if !created || bridge.altnames.iter().any(|alt| alt == ownership_stamp) {
        return adopt_existing_bridge(request, name, bridge, vlan_filtering, ownership_stamp).await;
    }

    let stamped_ifindex = bridge.ifindex;
    let stamp_unconfirmed = stamp_or_roll_back(
        request,
        stamped_ifindex,
        name,
        ownership_stamp,
        "managed bridge",
        "managed bridge altname stamp",
    )
    .await?;

    let fresh = match fresh_bridge_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(bridge) = fresh.bridge else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return if fresh.name_exists {
            Err(foreign_link_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed bridge {name} vanished after stamp"
            )))
        };
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        bridge.ifindex,
        &bridge.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed bridge",
    )
    .await?;
    adopt_existing_bridge(request, name, &bridge, vlan_filtering, ownership_stamp).await
}

/// LAN-2894: adopt an exactly-ours bridge and raise it when it is
/// administratively down. Admin state is not a protected attribute
/// (ADR-0091 Decision 3), so a down link whose stamp and attributes match
/// is ours to bring up, like the VLAN upper (LAN-290).
async fn adopt_existing_bridge(
    request: &mut FdbRequest,
    name: &str,
    bridge: &BridgeLink,
    vlan_filtering: bool,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_bridge_stamp_and_attrs(name, bridge, vlan_filtering, ownership_stamp)?;
    if bridge.up {
        return Ok(());
    }
    set_link_up(request, bridge.ifindex, "managed bridge set up")
        .await
        .map_err(retryable_completion)?;
    let fresh = fresh_bridge_state(request, name).await?;
    let Some(bridge) = fresh.bridge else {
        return Err(transient_link_race(format!(
            "managed bridge {name} vanished after set up"
        )));
    };
    ensure_exact_owned_bridge(name, &bridge, vlan_filtering, ownership_stamp)
}

async fn remove_bridge(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = links::bridge_reap_inventory(request).await?;
    let Some(bridge) = fresh.bridges.get(name) else {
        return Ok(());
    };
    ensure_exact_stamp(name, bridge, ownership_stamp)?;
    // A late attachment invalidates the plan, not the removal forever.
    // DELLINK has no atomic "if empty" predicate; keep this the last read.
    if let Some(child) = fresh
        .master_slaves_by_name
        .get(name)
        .and_then(|names| names.first())
    {
        return Err(transient_link_race(format!(
            "managed bridge {name} still in use by {child}"
        )));
    }

    del_link(request, bridge.ifindex, "managed bridge remove").await
}

async fn create_vxlan(
    request: &mut FdbRequest,
    planned: &super::SharedLinkCache,
    name: &str,
    spec: &ManagedVxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_vxlan_state(request, name).await?;
    if let Some(vxlan) = fresh.vxlan.as_ref() {
        return adopt_existing_vxlan(request, name, vxlan, spec, ownership_stamp).await;
    }
    if fresh.name_exists {
        return Err(foreign_vxlan_collision(name));
    }

    let Some(bridge_ifindex) = fresh.bridges.get(&spec.bridge).map(|b| b.ifindex) else {
        return Err(missing_parent(
            planned,
            &fresh.all_link_names,
            "VXLAN",
            name,
            "bridge",
            &spec.bridge,
        )
        .await);
    };

    let mut builder = LinkVxlan::new(name, spec.vni)
        .port(spec.dstport)
        .learning(false)
        .controller(bridge_ifindex)
        .up();
    builder = match spec.local_ip {
        IpAddr::V4(addr) => builder.local(addr),
        IpAddr::V6(addr) => builder.local6(addr),
    };

    let created = add_link(request, builder.build(), "managed VXLAN create").await?;

    fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        return if fresh.name_exists {
            Err(foreign_vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed VXLAN {name} vanished after create"
            )))
        };
    };

    if !created || vxlan.altnames.iter().any(|alt| alt == ownership_stamp) {
        return adopt_existing_vxlan(request, name, vxlan, spec, ownership_stamp).await;
    }

    let stamped_ifindex = vxlan.ifindex;
    let stamp_unconfirmed = stamp_or_roll_back(
        request,
        stamped_ifindex,
        name,
        ownership_stamp,
        "managed VXLAN",
        "managed VXLAN altname stamp",
    )
    .await?;

    let fresh = match fresh_vxlan_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(vxlan) = fresh.vxlan else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return if fresh.name_exists {
            Err(foreign_vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed VXLAN {name} vanished after stamp"
            )))
        };
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        vxlan.ifindex,
        &vxlan.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed VXLAN",
    )
    .await?;
    adopt_existing_vxlan(request, name, &vxlan, spec, ownership_stamp).await
}

/// LAN-2894: adopt an exactly-ours fixed-VNI VXLAN and raise it when it is
/// administratively down; see [`adopt_existing_bridge`].
async fn adopt_existing_vxlan(
    request: &mut FdbRequest,
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedVxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_vxlan_stamp_and_attrs(name, vxlan, spec, ownership_stamp)?;
    if vxlan.up {
        return Ok(());
    }
    set_link_up(request, vxlan.ifindex, "managed VXLAN set up")
        .await
        .map_err(retryable_completion)?;
    let fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan else {
        return Err(transient_link_race(format!(
            "managed VXLAN {name} vanished after set up"
        )));
    };
    ensure_exact_owned_vxlan(name, &vxlan, spec, ownership_stamp)
}

async fn remove_vxlan(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan else {
        if fresh.interrupted {
            return Err(transient_link_race(format!(
                "managed VXLAN {name} link dump was interrupted"
            )));
        }
        return Ok(());
    };
    ensure_exact_vxlan_stamp(name, &vxlan, ownership_stamp)?;

    del_link(request, vxlan.ifindex, "managed VXLAN remove").await
}

#[expect(
    clippy::too_many_lines,
    reason = "create, stamp, stamp confirmation and binding convergence stay in one ordered sequence"
)]
async fn create_svd_vxlan(
    request: &mut FdbRequest,
    planned: &super::SharedLinkCache,
    name: &str,
    spec: &ManagedSvdVxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_vxlan_state(request, name).await?;
    if let Some(vxlan) = fresh.vxlan.as_ref() {
        return ensure_svd_vxlan_converged(
            request,
            name,
            vxlan,
            spec,
            ownership_stamp,
            &fresh.bridges,
        )
        .await;
    }
    if fresh.name_exists {
        return Err(foreign_svd_vxlan_collision(name));
    }

    let Some(bridge_ifindex) = fresh.bridges.get(&spec.bridge).map(|b| b.ifindex) else {
        return Err(missing_parent(
            planned,
            &fresh.all_link_names,
            "SVD VXLAN",
            name,
            "bridge",
            &spec.bridge,
        )
        .await);
    };

    let mut builder = LinkMessageBuilder::<LinkVxlan>::new(name)
        .port(spec.dstport)
        .learning(false)
        .collect_metadata(true)
        .append_info_data(InfoVxlan::Vnifilter(true))
        .controller(bridge_ifindex)
        .up();
    builder = match spec.local_ip {
        Some(IpAddr::V4(addr)) => builder.local(addr),
        Some(IpAddr::V6(addr)) => builder.local6(addr),
        None => builder,
    };

    let created = add_link(request, builder.build(), "managed SVD VXLAN create").await?;

    fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        return if fresh.name_exists {
            Err(foreign_svd_vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed SVD VXLAN {name} vanished after create"
            )))
        };
    };

    if !created {
        return ensure_svd_vxlan_converged(
            request,
            name,
            vxlan,
            spec,
            ownership_stamp,
            &fresh.bridges,
        )
        .await;
    }
    let stamped_ifindex = vxlan.ifindex;
    let stamp_unconfirmed = if vxlan.altnames.iter().any(|alt| alt == ownership_stamp) {
        None
    } else {
        stamp_or_roll_back(
            request,
            stamped_ifindex,
            name,
            ownership_stamp,
            "managed SVD VXLAN",
            "managed SVD VXLAN altname stamp",
        )
        .await?
    };

    fresh = match fresh_vxlan_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return if fresh.name_exists {
            Err(foreign_svd_vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed SVD VXLAN {name} vanished after stamp"
            )))
        };
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        vxlan.ifindex,
        &vxlan.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed SVD VXLAN",
    )
    .await?;
    ensure_svd_vxlan_converged(request, name, vxlan, spec, ownership_stamp, &fresh.bridges).await
}

async fn ensure_svd_vxlan_converged(
    request: &mut FdbRequest,
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedSvdVxlanNetdevSpec,
    ownership_stamp: &str,
    bridges: &std::collections::HashMap<String, BridgeLink>,
) -> Result<(), DataplaneError> {
    ensure_exact_owned_svd_vxlan(name, vxlan, spec, ownership_stamp, bridges)?;
    // Completion steps past this point run on a link that provably
    // carries our exact stamp; failures are retried, never suppressed.
    ensure_svd_vlan_bindings(request, name, vxlan.ifindex, spec, bridges)
        .await
        .map_err(retryable_completion)?;
    let fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        return Err(transient_link_race(format!(
            "managed SVD VXLAN {name} vanished after bridge VLAN ensure"
        )));
    };
    ensure_exact_owned_svd_vxlan(name, vxlan, spec, ownership_stamp, &fresh.bridges)?;
    ensure_svd_vlan_bindings_observed(name, vxlan, spec, &fresh.bridges)
        .map_err(retryable_completion)?;
    // LAN-2951: raise an exactly-ours SVD VXLAN that is administratively
    // down; see [`adopt_existing_bridge`].
    if vxlan.up {
        return Ok(());
    }
    set_link_up(request, vxlan.ifindex, "managed SVD VXLAN set up")
        .await
        .map_err(retryable_completion)?;
    let fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        return Err(transient_link_race(format!(
            "managed SVD VXLAN {name} vanished after set up"
        )));
    };
    ensure_exact_owned_svd_vxlan(name, vxlan, spec, ownership_stamp, &fresh.bridges)
}

async fn ensure_svd_vlan_bindings(
    request: &mut FdbRequest,
    name: &str,
    vxlan_ifindex: u32,
    spec: &ManagedSvdVxlanNetdevSpec,
    bridges: &std::collections::HashMap<String, BridgeLink>,
) -> Result<(), DataplaneError> {
    let bridge = bridges.get(&spec.bridge).ok_or_else(|| {
        unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} bridge {} is not observable after create",
            spec.bridge
        ))
    })?;
    request
        .write_link_with(
            LinkWrite::SetPort,
            LinkBridgePort::new(vxlan_ifindex).vlan_tunnel(true).build(),
            |err| classify_link_apply_error(err, "managed SVD VXLAN vlan_tunnel enable"),
        )
        .await?;

    if let Some(port) = bridge
        .port_vlan_inventory
        .iter()
        .find(|port| port.ifindex == vxlan_ifindex)
    {
        let observed = svd_tunnel_bindings(&port.vlan_tunnels).ok_or_else(|| {
            unsafe_managed_svd_vxlan(format!(
                "managed SVD VXLAN {name} has an invalid tunnel mapping inventory"
            ))
        })?;
        for row in observed {
            let (vid, vni) = (row.bridge_vlan, row.vni);
            if spec
                .bindings
                .iter()
                .any(|binding| binding.bridge_vlan == vid && binding.vni == vni)
            {
                continue;
            }
            let removed = !spec
                .bindings
                .iter()
                .any(|binding| binding.bridge_vlan == vid);
            // Only an old tunnel binding establishes ownership of a bridge-self VLAN.
            if removed
                && !bridge.port_vlan_inventory.iter().any(|other| {
                    other.ifindex != vxlan_ifindex && vlan_rows_contain(&other.vlans, vid)
                })
            {
                delete_svd_vlan(request, bridge.ifindex, vid, true).await?;
            }
            request
                .write_link_with(
                    LinkWrite::Delete,
                    LinkBridgeVlan::new(vxlan_ifindex)
                        .append_af_spec(AfSpecBridge::VlanTunnelInfo(vec![
                            BridgeVlanTunnelInfo::Id(vni),
                            BridgeVlanTunnelInfo::Vid(vid),
                            BridgeVlanTunnelInfo::Flags(BridgeVlanInfoFlags::empty()),
                        ]))
                        .build(),
                    |err| classify_link_apply_error(err, "managed SVD VXLAN tunnel mapping delete"),
                )
                .await?;
        }
        // Membership on the exactly stamped SVD belongs to this manager, including
        // the kernel's initial default VLAN; leave unrelated bridge-self rows alone.
        for vid in 1..=4094 {
            if vlan_rows_contain(&port.vlans, vid)
                && !spec
                    .bindings
                    .iter()
                    .any(|binding| binding.bridge_vlan == vid)
            {
                delete_svd_vlan(request, vxlan_ifindex, vid, false).await?;
            }
        }
    }
    for binding in &spec.bindings {
        ensure_svd_binding(request, bridge.ifindex, vxlan_ifindex, *binding).await?;
    }
    Ok(())
}

async fn delete_svd_vlan(
    request: &mut FdbRequest,
    ifindex: u32,
    vid: u16,
    bridge_self: bool,
) -> Result<(), DataplaneError> {
    let mut vlan = LinkBridgeVlan::new(ifindex).vlan(vid, BridgeVlanInfoFlags::empty());
    if bridge_self {
        vlan = vlan.bridge_self();
    }
    match request
        .send_link_write(LinkWrite::Delete, vlan.build())
        .await?
    {
        Ok(()) => Ok(()),
        Err(err) if is_errno(&err, ERRNO_ENOENT) => Ok(()),
        Err(err) => Err(classify_link_apply_error(&err, "managed SVD VLAN delete")),
    }
}

async fn ensure_svd_binding(
    request: &mut FdbRequest,
    bridge_ifindex: u32,
    vxlan_ifindex: u32,
    binding: ManagedSvdVxlanBinding,
) -> Result<(), DataplaneError> {
    let vlan_flags = BridgeVlanInfoFlags::empty();
    request
        .write_link_with(
            LinkWrite::SetLink,
            LinkBridgeVlan::new(bridge_ifindex)
                .bridge_self()
                .vlan(binding.bridge_vlan, vlan_flags)
                .build(),
            |err| classify_link_apply_error(err, "managed SVD bridge VLAN add"),
        )
        .await?;
    request
        .write_link_with(
            LinkWrite::SetLink,
            LinkBridgeVlan::new(vxlan_ifindex)
                .vlan(binding.bridge_vlan, vlan_flags)
                .build(),
            |err| classify_link_apply_error(err, "managed SVD VXLAN VLAN add"),
        )
        .await?;
    let added = request
        .send_link_write(
            LinkWrite::SetLink,
            LinkBridgeVlan::new(vxlan_ifindex)
                .append_af_spec(AfSpecBridge::VlanTunnelInfo(vec![
                    BridgeVlanTunnelInfo::Id(binding.vni),
                    BridgeVlanTunnelInfo::Vid(binding.bridge_vlan),
                    BridgeVlanTunnelInfo::Flags(vlan_flags),
                ]))
                .build(),
        )
        .await?;
    settle_svd_tunnel_add(added, binding, || {
        super::vlan_tunnel::dump_port_vlans(vxlan_ifindex)
    })
    .await
}

/// `EEXIST` on a tunnel-mapping add is success only when a fresh
/// target-scoped dump shows the exact desired (vid, vni).
///
/// This runs after earlier writes in `CreateManagedSvdVxlan`, so an
/// unanswered VLAN db read reports [`DataplaneError::Unconfirmed`] to keep
/// the pass stopped and mark the operation's outcome unknown.
pub(crate) async fn settle_svd_tunnel_add<Dump>(
    added: Result<(), rtnetlink::Error>,
    binding: ManagedSvdVxlanBinding,
    dump: impl FnOnce() -> Dump,
) -> Result<(), DataplaneError>
where
    Dump: std::future::Future<Output = Result<Vec<super::vlan_tunnel::VlanEntry>, DataplaneError>>,
{
    match added {
        Ok(()) => Ok(()),
        Err(err) if is_errno(&err, ERRNO_EEXIST) => {
            let entries = dump().await.map_err(|err| match err {
                DataplaneError::Unanswered(detail) => DataplaneError::Unconfirmed(detail),
                other => other,
            })?;
            if super::vlan_tunnel::entries_map_vlan_to_tunnel(
                &entries,
                binding.bridge_vlan,
                binding.vni,
            ) {
                Ok(())
            } else {
                Err(transient_link_race(
                    "managed SVD VXLAN tunnel mapping EEXIST without the desired binding"
                        .to_string(),
                ))
            }
        }
        Err(err) => Err(classify_link_apply_error(
            &err,
            "managed SVD VXLAN tunnel mapping add",
        )),
    }
}

async fn remove_svd_vxlan(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = fresh_vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan else {
        if fresh.interrupted {
            return Err(transient_link_race(format!(
                "managed SVD VXLAN {name} link dump was interrupted"
            )));
        }
        return Ok(());
    };
    ensure_exact_svd_vxlan_stamp(name, &vxlan, ownership_stamp)?;

    del_link(request, vxlan.ifindex, "managed SVD VXLAN remove").await
}

async fn create_vrf(
    request: &mut FdbRequest,
    name: &str,
    spec: &ManagedVrfNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_vrf_state(request, name).await?;
    if let Some(vrf) = fresh.vrf.as_ref() {
        return adopt_existing_vrf(request, name, vrf, spec, ownership_stamp).await;
    }
    if fresh.name_exists {
        return Err(foreign_vrf_collision(name));
    }

    let created = add_link(
        request,
        LinkVrf::new(name, spec.table_id).up().build(),
        "managed VRF create",
    )
    .await?;

    fresh = fresh_vrf_state(request, name).await?;
    let Some(vrf) = fresh.vrf.as_ref() else {
        return if fresh.name_exists {
            Err(foreign_vrf_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed VRF {name} vanished after create"
            )))
        };
    };

    if !created || vrf.altnames.iter().any(|alt| alt == ownership_stamp) {
        return adopt_existing_vrf(request, name, vrf, spec, ownership_stamp).await;
    }

    let stamped_ifindex = vrf.ifindex;
    let stamp_unconfirmed = stamp_or_roll_back(
        request,
        stamped_ifindex,
        name,
        ownership_stamp,
        "managed VRF",
        "managed VRF altname stamp",
    )
    .await?;

    let fresh = match fresh_vrf_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(vrf) = fresh.vrf else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return if fresh.name_exists {
            Err(foreign_vrf_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed VRF {name} vanished after stamp"
            )))
        };
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        vrf.ifindex,
        &vrf.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed VRF",
    )
    .await?;
    ensure_exact_owned_vrf(name, &vrf, spec, ownership_stamp)
}

async fn remove_vrf(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = fresh_vrf_state(request, name).await?;
    if fresh.interrupted {
        return Err(transient_link_race(format!(
            "managed VRF {name} link dump was interrupted; refusing removal"
        )));
    }
    let Some(vrf) = fresh.vrf else {
        return Ok(());
    };
    ensure_exact_vrf_stamp(name, &vrf, ownership_stamp)?;
    if !fresh.slave_names.is_empty() {
        return Err(transient_link_race(format!(
            "managed VRF {name} cannot be removed while slave link(s) remain attached: {:?}",
            fresh.slave_names
        )));
    }

    del_link(request, vrf.ifindex, "managed VRF remove").await
}

/// LAN-2951: adopt an exactly-ours VRF and raise it when it is
/// administratively down; see [`adopt_existing_bridge`]. Every protected
/// attribute is checked before the link is raised.
async fn adopt_existing_vrf(
    request: &mut FdbRequest,
    name: &str,
    vrf: &KernelVrfLinkInfo,
    spec: &ManagedVrfNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    if vrf.up {
        return ensure_exact_owned_vrf(name, vrf, spec, ownership_stamp);
    }
    let mut raised = vrf.clone();
    raised.up = true;
    ensure_exact_owned_vrf(name, &raised, spec, ownership_stamp)?;
    set_link_up(request, vrf.ifindex, "managed VRF set up")
        .await
        .map_err(retryable_completion)?;
    let Some(vrf) = fresh_vrf_state(request, name).await?.vrf else {
        return Err(transient_link_race(format!(
            "managed VRF {name} vanished after set up"
        )));
    };
    ensure_exact_owned_vrf(name, &vrf, spec, ownership_stamp)
}

async fn create_l3vxlan(
    request: &mut FdbRequest,
    planned: &super::SharedLinkCache,
    name: &str,
    spec: &ManagedL3VxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_l3vxlan_state(request, name).await?;
    if let Some(vxlan) = fresh.vxlan.as_ref() {
        return adopt_existing_l3vxlan(request, name, vxlan, spec, ownership_stamp).await;
    }
    if fresh.name_exists {
        return Err(foreign_l3vxlan_collision(name));
    }

    let Some(vrf_ifindex) = fresh.vrfs.get(&spec.vrf).map(|v| v.ifindex) else {
        return Err(missing_parent(
            planned,
            &fresh.all_link_names,
            "L3VXLAN",
            name,
            "VRF",
            &spec.vrf,
        )
        .await);
    };

    let mut builder = LinkVxlan::new(name, spec.vni)
        .port(spec.dstport)
        .learning(false)
        .controller(vrf_ifindex)
        .address(spec.router_mac.octets().to_vec())
        .up();
    builder = match spec.local_ip {
        IpAddr::V4(addr) => builder.local(addr),
        IpAddr::V6(addr) => builder.local6(addr),
    };

    let created = add_link(request, builder.build(), "managed L3VXLAN create").await?;

    fresh = fresh_l3vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan.as_ref() else {
        return if fresh.name_exists {
            Err(foreign_l3vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed L3VXLAN {name} vanished after create"
            )))
        };
    };

    if !created || vxlan.altnames.iter().any(|alt| alt == ownership_stamp) {
        return adopt_existing_l3vxlan(request, name, vxlan, spec, ownership_stamp).await;
    }

    let stamped_ifindex = vxlan.ifindex;
    let stamp_unconfirmed = stamp_or_roll_back(
        request,
        stamped_ifindex,
        name,
        ownership_stamp,
        "managed L3VXLAN",
        "managed L3VXLAN altname stamp",
    )
    .await?;

    let fresh = match fresh_l3vxlan_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(vxlan) = fresh.vxlan else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return if fresh.name_exists {
            Err(foreign_l3vxlan_collision(name))
        } else {
            Err(transient_link_race(format!(
                "managed L3VXLAN {name} vanished after stamp"
            )))
        };
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        vxlan.ifindex,
        &vxlan.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed L3VXLAN",
    )
    .await?;
    ensure_exact_owned_l3vxlan(name, &vxlan, spec, ownership_stamp)
}

async fn remove_l3vxlan(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = fresh_l3vxlan_state(request, name).await?;
    let Some(vxlan) = fresh.vxlan else {
        if fresh.interrupted {
            return Err(transient_link_race(format!(
                "managed L3VXLAN {name} link dump was interrupted"
            )));
        }
        return Ok(());
    };
    ensure_exact_vxlan_stamp(name, &vxlan, ownership_stamp)?;

    del_link(request, vxlan.ifindex, "managed L3VXLAN remove").await
}

/// LAN-2951: adopt an exactly-ours L3VXLAN and raise it when it is
/// administratively down; see [`adopt_existing_vrf`].
async fn adopt_existing_l3vxlan(
    request: &mut FdbRequest,
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedL3VxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    if vxlan.up {
        return ensure_exact_owned_l3vxlan(name, vxlan, spec, ownership_stamp);
    }
    let mut raised = vxlan.clone();
    raised.up = true;
    ensure_exact_owned_l3vxlan(name, &raised, spec, ownership_stamp)?;
    set_link_up(request, vxlan.ifindex, "managed L3VXLAN set up")
        .await
        .map_err(retryable_completion)?;
    let Some(vxlan) = fresh_l3vxlan_state(request, name).await?.vxlan else {
        return Err(transient_link_race(format!(
            "managed L3VXLAN {name} vanished after set up"
        )));
    };
    ensure_exact_owned_l3vxlan(name, &vxlan, spec, ownership_stamp)
}

async fn create_vlan_upper(
    request: &mut FdbRequest,
    planned: &super::SharedLinkCache,
    name: &str,
    spec: &ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let mut fresh = fresh_vlan_upper_state(request, name).await?;
    if let Some(link) = fresh.vlan_upper.as_ref() {
        return adopt_existing_vlan_upper(request, name, link, spec, ownership_stamp).await;
    }
    if fresh.name_exists {
        return Err(foreign_vlan_upper_collision(name));
    }

    let Some(bridge_ifindex) = fresh.bridges.get(&spec.bridge).map(|b| b.ifindex) else {
        return Err(missing_parent(
            planned,
            &fresh.all_link_names,
            "VLAN upper",
            name,
            "bridge",
            &spec.bridge,
        )
        .await);
    };

    let created = add_link(
        request,
        LinkVlan::new(name, bridge_ifindex, spec.vlan).build(),
        "managed VLAN upper create",
    )
    .await?;

    fresh = fresh_vlan_upper_state(request, name).await?;
    let Some(link) = fresh.vlan_upper.as_ref() else {
        return Err(missing_vlan_upper_after(name, &fresh, "create"));
    };

    if !created {
        return adopt_existing_vlan_upper(request, name, link, spec, ownership_stamp).await;
    }
    if let Err(err) = ensure_vlan_upper_attrs(name, link, spec) {
        if let Some(unconfirmed) =
            rollback_unstamped_create(request, link.ifindex, name, "managed VLAN upper").await
        {
            return Err(unconfirmed);
        }
        return Err(err);
    }
    let stamped_ifindex = link.ifindex;
    let stamp_unconfirmed = if link.altnames.iter().any(|alt| alt == ownership_stamp) {
        None
    } else {
        stamp_or_roll_back(
            request,
            stamped_ifindex,
            name,
            ownership_stamp,
            "managed VLAN upper",
            "managed VLAN upper altname stamp",
        )
        .await?
    };
    let fresh = match fresh_vlan_upper_state(request, name).await {
        Ok(fresh) => fresh,
        Err(err) => return Err(stamp_unconfirmed.unwrap_or(err)),
    };
    let Some(link) = fresh.vlan_upper.as_ref() else {
        if let Some(unconfirmed) = stamp_unconfirmed {
            return Err(unconfirmed);
        }
        return Err(missing_vlan_upper_after(name, &fresh, "stamp"));
    };
    ensure_stamp_landed_or_roll_back(
        request,
        stamped_ifindex,
        link.ifindex,
        &link.altnames,
        fresh.interrupted,
        stamp_unconfirmed,
        name,
        ownership_stamp,
        "managed VLAN upper",
    )
    .await?;
    adopt_existing_vlan_upper(request, name, link, spec, ownership_stamp).await
}

async fn adopt_existing_vlan_upper(
    request: &mut FdbRequest,
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    spec: &ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_vlan_upper_stamp_and_attrs(name, link, spec, ownership_stamp)?;
    ensure_vlan_upper_up_and_owned(request, name, link, spec, ownership_stamp).await
}

async fn ensure_vlan_upper_up_and_owned(
    request: &mut FdbRequest,
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    spec: &ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    if link.up {
        return ensure_exact_owned_vlan_upper(name, link, spec, ownership_stamp);
    }
    // Stamp + attrs were verified above; a set-up failure is our own
    // incomplete state — keep it retryable, never permanently suppressed.
    set_link_up(request, link.ifindex, "managed VLAN upper set up")
        .await
        .map_err(retryable_completion)?;
    let fresh = fresh_vlan_upper_state(request, name).await?;
    let Some(link) = fresh.vlan_upper.as_ref() else {
        return Err(missing_vlan_upper_after(name, &fresh, "set up"));
    };
    ensure_exact_owned_vlan_upper(name, link, spec, ownership_stamp)
}

fn missing_vlan_upper_after(
    name: &str,
    fresh: &FreshVlanUpperState,
    action: &str,
) -> DataplaneError {
    if fresh.name_exists {
        foreign_vlan_upper_collision(name)
    } else {
        transient_link_race(format!("managed VLAN upper {name} vanished after {action}"))
    }
}

async fn remove_vlan_upper(
    request: &mut FdbRequest,
    name: &str,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let fresh = fresh_vlan_upper_state(request, name).await?;
    let Some(link) = fresh.vlan_upper else {
        if fresh.interrupted {
            return Err(transient_link_race(format!(
                "managed VLAN upper {name} link dump was interrupted"
            )));
        }
        return Ok(());
    };
    ensure_exact_vlan_upper_stamp(name, &link, ownership_stamp)?;
    if link.lower_ifindex.is_none() || link.bridge.is_none() || link.vlan.is_none() {
        return Err(unsafe_managed_vlan_upper(format!(
            "managed VLAN upper {name} cannot be removed: lower bridge or VLAN id is not observable"
        )));
    }

    del_link(request, link.ifindex, "managed VLAN upper remove").await
}

struct FreshBridgeState {
    bridge: Option<BridgeLink>,
    name_exists: bool,
    interrupted: bool,
}

struct FreshVxlanState {
    vxlan: Option<KernelVxlanLinkInfo>,
    bridges: std::collections::HashMap<String, BridgeLink>,
    all_link_names: crate::snapshot::LinkInventory,
    name_exists: bool,
    interrupted: bool,
}

struct FreshVrfState {
    vrf: Option<KernelVrfLinkInfo>,
    slave_names: Vec<String>,
    name_exists: bool,
    interrupted: bool,
}

struct FreshL3VxlanState {
    vxlan: Option<KernelVxlanLinkInfo>,
    vrfs: std::collections::HashMap<String, KernelVrfLinkInfo>,
    all_link_names: crate::snapshot::LinkInventory,
    name_exists: bool,
    interrupted: bool,
}

struct FreshVlanUpperState {
    vlan_upper: Option<KernelVlanUpperLinkInfo>,
    bridges: std::collections::HashMap<String, BridgeLink>,
    all_link_names: crate::snapshot::LinkInventory,
    name_exists: bool,
    interrupted: bool,
}

async fn fresh_bridge_state(
    request: &mut FdbRequest,
    name: &str,
) -> Result<FreshBridgeState, DataplaneError> {
    let cache = links::dump_pass_links(request).await?;
    Ok(FreshBridgeState {
        bridge: cache.bridges.get(name).cloned(),
        name_exists: cache.all_link_names.contains_key(name),
        interrupted: cache.link_dump_interrupted,
    })
}

async fn fresh_vxlan_state(
    request: &mut FdbRequest,
    name: &str,
) -> Result<FreshVxlanState, DataplaneError> {
    let cache = links::dump_pass_links(request).await?;
    Ok(FreshVxlanState {
        vxlan: cache.vxlan_links.get(name).cloned(),
        bridges: cache.bridges,
        all_link_names: cache.all_link_names.clone(),
        name_exists: cache.all_link_names.contains_key(name),
        interrupted: cache.link_dump_interrupted,
    })
}

async fn fresh_vrf_state(
    request: &mut FdbRequest,
    name: &str,
) -> Result<FreshVrfState, DataplaneError> {
    let cache = links::dump_pass_links(request).await?;
    Ok(FreshVrfState {
        vrf: cache.vrfs.get(name).cloned(),
        slave_names: cache
            .master_slaves_by_name
            .get(name)
            .cloned()
            .unwrap_or_default(),
        name_exists: cache.all_link_names.contains_key(name),
        interrupted: cache.link_dump_interrupted,
    })
}

async fn fresh_l3vxlan_state(
    request: &mut FdbRequest,
    name: &str,
) -> Result<FreshL3VxlanState, DataplaneError> {
    let cache = links::dump_pass_links(request).await?;
    Ok(FreshL3VxlanState {
        vxlan: cache.vxlan_links.get(name).cloned(),
        vrfs: cache.vrfs,
        all_link_names: cache.all_link_names.clone(),
        name_exists: cache.all_link_names.contains_key(name),
        interrupted: cache.link_dump_interrupted,
    })
}

async fn fresh_vlan_upper_state(
    request: &mut FdbRequest,
    name: &str,
) -> Result<FreshVlanUpperState, DataplaneError> {
    let cache = links::dump_pass_links(request).await?;
    Ok(FreshVlanUpperState {
        vlan_upper: cache.vlan_upper_link_infos.get(name).cloned(),
        bridges: cache.bridges,
        all_link_names: cache.all_link_names.clone(),
        name_exists: cache.all_link_names.contains_key(name),
        interrupted: cache.link_dump_interrupted,
    })
}

fn ensure_exact_owned_bridge(
    name: &str,
    bridge: &BridgeLink,
    vlan_filtering: bool,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_bridge_stamp_and_attrs(name, bridge, vlan_filtering, ownership_stamp)?;
    if !bridge.up {
        return Err(unsafe_managed_bridge(format!(
            "managed bridge {name} is administratively down after apply"
        )));
    }
    Ok(())
}

fn ensure_bridge_stamp_and_attrs(
    name: &str,
    bridge: &BridgeLink,
    vlan_filtering: bool,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_exact_stamp(name, bridge, ownership_stamp)?;
    if bridge.vlan_filtering != vlan_filtering {
        return Err(unsafe_managed_bridge(format!(
            "managed bridge {name} vlan_filtering changed during apply: observed {}, desired {}",
            bridge.vlan_filtering, vlan_filtering
        )));
    }
    Ok(())
}

fn ensure_exact_stamp(
    name: &str,
    bridge: &BridgeLink,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let stamps: Vec<_> = bridge
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name {
        return Ok(());
    }
    Err(unsafe_managed_bridge(format!(
        "managed bridge {name} ownership stamp changed during apply: observed {:?}, expected {ownership_stamp}",
        bridge.altnames
    )))
}

fn ensure_exact_owned_vxlan(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedVxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_vxlan_stamp_and_attrs(name, vxlan, spec, ownership_stamp)?;
    if !vxlan.up {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} is administratively down after apply"
        )));
    }
    Ok(())
}

fn ensure_vxlan_stamp_and_attrs(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedVxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_exact_vxlan_stamp(name, vxlan, ownership_stamp)?;
    if vxlan.vni != Some(spec.vni) {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} VNI changed during apply: observed {:?}, desired {}",
            vxlan.vni, spec.vni
        )));
    }
    if vxlan.local_ip != Some(spec.local_ip) {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} local IP changed during apply: observed {:?}, desired {}",
            vxlan.local_ip, spec.local_ip
        )));
    }
    if vxlan.dstport != Some(spec.dstport) {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} dstport changed during apply: observed {:?}, desired {}",
            vxlan.dstport, spec.dstport
        )));
    }
    if vxlan.learning_disabled != Some(true) {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} learning changed during apply: observed {:?}, desired nolearning",
            vxlan.learning_disabled
        )));
    }
    if vxlan.collect_metadata {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} became collect-metadata/external during apply"
        )));
    }
    if vxlan.vnifilter {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} enabled vnifilter during apply"
        )));
    }
    if vxlan.bridge.as_deref() != Some(spec.bridge.as_str()) {
        return Err(unsafe_managed_vxlan(format!(
            "managed VXLAN {name} bridge attachment changed during apply: observed {:?}, desired {}",
            vxlan.bridge, spec.bridge
        )));
    }
    Ok(())
}

fn ensure_exact_vxlan_stamp(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let stamps: Vec<_> = vxlan
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name {
        return Ok(());
    }
    Err(unsafe_managed_vxlan(format!(
        "managed VXLAN {name} ownership stamp changed during apply: observed {:?}, expected {ownership_stamp}",
        vxlan.altnames
    )))
}

fn ensure_exact_owned_svd_vxlan(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedSvdVxlanNetdevSpec,
    ownership_stamp: &str,
    bridges: &std::collections::HashMap<String, BridgeLink>,
) -> Result<(), DataplaneError> {
    ensure_exact_svd_vxlan_stamp(name, vxlan, ownership_stamp)?;
    if !vxlan.has_no_fixed_vni() {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} has fixed VNI {:?}; desired collect-metadata/external",
            vxlan.vni
        )));
    }
    if vxlan.local_ip != spec.local_ip {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} local IP changed during apply: observed {:?}, desired {:?}",
            vxlan.local_ip, spec.local_ip
        )));
    }
    if vxlan.dstport != Some(spec.dstport) {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} dstport changed during apply: observed {:?}, desired {}",
            vxlan.dstport, spec.dstport
        )));
    }
    if vxlan.learning_disabled != Some(true) {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} learning changed during apply: observed {:?}, desired nolearning",
            vxlan.learning_disabled
        )));
    }
    if !vxlan.collect_metadata {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} disabled collect-metadata/external during apply"
        )));
    }
    if !vxlan.vnifilter {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} disabled vnifilter during apply"
        )));
    }
    if vxlan.bridge.as_deref() != Some(spec.bridge.as_str()) {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} bridge attachment changed during apply: observed {:?}, desired {}",
            vxlan.bridge, spec.bridge
        )));
    }
    if !bridges.contains_key(&spec.bridge) {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} bridge {} is not observable",
            spec.bridge
        )));
    }
    Ok(())
}

fn ensure_exact_svd_vxlan_stamp(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let stamps: Vec<_> = vxlan
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() == 1
        && stamps[0].raw == ownership_stamp
        && stamps[0].name == name
        && stamps[0].class == rustbgpd_evpn::ManagedNetdevClass::SvdVxlan
    {
        return Ok(());
    }
    Err(unsafe_managed_svd_vxlan(format!(
        "managed SVD VXLAN {name} ownership stamp changed during apply: observed {:?}, expected {ownership_stamp}",
        vxlan.altnames
    )))
}

fn ensure_svd_vlan_bindings_observed(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedSvdVxlanNetdevSpec,
    bridges: &std::collections::HashMap<String, BridgeLink>,
) -> Result<(), DataplaneError> {
    let Some(bridge) = bridges.get(&spec.bridge) else {
        return Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} bridge {} is not observable after bridge VLAN ensure",
            spec.bridge
        )));
    };
    if svd_vlan_bindings_present(
        &bridge.vlans,
        &bridge.port_vlan_inventory,
        vxlan.ifindex,
        &vxlan.name,
        &spec.bindings,
    ) {
        Ok(())
    } else {
        Err(unsafe_managed_svd_vxlan(format!(
            "managed SVD VXLAN {name} bridge VLAN/tunnel mappings did not converge"
        )))
    }
}

fn ensure_exact_owned_vrf(
    name: &str,
    vrf: &KernelVrfLinkInfo,
    spec: &ManagedVrfNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_exact_vrf_stamp(name, vrf, ownership_stamp)?;
    if vrf.table_id != Some(spec.table_id) {
        return Err(unsafe_managed_vrf(format!(
            "managed VRF {name} table_id changed during apply: observed {:?}, desired {}",
            vrf.table_id, spec.table_id
        )));
    }
    if !vrf.up {
        return Err(unsafe_managed_vrf(format!(
            "managed VRF {name} is administratively down after apply"
        )));
    }
    Ok(())
}

fn ensure_exact_vrf_stamp(
    name: &str,
    vrf: &KernelVrfLinkInfo,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let stamps: Vec<_> = vrf
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name {
        return Ok(());
    }
    Err(unsafe_managed_vrf(format!(
        "managed VRF {name} ownership stamp changed during apply: observed {:?}, expected {ownership_stamp}",
        vrf.altnames
    )))
}

fn ensure_exact_owned_l3vxlan(
    name: &str,
    vxlan: &KernelVxlanLinkInfo,
    spec: &ManagedL3VxlanNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_exact_vxlan_stamp(name, vxlan, ownership_stamp)?;
    if vxlan.vni != Some(spec.vni) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} VNI changed during apply: observed {:?}, desired {}",
            vxlan.vni, spec.vni
        )));
    }
    if vxlan.local_ip != Some(spec.local_ip) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} local IP changed during apply: observed {:?}, desired {}",
            vxlan.local_ip, spec.local_ip
        )));
    }
    if vxlan.dstport != Some(spec.dstport) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} dstport changed during apply: observed {:?}, desired {}",
            vxlan.dstport, spec.dstport
        )));
    }
    if vxlan.learning_disabled != Some(true) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} learning changed during apply: observed {:?}, desired nolearning",
            vxlan.learning_disabled
        )));
    }
    if vxlan.collect_metadata {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} became collect-metadata/external during apply"
        )));
    }
    if vxlan.vnifilter {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} enabled vnifilter during apply"
        )));
    }
    if vxlan.master.as_deref() != Some(spec.vrf.as_str()) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} VRF attachment changed during apply: observed {:?}, desired {}",
            vxlan.master, spec.vrf
        )));
    }
    if vxlan.mac != Some(spec.router_mac) {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} router MAC changed during apply: observed {:?}, desired {:?}",
            vxlan.mac, spec.router_mac
        )));
    }
    if !vxlan.up {
        return Err(unsafe_managed_l3vxlan(format!(
            "managed L3VXLAN {name} is administratively down after apply"
        )));
    }
    Ok(())
}

fn ensure_exact_owned_vlan_upper(
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    spec: &ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_vlan_upper_stamp_and_attrs(name, link, spec, ownership_stamp)?;
    if !link.up {
        return Err(unsafe_managed_vlan_upper(format!(
            "managed VLAN upper {name} is administratively down after apply"
        )));
    }
    Ok(())
}

fn ensure_vlan_upper_stamp_and_attrs(
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    spec: &ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    ensure_exact_vlan_upper_stamp(name, link, ownership_stamp)?;
    ensure_vlan_upper_attrs(name, link, spec)
}

fn ensure_vlan_upper_attrs(
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    spec: &ManagedVlanUpperNetdevSpec,
) -> Result<(), DataplaneError> {
    if link.bridge.as_deref() != Some(spec.bridge.as_str()) {
        return Err(unsafe_managed_vlan_upper(format!(
            "managed VLAN upper {name} bridge attachment changed during apply: observed {:?}, desired {}",
            link.bridge, spec.bridge
        )));
    }
    if link.vlan != Some(spec.vlan) {
        return Err(unsafe_managed_vlan_upper(format!(
            "managed VLAN upper {name} VLAN changed during apply: observed {:?}, desired {}",
            link.vlan, spec.vlan
        )));
    }
    Ok(())
}

fn ensure_exact_vlan_upper_stamp(
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    ownership_stamp: &str,
) -> Result<(), DataplaneError> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name {
        return Ok(());
    }
    Err(unsafe_managed_vlan_upper(format!(
        "managed VLAN upper {name} ownership stamp changed during apply: observed {:?}, expected {ownership_stamp}",
        link.altnames
    )))
}

/// Best-effort delete of a link this operation just created but failed
/// to stamp. An unstamped link would be classified foreign-present on
/// every later pass — a self-inflicted permanent wedge — so the failed
/// create rolls its own creation back and leaves the kernel as if the
/// create never ran; the next pass retries from absent. Returns
/// `Some(Unconfirmed)` when the rollback delete itself went unanswered
/// so callers stop further writes in the same pass.
async fn rollback_unstamped_create(
    request: &mut FdbRequest,
    ifindex: u32,
    name: &str,
    context: &str,
) -> Option<DataplaneError> {
    match del_link(request, ifindex, "managed link rollback").await {
        Ok(()) => {
            tracing::debug!(name, context, "rolled back unstamped just-created link");
            None
        }
        Err(err) => {
            tracing::warn!(
                name,
                context,
                error = ?err,
                "failed to roll back unstamped just-created link; \
                 it will be reported foreign-present until removed out of band"
            );
            matches!(err, DataplaneError::Unconfirmed(_)).then_some(err)
        }
    }
}

/// What the post-stamp lookup found for a link rustbgpd just created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostStamp {
    /// The link we stamped carries the stamp.
    Owned,
    /// The name now belongs to a different link than the one we created
    /// and stamped: ours was deleted and replaced in between.
    Replaced,
    /// Our link is there without the stamp. The altname add returned
    /// `EEXIST` because another link already holds the stamp.
    StampHeldElsewhere,
}

fn post_stamp_verdict(
    stamped_ifindex: u32,
    live_ifindex: u32,
    altnames: &[String],
    ownership_stamp: &str,
) -> PostStamp {
    if live_ifindex != stamped_ifindex {
        PostStamp::Replaced
    } else if altnames.iter().any(|alt| alt == ownership_stamp) {
        PostStamp::Owned
    } else {
        PostStamp::StampHeldElsewhere
    }
}

/// Confirm the ownership stamp landed on a link rustbgpd just created.
///
/// The stamp step tolerates `EEXIST` from the altname add, which covers
/// a stamp that is already on this link. The kernel returns the same
/// errno when another link already holds that altname, and then this
/// link stays unstamped. An unstamped link reads as foreign and is
/// never reaped, so roll the create back. The failure is transient, so
/// the create resumes on backoff once the conflicting altname is freed.
///
/// Only the link we stamped (`stamped_ifindex`) is ever deleted, and
/// only after a complete (`!interrupted`) link dump confirms the stamp
/// is absent. If the post-stamp lookup by name finds a different link
/// or the dump was interrupted, delete nothing.
#[expect(
    clippy::too_many_arguments,
    reason = "post-stamp confirmation carries the exact ifindex, fresh dump completeness, and unconfirmed outcome"
)]
async fn ensure_stamp_landed_or_roll_back(
    request: &mut FdbRequest,
    stamped_ifindex: u32,
    live_ifindex: u32,
    altnames: &[String],
    interrupted: bool,
    stamp_unconfirmed: Option<DataplaneError>,
    name: &str,
    ownership_stamp: &str,
    context: &str,
) -> Result<(), DataplaneError> {
    if interrupted {
        return Err(stamp_unconfirmed.unwrap_or_else(|| {
            transient_link_race(format!(
                "{context} {name}: post-stamp link dump was interrupted; nothing deleted"
            ))
        }));
    }
    match post_stamp_verdict(stamped_ifindex, live_ifindex, altnames, ownership_stamp) {
        PostStamp::Owned => Ok(()),
        PostStamp::Replaced => Err(stamp_unconfirmed.unwrap_or_else(|| {
            transient_link_race(format!(
                "{context} {name} was replaced (ifindex {stamped_ifindex} -> {live_ifindex}) \
                 after the stamp; nothing deleted"
            ))
        })),
        PostStamp::StampHeldElsewhere => {
            let rollback_unconfirmed =
                rollback_unstamped_create(request, stamped_ifindex, name, context).await;
            // Transient, not permanent: a permanent failure stays
            // suppressed while the name is desired, so freeing the
            // altname would never let the create resume.
            Err(stamp_unconfirmed
                .or(rollback_unconfirmed)
                .unwrap_or_else(|| {
                    DataplaneError::Other(format!(
                        "{context} {name}: ownership stamp {ownership_stamp} is held by another link; \
                         the unstamped create was rolled back and retries on backoff"
                    ))
                }))
        }
    }
}

/// Downgrade a would-be-permanent failure from a post-stamp completion
/// step to the transient class. The link provably carries our exact
/// ownership stamp at this point, so incomplete follow-on state
/// (bridge VLAN bindings, admin-up) is ours to finish — the reconciler
/// must retry the completion steps on backoff instead of permanently
/// suppressing the op until restart.
fn retryable_completion(err: DataplaneError) -> DataplaneError {
    match err.class() {
        crate::error::FailureClass::Permanent => DataplaneError::Other(err.to_string()),
        _ => err,
    }
}

async fn add_link(
    request: &mut FdbRequest,
    message: LinkMessage,
    context: &'static str,
) -> Result<bool, DataplaneError> {
    match request.send_link_write(LinkWrite::Add, message).await? {
        Ok(()) => Ok(true),
        Err(err) if is_errno(&err, ERRNO_EEXIST) => Ok(false),
        Err(err) => Err(classify_link_apply_error(&err, context)),
    }
}

async fn stamp_link(
    request: &mut FdbRequest,
    ifindex: u32,
    ownership_stamp: &str,
    context: &'static str,
) -> Result<Option<DataplaneError>, DataplaneError> {
    let mut message = LinkMessage::default();
    message.header.index = ifindex;
    message
        .attributes
        .push(LinkAttribute::PropList(vec![Prop::AltIfName(
            ownership_stamp.to_string(),
        )]));
    match request
        .send_link_write(LinkWrite::PropertyAdd, message)
        .await
    {
        Ok(Ok(())) => Ok(None),
        Ok(Err(err)) if is_errno(&err, ERRNO_EEXIST) => Ok(None),
        Ok(Err(err)) => Err(classify_link_apply_error(&err, context)),
        Err(err) if matches!(err, DataplaneError::Unconfirmed(_)) => Ok(Some(err)),
        Err(err) => Err(err),
    }
}

async fn stamp_or_roll_back(
    request: &mut FdbRequest,
    ifindex: u32,
    name: &str,
    ownership_stamp: &str,
    context: &'static str,
    stamp_context: &'static str,
) -> Result<Option<DataplaneError>, DataplaneError> {
    match stamp_link(request, ifindex, ownership_stamp, stamp_context).await {
        Ok(unconfirmed) => Ok(unconfirmed),
        Err(err) => {
            if let Some(unconfirmed) =
                rollback_unstamped_create(request, ifindex, name, context).await
            {
                return Err(unconfirmed);
            }
            Err(err)
        }
    }
}

async fn del_link(
    request: &mut FdbRequest,
    ifindex: u32,
    context: &'static str,
) -> Result<(), DataplaneError> {
    let mut message = LinkMessage::default();
    message.header.index = ifindex;
    match request.send_link_write(LinkWrite::Delete, message).await? {
        Ok(()) => Ok(()),
        Err(err) if is_errno(&err, ERRNO_ENODEV) || is_errno(&err, ERRNO_ENOENT) => Ok(()),
        Err(err) => Err(classify_link_apply_error(&err, context)),
    }
}

async fn set_link_up(
    request: &mut FdbRequest,
    ifindex: u32,
    context: &'static str,
) -> Result<(), DataplaneError> {
    let message = LinkUnspec::new_with_index(ifindex).up().build();
    request
        .write_link_with(LinkWrite::SetPort, message, |err| {
            classify_link_apply_error(err, context)
        })
        .await
}

fn is_errno(err: &rtnetlink::Error, errno: i32) -> bool {
    if let rtnetlink::Error::NetlinkError(message) = err {
        i32::try_from(message.raw_code().unsigned_abs()).unwrap_or(0) == errno
    } else {
        false
    }
}

fn classify_link_apply_error(err: &rtnetlink::Error, context: &'static str) -> DataplaneError {
    if let rtnetlink::Error::NetlinkError(message) = err {
        let errno = i32::try_from(message.raw_code().unsigned_abs()).unwrap_or(0);
        let detail = format!("{context}: {}", message.to_io());
        return match errno {
            libc::EPERM | libc::EACCES => DataplaneError::PermissionDenied(detail),
            libc::EOPNOTSUPP => DataplaneError::KernelTooOld {
                feature: "managed bridge netlink lifecycle".to_string(),
            },
            libc::EINVAL => DataplaneError::InvalidArgument(detail),
            _ => DataplaneError::Other(format!("netlink errno {errno}: {detail}")),
        };
    }
    if matches!(err, rtnetlink::Error::RequestFailed) {
        return DataplaneError::Io(std::io::Error::other(format!("{context}: request failed")));
    }
    DataplaneError::Other(format!("{context}: rtnetlink: {err:?}"))
}

fn transient_link_race(message: String) -> DataplaneError {
    DataplaneError::Other(message)
}

// Create is planned only for a vacant name or an exactly owned device.
// A different kind at apply time raced the plan. The next dump suppresses
// create while the name stays occupied; don't suppress it after removal.
fn foreign_link_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed bridge {name} cannot be created: desired name is occupied by a non-bridge link"
    ))
}

fn unsafe_managed_bridge(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

fn foreign_vxlan_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
    ))
}

/// Only suppress on the occupant the actor saw. A blocker that first
/// arrived after planning has no matching identity in that snapshot.
async fn missing_parent(
    planned: &super::SharedLinkCache,
    fresh: &crate::snapshot::LinkInventory,
    kind: &str,
    name: &str,
    parent_kind: &str,
    parent: &str,
) -> DataplaneError {
    let Some(blocker) = fresh.get(parent) else {
        return transient_link_race(format!(
            "managed {kind} {name} cannot be created: desired {parent_kind} {parent} is absent"
        ));
    };
    if planned.lock().await.all_link_names.get(parent) != Some(blocker) {
        return transient_link_race(format!(
            "managed {kind} {name} cannot be created: {parent_kind} {parent} changed during apply"
        ));
    }
    DataplaneError::InvalidArgument(format!(
        "managed {kind} {name} cannot be created: desired {parent_kind} name {parent} is occupied by a non-{parent_kind} link"
    ))
}

fn unsafe_managed_vxlan(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

fn foreign_svd_vxlan_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed SVD VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
    ))
}

fn unsafe_managed_svd_vxlan(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

fn foreign_vrf_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed VRF {name} cannot be created: desired name is occupied by a non-VRF link"
    ))
}

fn unsafe_managed_vrf(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

fn foreign_l3vxlan_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed L3VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
    ))
}

fn unsafe_managed_l3vxlan(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

fn foreign_vlan_upper_collision(name: &str) -> DataplaneError {
    transient_link_race(format!(
        "managed VLAN upper {name} cannot be created: desired name is occupied by a non-VLAN-upper link"
    ))
}

fn unsafe_managed_vlan_upper(message: String) -> DataplaneError {
    DataplaneError::InvalidArgument(message)
}

#[cfg(test)]
mod tests {
    use crate::linux::vlan_tunnel::VlanEntry;

    fn netlink_error(errno: i32) -> rtnetlink::Error {
        let mut message = netlink_packet_core::ErrorMessage::default();
        message.code = std::num::NonZeroI32::new(-errno);
        rtnetlink::Error::NetlinkError(message)
    }

    // A re-key that loses a race to a conflicting mapping (20 -> 200) must
    // not report the desired 20 -> 300 as programmed.
    #[tokio::test]
    async fn svd_tunnel_add_eexist_requires_exact_fresh_mapping() {
        let binding = super::ManagedSvdVxlanBinding {
            bridge_vlan: 20,
            vni: 300,
        };
        let entry = |vid_start, vid_end, tunnel_start| VlanEntry {
            vid_start,
            vid_end,
            tunnel_start,
        };
        let settle = |entries: Vec<VlanEntry>| {
            super::settle_svd_tunnel_add(Err(netlink_error(libc::EEXIST)), binding, move || {
                std::future::ready(Ok(entries))
            })
        };

        let conflicting = settle(vec![entry(20, 20, Some(200))]).await;
        assert!(
            matches!(&conflicting, Err(crate::error::DataplaneError::Other(msg))
                if msg.contains("EEXIST without the desired binding")),
            "{conflicting:?}"
        );
        assert!(settle(vec![entry(20, 20, None)]).await.is_err());
        assert!(settle(Vec::new()).await.is_err());
        settle(vec![entry(20, 20, Some(300))]).await.unwrap();
        settle(vec![entry(19, 21, Some(299))]).await.unwrap();
        assert!(
            super::settle_svd_tunnel_add(Ok(()), binding, || async {
                unreachable!("a successful add needs no confirmation dump")
            })
            .await
            .is_ok()
        );
        assert!(
            super::settle_svd_tunnel_add(Err(netlink_error(libc::EINVAL)), binding, || async {
                unreachable!("only EEXIST is confirmed")
            })
            .await
            .is_err()
        );
    }

    // LAN-2909 L-E4 review: only the link that was stamped is ever rolled
    // back. A same-name link with another ifindex is a replacement, and
    // deleting it would destroy someone else's device.
    #[test]
    fn post_stamp_verdict_never_rolls_back_a_replacement() {
        let stamp = "rustbgpd:bridge:leaf-1:br0";
        let stamped = vec![stamp.to_string()];
        assert_eq!(
            super::post_stamp_verdict(7, 7, &stamped, stamp),
            super::PostStamp::Owned
        );
        assert_eq!(
            super::post_stamp_verdict(7, 7, &[], stamp),
            super::PostStamp::StampHeldElsewhere
        );
        assert_eq!(
            super::post_stamp_verdict(7, 9, &[], stamp),
            super::PostStamp::Replaced
        );
        assert_eq!(
            super::post_stamp_verdict(7, 9, &stamped, stamp),
            super::PostStamp::Replaced
        );
    }

    mod scripted_deadlines {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use netlink_packet_core::{ErrorMessage, NetlinkPayload};
        use netlink_packet_route::link::{
            InfoBridge, InfoData, InfoKind, InfoVlan, InfoVrf, LinkAttribute, LinkFlags, LinkInfo,
            LinkMessage, Prop,
        };
        use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
        use rtnetlink::LinkBridge;

        use super::super::super::links::BridgeLink;
        use super::super::super::request::{FdbRequest, WRITE_TIMEOUT};
        use super::super::super::scripted_socket;
        use super::super::*;

        fn ack_reply() -> Vec<scripted_socket::Reply> {
            vec![(NetlinkPayload::Error(ErrorMessage::default()), 0)]
        }

        fn errno_reply(errno: i32) -> Vec<scripted_socket::Reply> {
            let mut err = ErrorMessage::default();
            err.code = std::num::NonZeroI32::new(-errno);
            vec![(NetlinkPayload::Error(err), 0)]
        }

        fn bridge_msg(ifindex: u32, name: &str, up: bool, stamp: Option<&str>) -> LinkMessage {
            let mut msg = LinkMessage::default();
            msg.header.index = ifindex;
            if up {
                msg.header.flags.insert(LinkFlags::Up);
            }
            msg.attributes.push(LinkAttribute::IfName(name.to_string()));
            msg.attributes.push(LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Bridge),
                LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::VlanFiltering(false)])),
            ]));
            if let Some(stamp) = stamp {
                msg.attributes
                    .push(LinkAttribute::PropList(vec![Prop::AltIfName(
                        stamp.to_string(),
                    )]));
            }
            msg
        }

        fn dummy_msg(ifindex: u32, name: &str) -> LinkMessage {
            let mut msg = LinkMessage::default();
            msg.header.index = ifindex;
            msg.attributes.push(LinkAttribute::IfName(name.to_string()));
            msg.attributes
                .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
                    InfoKind::Dummy,
                )]));
            msg
        }

        fn vrf_msg(ifindex: u32, name: &str, stamp: &str) -> LinkMessage {
            let mut msg = LinkMessage::default();
            msg.header.index = ifindex;
            msg.header.flags.insert(LinkFlags::Up);
            msg.attributes.push(LinkAttribute::IfName(name.to_string()));
            msg.attributes
                .push(LinkAttribute::PropList(vec![Prop::AltIfName(
                    stamp.to_string(),
                )]));
            msg.attributes.push(LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Vrf),
                LinkInfo::Data(InfoData::Vrf(vec![InfoVrf::TableId(100)])),
            ]));
            msg
        }

        fn dump_links_reply(
            links: &[LinkMessage],
            interrupted: bool,
        ) -> Vec<scripted_socket::Reply> {
            let rows = links
                .iter()
                .cloned()
                .map(RouteNetlinkMessage::NewLink)
                .collect();
            scripted_socket::dump((rows, interrupted))
        }

        #[tokio::test(start_paused = true)]
        async fn unanswered_managed_netdev_writes_time_out_and_retire() {
            let stamp = "rustbgpd:bridge:leaf-1:br-hang";

            // 1. CreateManagedBridge unanswered on RTM_NEWLINK add.
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(|msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => {
                        dump_links_reply(&[], false)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => Vec::new(),
                    other => panic!("unexpected create_bridge message: {other:?}"),
                }));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                create_bridge(&mut req, "br-hang", false, stamp),
            )
            .await
            .expect("create_bridge exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            // 2. RemoveManagedBridge unanswered on RTM_DELLINK.
            let br = bridge_msg(7, "br-hang", true, Some(stamp));
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => {
                        dump_links_reply(std::slice::from_ref(&br), false)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => Vec::new(),
                    other => panic!("unexpected remove_bridge message: {other:?}"),
                }));
            let res =
                tokio::time::timeout(WRITE_TIMEOUT * 2, remove_bridge(&mut req, "br-hang", stamp))
                    .await
                    .expect("remove_bridge exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            // 3. set_link_up unanswered on RTM_NEWLINK change.
            let mut req = FdbRequest::from_handle(scripted_socket::handle(|_| Vec::new()));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                set_link_up(&mut req, 7, "managed bridge set up"),
            )
            .await
            .expect("set_link_up exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());
        }

        #[tokio::test(start_paused = true)]
        async fn unanswered_svd_writes_time_out_and_retire() {
            let mut bridges = HashMap::new();
            bridges.insert(
                "br0".to_string(),
                BridgeLink {
                    ifindex: 5,
                    up: true,
                    mac: None,
                    vlan_filtering: true,
                    vxlan: None,
                    vxlan_ports: Vec::new(),
                    svd_vxlan_ports: Vec::new(),
                    vxlan_attach_count: 0,
                    ce_port_ifindexes: Vec::new(),
                    port_ifindexes: Vec::new(),
                    vlans: Vec::new(),
                    vlan_tunnels: Vec::new(),
                    port_vlan_inventory: Vec::new(),
                    altnames: Vec::new(),
                },
            );
            let svd_spec = ManagedSvdVxlanNetdevSpec {
                bridge: "br0".to_string(),
                local_ip: None,
                dstport: 4789,
                bindings: vec![ManagedSvdVxlanBinding {
                    bridge_vlan: 100,
                    vni: 10100,
                }],
            };
            let mut req = FdbRequest::from_handle(scripted_socket::handle(|_| Vec::new()));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                ensure_svd_vlan_bindings(&mut req, "vxlan0", 11, &svd_spec, &bridges),
            )
            .await
            .expect("SVD set_port exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            let mut req = FdbRequest::from_handle(scripted_socket::handle(|_| Vec::new()));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                ensure_svd_binding(&mut req, 5, 11, svd_spec.bindings[0]),
            )
            .await
            .expect("SVD set exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            let mut req = FdbRequest::from_handle(scripted_socket::handle(|_| Vec::new()));
            let res =
                tokio::time::timeout(WRITE_TIMEOUT * 2, delete_svd_vlan(&mut req, 11, 100, false))
                    .await
                    .expect("SVD del_with_message exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());
        }

        #[tokio::test(start_paused = true)]
        async fn closed_reply_stream_on_managed_writes_is_unconfirmed_not_ok() {
            // add_link
            let mut req = FdbRequest::from_handle(scripted_socket::close_after_send(|_| {}));
            let res = add_link(
                &mut req,
                LinkBridge::new("br-eof").vlan_filtering(false).build(),
                "managed bridge create",
            )
            .await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            // stamp_link
            let mut req = FdbRequest::from_handle(scripted_socket::close_after_send(|_| {}));
            let res = stamp_link(
                &mut req,
                7,
                "rustbgpd:bridge:leaf-1:br-eof",
                "managed bridge altname stamp",
            )
            .await;
            assert!(
                matches!(res, Ok(Some(DataplaneError::Unconfirmed(_)))),
                "closed reply stream on property_add must return Unconfirmed: {res:?}"
            );
            assert!(req.is_retired());

            // del_link
            let mut req = FdbRequest::from_handle(scripted_socket::close_after_send(|_| {}));
            let res = del_link(&mut req, 7, "managed bridge remove").await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());

            // set_link_up
            let mut req = FdbRequest::from_handle(scripted_socket::close_after_send(|_| {}));
            let res = set_link_up(&mut req, 7, "managed bridge set up").await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert!(req.is_retired());
        }

        /// Drive `create_bridge` through a successful `Add` followed by an
        /// unanswered `PropertyAdd` (times out & retires socket 1), then serve
        /// `post_stamp_links` on the reconnected socket 2 and return `(result,
        /// deleted_ifindexes)`.
        async fn run_unanswered_stamp_case(
            post_stamp_links: Vec<LinkMessage>,
            post_stamp_interrupted: bool,
            fail_confirm_dump: bool,
            set_up_links: Option<Vec<LinkMessage>>,
        ) -> (Result<(), DataplaneError>, Vec<u32>) {
            let name = "br-stamp";
            let stamp = "rustbgpd:bridge:leaf-1:br-stamp";
            let created = Arc::new(AtomicUsize::new(0));
            let created_flag = Arc::clone(&created);

            let sock1 = scripted_socket::handle(move |msg| match &msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                    if query.header.interface_family == AddressFamily::Bridge
                        || created_flag.load(Ordering::Relaxed) == 0
                    {
                        dump_links_reply(&[], false)
                    } else {
                        dump_links_reply(&[bridge_msg(7, name, false, None)], false)
                    }
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                    created_flag.store(1, Ordering::Relaxed);
                    ack_reply()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(_)) => Vec::new(),
                other => panic!("unexpected sock1 message: {other:?}"),
            });

            let deleted = Arc::new(Mutex::new(Vec::new()));
            let deleted_log = Arc::clone(&deleted);
            let raised = Arc::new(AtomicUsize::new(0));
            let raised_flag = Arc::clone(&raised);
            let sock2 = scripted_socket::handle(move |msg| match &msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                    if fail_confirm_dump {
                        return errno_reply(libc::EIO);
                    }
                    if query.header.interface_family == AddressFamily::Bridge {
                        dump_links_reply(&[], post_stamp_interrupted)
                    } else if raised_flag.load(Ordering::Relaxed) > 0
                        && let Some(ref up_links) = set_up_links
                    {
                        dump_links_reply(up_links, false)
                    } else {
                        dump_links_reply(&post_stamp_links, post_stamp_interrupted)
                    }
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                    raised_flag.fetch_add(1, Ordering::Relaxed);
                    ack_reply()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(del)) => {
                    deleted_log.lock().unwrap().push(del.header.index);
                    ack_reply()
                }
                other => panic!("unexpected sock2 message: {other:?}"),
            });

            let mut req = FdbRequest::from_handles([sock1, sock2]);
            let result = create_bridge(&mut req, name, false, stamp).await;
            let deleted_ids = deleted.lock().unwrap().clone();
            (result, deleted_ids)
        }

        #[tokio::test(start_paused = true)]
        async fn unanswered_stamp_outcomes_only_delete_missing_stamp_on_complete_dump() {
            let name = "br-stamp";
            let stamp = "rustbgpd:bridge:leaf-1:br-stamp";

            // (a) Stamp landed on stamped_ifindex (7), complete dump: converges, no delete.
            let (res, deleted) = run_unanswered_stamp_case(
                vec![bridge_msg(7, name, false, Some(stamp))],
                false,
                false,
                Some(vec![bridge_msg(7, name, true, Some(stamp))]),
            )
            .await;
            assert!(res.is_ok(), "landed stamp must converge: {res:?}");
            assert_eq!(deleted, Vec::<u32>::new());

            // (b) Stamp missing on stamped_ifindex (7), complete dump: rolls back ONLY 7.
            let (res, deleted) = run_unanswered_stamp_case(
                vec![bridge_msg(7, name, false, None)],
                false,
                false,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "missing stamp after timeout must return Unconfirmed: {res:?}"
            );
            assert_eq!(deleted, vec![7]);

            // (c) Device replaced at same name with different ifindex (9): NO delete.
            let (res, deleted) = run_unanswered_stamp_case(
                vec![bridge_msg(9, name, false, None)],
                false,
                false,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert_eq!(deleted, Vec::<u32>::new());

            // (d) Device replaced under same ifindex (7) by non-bridge kind: NO delete.
            let (res, deleted) =
                run_unanswered_stamp_case(vec![dummy_msg(7, name)], false, false, None).await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert_eq!(deleted, Vec::<u32>::new());

            // (e) Interrupted dump showing stamped_ifindex (7) without stamp: NO delete.
            let (res, deleted) = run_unanswered_stamp_case(
                vec![bridge_msg(7, name, false, None)],
                true,
                false,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert_eq!(deleted, Vec::<u32>::new());

            // (f) Confirmation dump fails: NO delete, returns original Unconfirmed.
            let (res, deleted) = run_unanswered_stamp_case(Vec::new(), false, true, None).await;
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "{res:?}"
            );
            assert_eq!(deleted, Vec::<u32>::new());
        }

        #[tokio::test(start_paused = true)]
        async fn interrupted_dump_in_remove_paths_retries_instead_of_reporting_removed() {
            let deleted = Arc::new(AtomicUsize::new(0));
            let deleted_flag = Arc::clone(&deleted);
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => {
                        dump_links_reply(&[], true)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => {
                        deleted_flag.fetch_add(1, Ordering::Relaxed);
                        ack_reply()
                    }
                    other => panic!("unexpected message: {other:?}"),
                }));

            for (label, res) in [
                (
                    "vxlan",
                    remove_vxlan(&mut req, "vxlan10", "rustbgpd:vxlan:leaf-1:vxlan10").await,
                ),
                (
                    "svd",
                    remove_svd_vxlan(&mut req, "vxlan-svd", "rustbgpd:svd-vxlan:leaf-1:vxlan-svd")
                        .await,
                ),
                (
                    "vrf",
                    remove_vrf(&mut req, "vrf10", "rustbgpd:vrf:leaf-1:vrf10").await,
                ),
                (
                    "l3vxlan",
                    remove_l3vxlan(&mut req, "vxlan-l3", "rustbgpd:l3vxlan:leaf-1:vxlan-l3").await,
                ),
                (
                    "vlan_upper",
                    remove_vlan_upper(&mut req, "br0.10", "rustbgpd:vlan-upper:leaf-1:br0.10")
                        .await,
                ),
            ] {
                let err = res.expect_err(&format!(
                    "{label}: absent device in interrupted dump must retry, not report removed"
                ));
                assert_eq!(err.class(), crate::error::FailureClass::Transient);
            }
            assert_eq!(deleted.load(Ordering::Relaxed), 0);

            // Present stamped VRF in an interrupted dump must also refuse removal
            // (a slave may have been omitted from the interrupted dump).
            let vrf = vrf_msg(20, "vrf10", "rustbgpd:vrf:leaf-1:vrf10");
            let deleted_vrf = Arc::new(AtomicUsize::new(0));
            let deleted_vrf_flag = Arc::clone(&deleted_vrf);
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                        if query.header.interface_family == AddressFamily::Bridge {
                            dump_links_reply(&[], true)
                        } else {
                            dump_links_reply(std::slice::from_ref(&vrf), true)
                        }
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => {
                        deleted_vrf_flag.fetch_add(1, Ordering::Relaxed);
                        ack_reply()
                    }
                    other => panic!("unexpected message: {other:?}"),
                }));
            let err = remove_vrf(&mut req, "vrf10", "rustbgpd:vrf:leaf-1:vrf10")
                .await
                .expect_err("interrupted dump must refuse VRF removal even when VRF is present");
            assert_eq!(err.class(), crate::error::FailureClass::Transient);
            assert_eq!(deleted_vrf.load(Ordering::Relaxed), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn nack_errnos_preserve_eexist_enoent_enodev_semantics() {
            let nack_req = |errno: i32| {
                FdbRequest::from_handle(scripted_socket::handle(move |_| errno_reply(errno)))
            };

            // add_link: EEXIST -> Ok(false); EPERM -> PermissionDenied
            let mut req = nack_req(libc::EEXIST);
            let created = add_link(
                &mut req,
                LinkBridge::new("br0").build(),
                "managed bridge create",
            )
            .await
            .unwrap();
            assert!(!created);

            let mut req = nack_req(libc::EPERM);
            let err = add_link(
                &mut req,
                LinkBridge::new("br0").build(),
                "managed bridge create",
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, DataplaneError::PermissionDenied(_)),
                "{err:?}"
            );

            // stamp_link: EEXIST -> Ok(None); EINVAL -> InvalidArgument
            let mut req = nack_req(libc::EEXIST);
            assert!(
                stamp_link(&mut req, 7, "rustbgpd:bridge:leaf-1:br0", "stamp")
                    .await
                    .unwrap()
                    .is_none()
            );

            let mut req = nack_req(libc::EINVAL);
            let err = stamp_link(&mut req, 7, "rustbgpd:bridge:leaf-1:br0", "stamp")
                .await
                .unwrap_err();
            assert!(matches!(err, DataplaneError::InvalidArgument(_)), "{err:?}");

            // del_link: ENODEV / ENOENT -> Ok(()); EPERM -> PermissionDenied
            let mut req = nack_req(libc::ENODEV);
            del_link(&mut req, 7, "remove").await.unwrap();
            let mut req = nack_req(libc::ENOENT);
            del_link(&mut req, 7, "remove").await.unwrap();
            let mut req = nack_req(libc::EPERM);
            let err = del_link(&mut req, 7, "remove").await.unwrap_err();
            assert!(
                matches!(err, DataplaneError::PermissionDenied(_)),
                "{err:?}"
            );

            // delete_svd_vlan: ENOENT -> Ok(()); EINVAL -> InvalidArgument
            let mut req = nack_req(libc::ENOENT);
            delete_svd_vlan(&mut req, 7, 100, false).await.unwrap();
            let mut req = nack_req(libc::EINVAL);
            let err = delete_svd_vlan(&mut req, 7, 100, false).await.unwrap_err();
            assert!(matches!(err, DataplaneError::InvalidArgument(_)), "{err:?}");
        }

        #[tokio::test(start_paused = true)]
        async fn unconfirmed_rollback_delete_returns_unconfirmed_to_stop_pass() {
            let name = "br-rb";
            let stamp = "rustbgpd:bridge:leaf-1:br-rb";

            // (A) Rejected stamp (EPERM) followed by unanswered rollback DelLink
            // must return Unconfirmed (not PermissionDenied) so the pass stops.
            let created = Arc::new(AtomicUsize::new(0));
            let created_flag = Arc::clone(&created);
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                        if query.header.interface_family == AddressFamily::Bridge
                            || created_flag.load(Ordering::Relaxed) == 0
                        {
                            dump_links_reply(&[], false)
                        } else {
                            dump_links_reply(&[bridge_msg(7, name, false, None)], false)
                        }
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                        created_flag.store(1, Ordering::Relaxed);
                        ack_reply()
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(_)) => {
                        errno_reply(libc::EPERM)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => Vec::new(),
                    other => panic!("unexpected message: {other:?}"),
                }));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                create_bridge(&mut req, name, false, stamp),
            )
            .await
            .expect("rejected stamp rollback exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "unconfirmed rollback after rejected stamp must return Unconfirmed: {res:?}"
            );
            assert!(req.is_retired());

            // (B) StampHeldElsewhere (EEXIST stamp, complete dump shows unstamped
            // stamped_ifindex) followed by unanswered rollback DelLink must return
            // Unconfirmed (not Other) so the pass stops.
            let created = Arc::new(AtomicUsize::new(0));
            let created_flag = Arc::clone(&created);
            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                        if query.header.interface_family == AddressFamily::Bridge
                            || created_flag.load(Ordering::Relaxed) == 0
                        {
                            dump_links_reply(&[], false)
                        } else {
                            dump_links_reply(&[bridge_msg(7, name, false, None)], false)
                        }
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                        created_flag.store(1, Ordering::Relaxed);
                        ack_reply()
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(_)) => {
                        errno_reply(libc::EEXIST)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => Vec::new(),
                    other => panic!("unexpected message: {other:?}"),
                }));
            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                create_bridge(&mut req, name, false, stamp),
            )
            .await
            .expect("StampHeldElsewhere rollback exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "unconfirmed rollback after StampHeldElsewhere must return Unconfirmed: {res:?}"
            );
            assert!(req.is_retired());
        }

        #[tokio::test(start_paused = true)]
        async fn lost_create_reply_leaves_unstamped_link_that_next_pass_never_adopts_stamps_or_deletes()
         {
            let name = "br-lost";
            let stamp = "rustbgpd:bridge:leaf-1:br-lost";

            // Pass 1: create request reaches kernel (link created without stamp)
            // but the reply never arrives -> Unconfirmed, socket retired, no delete.
            let sock1_writes = Arc::new(Mutex::new(Vec::<&'static str>::new()));
            let sock1_log = Arc::clone(&sock1_writes);
            let sock1 = scripted_socket::handle(move |msg| match &msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => {
                    dump_links_reply(&[], false)
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                    sock1_log.lock().unwrap().push("newlink");
                    Vec::new()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(_)) => {
                    sock1_log.lock().unwrap().push("prop");
                    ack_reply()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => {
                    sock1_log.lock().unwrap().push("del");
                    ack_reply()
                }
                other => panic!("unexpected sock1 message: {other:?}"),
            });

            // Pass 2: complete dump shows the unstamped link at ifindex 7.
            let sock2_writes = Arc::new(Mutex::new(Vec::<&'static str>::new()));
            let sock2_log = Arc::clone(&sock2_writes);
            let sock2 = scripted_socket::handle(move |msg| match &msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                    if query.header.interface_family == AddressFamily::Bridge {
                        dump_links_reply(&[], false)
                    } else {
                        dump_links_reply(&[bridge_msg(7, name, false, None)], false)
                    }
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                    sock2_log.lock().unwrap().push("newlink");
                    ack_reply()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLinkProp(_)) => {
                    sock2_log.lock().unwrap().push("prop");
                    ack_reply()
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(_)) => {
                    sock2_log.lock().unwrap().push("del");
                    ack_reply()
                }
                other => panic!("unexpected sock2 message: {other:?}"),
            });

            let mut req = FdbRequest::from_handles([sock1, sock2]);
            let first = create_bridge(&mut req, name, false, stamp).await;
            assert!(
                matches!(first, Err(DataplaneError::Unconfirmed(_))),
                "lost create reply must return Unconfirmed: {first:?}"
            );
            assert!(req.is_retired());
            assert_eq!(*sock1_writes.lock().unwrap(), vec!["newlink"]);

            // Next pass sees the unstamped bridge and refuses to adopt, stamp, or delete it.
            let second = create_bridge(&mut req, name, false, stamp).await;
            assert!(
                matches!(second, Err(DataplaneError::InvalidArgument(_))),
                "unstamped bridge must be refused on the next pass: {second:?}"
            );
            assert_eq!(
                *sock2_writes.lock().unwrap(),
                Vec::<&'static str>::new(),
                "next pass must not adopt/raise, stamp, or delete an unstamped link"
            );
        }

        fn vlan_upper_msg(ifindex: u32, name: &str, lower_ifindex: u32, vlan: u16) -> LinkMessage {
            let mut msg = LinkMessage::default();
            msg.header.index = ifindex;
            msg.attributes.push(LinkAttribute::IfName(name.to_string()));
            msg.attributes.push(LinkAttribute::Link(lower_ifindex));
            msg.attributes.push(LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Vlan),
                LinkInfo::Data(InfoData::Vlan(vec![InfoVlan::Id(vlan)])),
            ]));
            msg
        }

        #[tokio::test(start_paused = true)]
        async fn unconfirmed_vlan_upper_attr_mismatch_rollback_returns_unconfirmed() {
            let name = "br0.10";
            let stamp = "rustbgpd:vlan-upper:leaf-1:br0.10";
            let spec = ManagedVlanUpperNetdevSpec {
                bridge: "br0".to_string(),
                vlan: 10,
            };
            let planned: super::super::super::SharedLinkCache = Arc::new(tokio::sync::Mutex::new(
                Arc::new(super::super::super::links::LinkCache::default()),
            ));
            let created = Arc::new(AtomicUsize::new(0));
            let created_flag = Arc::clone(&created);
            let deleted = Arc::new(Mutex::new(Vec::new()));
            let deleted_log = Arc::clone(&deleted);

            let mut req =
                FdbRequest::from_handle(scripted_socket::handle(move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(query)) => {
                        if query.header.interface_family == AddressFamily::Bridge {
                            dump_links_reply(&[], false)
                        } else if created_flag.load(Ordering::Relaxed) == 0 {
                            dump_links_reply(&[bridge_msg(5, "br0", true, None)], false)
                        } else {
                            // Post-create dump reports a mismatched VLAN id (20 != 10),
                            // triggering `ensure_vlan_upper_attrs` rollback.
                            dump_links_reply(
                                &[
                                    bridge_msg(5, "br0", true, None),
                                    vlan_upper_msg(12, name, 5, 20),
                                ],
                                false,
                            )
                        }
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(_)) => {
                        created_flag.store(1, Ordering::Relaxed);
                        ack_reply()
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(del)) => {
                        deleted_log.lock().unwrap().push(del.header.index);
                        Vec::new()
                    }
                    other => panic!("unexpected message: {other:?}"),
                }));

            let res = tokio::time::timeout(
                WRITE_TIMEOUT * 2,
                create_vlan_upper(&mut req, &planned, name, &spec, stamp),
            )
            .await
            .expect("VLAN upper attr-mismatch rollback exceeded WRITE_TIMEOUT");
            assert!(
                matches!(res, Err(DataplaneError::Unconfirmed(_))),
                "lost rollback delete reply after VLAN upper attr mismatch must return Unconfirmed: {res:?}"
            );
            assert!(req.is_retired());
            assert_eq!(*deleted.lock().unwrap(), vec![12]);
        }
    }
}
