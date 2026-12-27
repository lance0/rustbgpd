#![no_main]
//! Fuzz OPEN validation and capability negotiation against local settings.
//!
//! The first nine bytes choose the settings. The rest is the peer's AS,
//! hold time, identifier and raw capabilities, which this target frames as
//! one optional parameter: `decode_open` covers broken framing. The expected
//! verdict and session come from RFC 4271 section 6.2, 4760, 5492, 6286,
//! 7607, 7911 and 9234, with sets instead of an order of checks.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;
use rustbgpd_fsm::PeerConfig;
use rustbgpd_fsm::negotiation::validate_open;
use rustbgpd_wire::constants::capability_code;
use rustbgpd_wire::{AddPathMode, Afi, BgpRole, Capability, OpenMessage, Safi};

type Family = (Afi, Safi);

const IPV4: Family = (Afi::Ipv4, Safi::Unicast);
const FAMILIES: [Family; 8] = [
    IPV4,
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::Ipv6, Safi::LabeledUnicast),
    (Afi::L2Vpn, Safi::Evpn),
    (Afi::Ipv4, Safi::FlowSpec),
];
const LOCAL_AS: u32 = 65_001;
const LOCAL_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

// OPEN Message Error subcodes: RFC 4271 section 4.5, RFC 5492, RFC 9234.
const UNSPECIFIC: u8 = 0;
const BAD_PEER_AS: u8 = 2;
const BAD_IDENTIFIER: u8 = 3;
const BAD_HOLD_TIME: u8 = 6;
const UNSUPPORTED_CAPABILITY: u8 = 7;
const ROLE_MISMATCH: u8 = 11;

fn chosen(bits: u8) -> Vec<Family> {
    let families = FAMILIES.iter().enumerate();
    let families = families.filter(|(index, _)| bits & (1 << index) != 0);
    families.map(|(_, family)| *family).collect()
}

fn local_config(recipe: &[u8; 9]) -> PeerConfig {
    let remote_as = [0, LOCAL_AS, 65_002, 4_200_000_000][usize::from(recipe[6] % 4)];
    let mut config = PeerConfig::new(LOCAL_AS, remote_as, LOCAL_ID);
    config.families = chosen(recipe[0]);
    // Requirements are local families, as configuration validation demands.
    config.required_families = chosen(recipe[0] & recipe[8]);
    let flags = recipe[1];
    config.graceful_restart = flags & 0x01 != 0;
    config.add_path_receive = flags & 0x02 != 0;
    config.add_path_send = flags & 0x04 != 0;
    config.prefix_orf_receive = flags & 0x08 != 0;
    config.link_local_next_hop = flags & 0x10 != 0;
    config.disable_ipv4_unicast = flags & 0x20 != 0;
    config.strict_role = flags & 0x40 != 0;
    config.remote_asn_external = flags & 0x80 != 0;
    config.local_role = BgpRole::from_u8(recipe[2] % 8);
    config.hold_time = [0, 3, 10, 30, 90, 180, 300][usize::from(recipe[3] % 7)];
    config.min_hold_time = [None, Some(3), Some(10), Some(90)][usize::from(recipe[4] % 4)];
    config.add_path_send_max = u32::from(recipe[5]);
    config.gr_restart_time = u16::from(recipe[7]) * 10;
    config.llgr_stale_time = u32::from(recipe[7] & 1) * 7_200;
    config
}

/// The families of a list capability, for all of its instances.
fn listed<T: Clone>(open: &OpenMessage, entries: impl Fn(&Capability) -> Option<&[T]>) -> Vec<T> {
    let lists = open.capabilities.iter().filter_map(entries);
    lists.flatten().cloned().collect()
}

fn four_octet_ases(open: &OpenMessage) -> HashSet<u32> {
    let capabilities = open.capabilities.iter();
    capabilities
        .filter_map(|capability| match capability {
            Capability::FourOctetAs { asn } => Some(*asn),
            _ => None,
        })
        .collect()
}

fn common_families(open: &OpenMessage, config: &PeerConfig) -> BTreeSet<String> {
    let mut offered: HashSet<Family> = HashSet::new();
    let mut any_multiprotocol = false;
    for capability in &open.capabilities {
        any_multiprotocol |= capability.code() == capability_code::MULTI_PROTOCOL;
        if let Capability::MultiProtocol { afi, safi } = capability {
            offered.insert((*afi, *safi));
        }
    }
    // RFC 4760 section 8: a peer without the capability speaks IPv4 unicast.
    if !any_multiprotocol && !config.disable_ipv4_unicast {
        offered.insert(IPV4);
    }
    let local = config.effective_families();
    let common = local.iter().filter(|family| offered.contains(family));
    common.map(|family| format!("{family:?}")).collect()
}

/// RFC 9234 section 4.2: `Err` is a mismatch, `Ok` the peer's role.
fn expected_role(open: &OpenMessage, config: &PeerConfig) -> Result<Option<BgpRole>, ()> {
    use BgpRole::{Customer, Peer, Provider, RouteServer, RouteServerClient};
    let mut values = HashSet::new();
    for capability in &open.capabilities {
        match capability {
            Capability::Role { role } => values.insert(vec![role.to_u8()]),
            Capability::Unknown { code: 9, data } => values.insert(data.to_vec()),
            _ => false,
        };
    }
    let role = match Vec::from_iter(&values).as_slice() {
        [] => None,
        [value] if value.len() == 1 => BgpRole::from_u8(value[0]),
        [_] => None,
        _ => return Err(()),
    };
    let Some(local) = config.local_role else {
        return Ok(role);
    };
    if values.is_empty() {
        return if config.strict_role {
            Err(())
        } else {
            Ok(None)
        };
    }
    let partner = match local {
        Provider => Customer,
        Customer => Provider,
        RouteServer => RouteServerClient,
        RouteServerClient => RouteServer,
        Peer => Peer,
        _ => return Err(()),
    };
    (role == Some(partner)).then_some(role).ok_or(())
}

/// The peer's direction for a family, seen from us (RFC 7911 section 4).
fn expected_add_path(
    open: &OpenMessage,
    config: &PeerConfig,
    family: Family,
) -> Option<AddPathMode> {
    if !matches!(
        family.1,
        Safi::Unicast | Safi::MplsVpn | Safi::LabeledUnicast
    ) {
        return None;
    }
    let entries = listed(open, |capability| match capability {
        Capability::AddPath(families) => Some(families.as_slice()),
        _ => None,
    });
    let entry = entries
        .iter()
        .find(|entry| (entry.afi, entry.safi) == family)?;
    let send = config.add_path_send && entry.send_receive != AddPathMode::Send;
    let receive = config.add_path_receive && entry.send_receive != AddPathMode::Receive;
    match (send, receive) {
        (true, true) => Some(AddPathMode::Both),
        (true, false) => Some(AddPathMode::Send),
        (false, true) => Some(AddPathMode::Receive),
        (false, false) => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((recipe, rest)) = data.split_first_chunk::<9>() else {
        return;
    };
    let Some((fixed, capabilities)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let Ok(length) = u8::try_from(capabilities.len()) else {
        return;
    };
    let mut body = vec![4];
    body.extend(fixed);
    if (1..=253).contains(&length) {
        body.extend([length + 2, 2, length]);
        body.extend(capabilities);
    } else {
        body.push(0);
    }
    let Ok(open) = OpenMessage::decode(&mut body.as_slice(), body.len()) else {
        return;
    };
    let ases = four_octet_ases(&open);
    if ases.len() > 1 {
        // RFC 5492 leaves differing duplicates to the receiver.
        return;
    }
    let config = local_config(recipe);
    let peer_as = ases.iter().next().copied();
    let peer_as = peer_as.unwrap_or(u32::from(open.my_as));
    let families = common_families(&open, &config);
    let role = expected_role(&open, &config);

    let mut errors = BTreeSet::new();
    if matches!(open.hold_time, 1 | 2) || Some(open.hold_time) < config.min_hold_time {
        errors.insert(BAD_HOLD_TIME);
    }
    if open.bgp_identifier == Ipv4Addr::UNSPECIFIED
        || peer_as == LOCAL_AS && open.bgp_identifier == LOCAL_ID
    {
        errors.insert(BAD_IDENTIFIER);
    }
    let unwanted = if config.remote_asn_external {
        peer_as == LOCAL_AS
    } else {
        config.remote_asn != 0 && peer_as != config.remote_asn
    };
    if open.my_as == 0 || peer_as == 0 || unwanted {
        errors.insert(BAD_PEER_AS);
    }
    if role.is_err() {
        errors.insert(ROLE_MISMATCH);
    }
    let missing = |family: &Family| !families.contains(&format!("{family:?}"));
    if families.is_empty() || config.required_families.iter().any(missing) {
        errors.insert(UNSUPPORTED_CAPABILITY);
    }

    let session = match validate_open(&open, &config) {
        Err(notification) => {
            assert_eq!(notification.code.as_u8(), 2, "OPEN Message Error");
            let malformed = notification.subcode == UNSPECIFIC
                && open
                    .capabilities
                    .iter()
                    .any(|capability| matches!(capability, Capability::Unknown { .. }));
            assert!(
                malformed || errors.contains(&notification.subcode),
                "refused with subcode {}, expected one of {errors:?}",
                notification.subcode
            );
            return;
        }
        Ok(session) => session,
    };
    assert!(errors.is_empty(), "accepted despite {errors:?}");
    assert_eq!(session.peer_asn, peer_as);
    assert_eq!(session.peer_router_id, open.bgp_identifier);
    assert_eq!(Ok(session.remote_role), role);
    assert_eq!(session.four_octet_as, !ases.is_empty());

    // RFC 4271 section 4.2: the smaller hold time, and zero disables it.
    let hold_time = config.hold_time.min(open.hold_time);
    assert_eq!(session.hold_time, hold_time);
    assert_eq!(session.keepalive_interval, hold_time / 3);

    let negotiated = &session.negotiated_families;
    let names: BTreeSet<_> = negotiated
        .iter()
        .map(|family| format!("{family:?}"))
        .collect();
    assert_eq!(names, families, "negotiated families");
    assert_eq!(names.len(), negotiated.len(), "a family appears twice");

    let mut add_path = HashMap::new();
    for &family in negotiated {
        if let Some(mode) = expected_add_path(&open, &config, family) {
            add_path.insert(family, mode);
        }
    }
    assert_eq!(session.add_path_families, add_path);

    let has = |wanted: &Capability| open.capabilities.contains(wanted);
    assert_eq!(session.peer_route_refresh, has(&Capability::RouteRefresh));
    assert_eq!(
        session.peer_enhanced_route_refresh,
        has(&Capability::EnhancedRouteRefresh)
    );
    assert_eq!(
        session.peer_extended_message,
        has(&Capability::ExtendedMessage)
    );

    // RFC 4724 section 3: the last instance counts.
    let restart = open
        .capabilities
        .iter()
        .rev()
        .find_map(|capability| match capability {
            Capability::GracefulRestart {
                restart_time,
                families,
                ..
            } => Some((*restart_time, families)),
            _ => None,
        });
    let (restart_time, restart_families) = restart.unzip();
    assert_eq!(session.peer_restart_time, restart_time.unwrap_or(0));
    for family in &session.peer_gr_families {
        assert!(restart_families.is_some_and(|families| families.contains(family)));
        assert!(negotiated.contains(&(family.afi, family.safi)));
    }
    // RFC 9494 section 4.1: long-lived restart needs the plain capability.
    assert!(restart.is_some() || !session.peer_llgr_capable);
});
