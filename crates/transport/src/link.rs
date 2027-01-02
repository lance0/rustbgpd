//! Fast external failover: the kernel link state a session checks its own
//! connection against.
//!
//! The daemon's netlink monitor keeps an authoritative [`LinkSnapshot`] and
//! publishes it on a `watch` channel ([`LinkStateFeed`]). Delivery is
//! level-triggered: a session asked to check re-reads the *current* snapshot
//! and decides from its own socket whether the interface carrying it is down
//! now. Nothing is queued per event, so a delayed check can never act on a
//! stale observation, and a link that went down and came back before the
//! check leaves a surviving session alone.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;

/// Why the interface carrying a connection can no longer carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkDownCause {
    /// `IFF_UP` set and `IFF_LOWER_UP` clear.
    CarrierLost,
    /// `IFF_UP` clear (operator `ip link set ... down`).
    AdminDown,
    /// The interface no longer exists.
    InterfaceRemoved,
    /// The connection's local address is no longer configured.
    AddressRemoved,
}

impl LinkDownCause {
    /// Stable operator-facing wording used in the session teardown cause.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CarrierLost => "carrier lost",
            Self::AdminDown => "administratively down",
            Self::InterfaceRemoved => "removed",
            Self::AddressRemoved => "local address removed",
        }
    }
}

/// One address configured on an interface, as the kernel reports it.
///
/// `local` is `IFA_LOCAL` (falling back to `IFA_ADDRESS`) and `prefix` is
/// `IFA_ADDRESS`; they differ on point-to-point links, where the connected
/// prefix is the remote end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The address a socket on this host is bound to.
    pub local: IpAddr,
    /// Base of the connected prefix.
    pub prefix: IpAddr,
    /// Connected prefix length.
    pub prefix_len: u8,
}

/// One interface's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkState {
    /// Primary interface name.
    pub name: String,
    /// Alternative names, which the kernel looks up like `name`.
    pub altnames: Vec<String>,
    /// `IFF_UP`.
    pub admin_up: bool,
    /// `IFF_LOWER_UP` (carrier).
    pub lower_up: bool,
    /// Index of the VRF device the interface is enslaved to, or of the
    /// interface itself if it is a VRF device.
    pub vrf: Option<u32>,
}

/// The kernel's interfaces and addresses as the monitor last saw them.
///
/// `valid` is false until the first complete dump and again from a netlink
/// overrun until a re-dump succeeds. An invalid snapshot proves nothing, so
/// no session is ever stopped on one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkSnapshot {
    /// The tables are complete and current.
    pub valid: bool,
    /// Interfaces by index.
    pub links: BTreeMap<u32, LinkState>,
    /// Addresses by interface index.
    pub addresses: BTreeMap<u32, Vec<InterfaceAddress>>,
}

/// A connection whose interface is down in the current snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDown {
    /// Interface index.
    pub ifindex: u32,
    /// Interface name, or `ifindex<N>` once the interface is gone.
    pub ifname: String,
    /// Why it cannot carry the connection.
    pub cause: LinkDownCause,
}

impl LinkDown {
    /// Teardown cause recorded on the session and carried by its loss event.
    #[must_use]
    pub fn teardown_cause(&self) -> String {
        format!(
            "fast external failover: interface {} (ifindex {}) {}",
            self.ifname,
            self.ifindex,
            self.cause.as_str()
        )
    }
}

impl LinkState {
    /// Whether a kernel lookup of `name` finds this interface: by its name or
    /// an alternative name, ignoring an `eth0:1` alias suffix.
    fn answers_to(&self, name: &str) -> bool {
        let name = name.split_once(':').map_or(name, |(device, _)| device);
        self.name == name || self.altnames.iter().any(|altname| altname == name)
    }
}

impl LinkSnapshot {
    /// The current index in a valid snapshot. Prefer an exact primary name
    /// over an alternative while the monitor catches up with a name transfer.
    #[must_use]
    pub fn ifindex_of(&self, name: &str) -> Option<u32> {
        if !self.valid {
            return None;
        }
        let name = name.split_once(':').map_or(name, |(device, _)| device);
        self.links
            .iter()
            .find_map(|(ifindex, link)| (link.name == name).then_some(*ifindex))
            .or_else(|| {
                self.links
                    .iter()
                    .find_map(|(ifindex, link)| link.answers_to(name).then_some(*ifindex))
            })
    }

    /// The interface that directly carries `local` → `peer`: for a link-local
    /// peer the socket's scope, otherwise the interface holding the local
    /// address with the peer inside its connected prefix. `None` when the
    /// snapshot is invalid or nothing proves the connection is direct
    /// (loopback-sourced, multihop).
    ///
    /// `vrf` is the VRF device the socket is bound to. Interfaces of other
    /// VRFs, or of any VRF for a socket without one, can have the same
    /// address and do not count.
    #[must_use]
    pub fn carrier(&self, local: SocketAddr, peer: SocketAddr, vrf: Option<u32>) -> Option<u32> {
        if !self.valid {
            return None;
        }
        if let Some(scope) = link_local_scope(local, peer) {
            return (scope != 0).then_some(scope);
        }
        let (local_ip, peer_ip) = (local.ip().to_canonical(), peer.ip().to_canonical());
        self.addresses.iter().find_map(|(ifindex, addresses)| {
            (self.links.get(ifindex).and_then(|link| link.vrf) == vrf
                && addresses.iter().any(|address| {
                    address.local == local_ip
                        && in_prefix(peer_ip, address.prefix, address.prefix_len)
                }))
            .then_some(*ifindex)
        })
    }

    /// Whether the connection `local` → `peer` is down now. `known_carrier`
    /// is the interface last proven to carry it: once its address is gone,
    /// that memory is what still ties the connection to an interface.
    #[must_use]
    pub fn connection_down(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        vrf: Option<u32>,
        known_carrier: Option<u32>,
    ) -> Option<LinkDown> {
        if !self.valid {
            return None;
        }
        let local_ip = local.ip().to_canonical();
        let ifindex = match link_local_scope(local, peer) {
            Some(0) => return None,
            Some(scope) => scope,
            None => self.carrier(local, peer, vrf).or(known_carrier)?,
        };
        let down = |cause| {
            Some(LinkDown {
                ifindex,
                ifname: self
                    .links
                    .get(&ifindex)
                    .map_or_else(|| format!("ifindex{ifindex}"), |link| link.name.clone()),
                cause,
            })
        };
        let Some(link) = self.links.get(&ifindex) else {
            // A deletion removes the interface's addresses too; addresses
            // without their link are an inconsistent table, so unknown.
            if self
                .addresses
                .get(&ifindex)
                .is_some_and(|addresses| !addresses.is_empty())
            {
                return None;
            }
            return down(LinkDownCause::InterfaceRemoved);
        };
        if !link.admin_up {
            return down(LinkDownCause::AdminDown);
        }
        if !link.lower_up {
            return down(LinkDownCause::CarrierLost);
        }
        let still_configured = self
            .addresses
            .get(&ifindex)
            .is_some_and(|addresses| addresses.iter().any(|address| address.local == local_ip));
        if still_configured {
            None
        } else {
            down(LinkDownCause::AddressRemoved)
        }
    }
}

/// The scope of a link-local connection, or `None` for any other.
fn link_local_scope(local: SocketAddr, peer: SocketAddr) -> Option<u32> {
    match (local, peer.ip().to_canonical()) {
        (SocketAddr::V6(local), IpAddr::V6(peer))
            if peer.is_unicast_link_local() && local.ip().is_unicast_link_local() =>
        {
            Some(local.scope_id())
        }
        _ => None,
    }
}

/// A scoped BFD session is the sole strong owner. Never upgrade the weak
/// reference: a reader must not extend another reader's permission.
#[derive(Clone, Debug)]
pub struct BfdPermit(Weak<()>);

impl BfdPermit {
    /// Borrow the lifetime of one actor registration.
    #[must_use]
    pub fn new(owner: &Arc<()>) -> Self {
        Self(Arc::downgrade(owner))
    }

    /// False from retirement onward, even if the same index is reused.
    #[must_use]
    pub fn live(&self) -> bool {
        self.0.strong_count() != 0
    }
}

impl PartialEq for BfdPermit {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

impl Eq for BfdPermit {}

#[derive(Debug, Default)]
struct BfdScope {
    index: Option<u32>,
    permit: Option<BfdPermit>,
}

impl BfdScope {
    fn permitted(&self) -> bool {
        self.index.is_none() || self.permit.as_ref().is_some_and(BfdPermit::live)
    }
}

#[derive(Debug, Default)]
struct LinkControls {
    enabled: AtomicBool,
    bfd_scope: Mutex<BfdScope>,
}

/// The monitor snapshot and live per-neighbor controls shared by the manager
/// and all transport clones. Runtime state, not configuration: two configs
/// compare equal on it.
#[derive(Clone, Debug)]
pub struct LinkStateFeed {
    receiver: Option<watch::Receiver<Arc<LinkSnapshot>>>,
    controls: Arc<LinkControls>,
    // Per connection, not shared: a new registration at the same index
    // cannot authorize an earlier accepted socket or in-flight dial.
    opening_permit: Option<BfdPermit>,
}

impl Default for LinkStateFeed {
    fn default() -> Self {
        Self {
            receiver: None,
            opening_permit: None,
            controls: Arc::new(LinkControls {
                enabled: AtomicBool::new(true),
                ..LinkControls::default()
            }),
        }
    }
}

impl LinkStateFeed {
    /// Wrap the monitor's receiver for one neighbor.
    #[must_use]
    pub fn new(receiver: watch::Receiver<Arc<LinkSnapshot>>, enabled: bool) -> Self {
        Self {
            receiver: Some(receiver),
            opening_permit: None,
            controls: Arc::new(LinkControls {
                enabled: AtomicBool::new(enabled),
                ..LinkControls::default()
            }),
        }
    }

    /// The current snapshot; an invalid empty one when there is no monitor.
    #[must_use]
    pub fn current(&self) -> Arc<LinkSnapshot> {
        self.receiver
            .as_ref()
            .map_or_else(Arc::default, |receiver| Arc::clone(&receiver.borrow()))
    }

    /// The current index of the interface named `name`: the monitor's
    /// snapshot when it is valid and knows the name, otherwise the kernel
    /// (`if_nametoindex`), so an absent or opted-out monitor still resolves.
    /// `None` means no interface has that name now. Link-local scoped
    /// neighbors resolve their scope through this at every connection
    /// attempt and inbound match, so a deleted and recreated interface is
    /// followed by name; interface-only neighbors share it.
    #[must_use]
    pub fn resolve_interface(&self, name: &str) -> Option<u32> {
        self.current()
            .ifindex_of(name)
            .or_else(|| crate::socket_opts::interface_index(name))
    }

    /// A complete snapshot identifies a different interface at this index.
    /// An absent index or an invalid snapshot proves no reassignment.
    #[must_use]
    pub fn scope_reassigned(&self, name: &str, index: u32) -> bool {
        self.receiver.as_ref().is_some_and(|rx| {
            let snapshot = rx.borrow();
            snapshot.valid
                && snapshot
                    .links
                    .get(&index)
                    .is_some_and(|link| !link.answers_to(name))
        })
    }

    fn bfd_scope(&self) -> std::sync::MutexGuard<'_, BfdScope> {
        self.controls
            .bfd_scope
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// No index means unrestricted. A pinned index without a live
    /// registration keeps the peer held.
    pub fn set_bfd_scope(&self, index: Option<u32>, permit: Option<BfdPermit>) {
        *self.bfd_scope() = BfdScope { index, permit };
    }

    /// A retry may release the manager's hold only while still permitted.
    #[must_use]
    pub fn bfd_permits_start(&self) -> bool {
        self.bfd_scope().permitted()
    }

    /// Reject an unapproved inbound scope before replacing the primary,
    /// and an unapproved outbound scope before dialing it.
    #[must_use]
    pub fn bfd_permits_scope(&self, index: u32) -> bool {
        let scope = self.bfd_scope();
        scope.index.is_none_or(|pin| pin == index) && scope.permitted()
    }

    pub(crate) fn capture_bfd_permit(&mut self) {
        let permit = self.bfd_scope().permit.clone();
        self.opening_permit = permit;
    }

    pub(crate) fn bfd_permits_open(&self, index: Option<u32>) -> bool {
        let scope = self.bfd_scope();
        scope.index.is_none()
            || (scope.index == index && self.opening_permit == scope.permit && scope.permitted())
    }

    /// Whether fast external failover is on for this neighbor now.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.controls.enabled.load(Ordering::Relaxed)
    }

    /// Hot-apply the neighbor's setting to every session sharing this feed.
    pub fn set_enabled(&self, enabled: bool) {
        self.controls.enabled.store(enabled, Ordering::Relaxed);
    }
}

impl PartialEq for LinkStateFeed {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for LinkStateFeed {}

pub(crate) fn in_prefix(addr: IpAddr, prefix: IpAddr, len: u8) -> bool {
    match (addr, prefix) {
        (IpAddr::V4(addr), IpAddr::V4(prefix)) if len <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(addr) & mask == u32::from(prefix) & mask
        }
        (IpAddr::V6(addr), IpAddr::V6(prefix)) if len <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(addr) & mask == u128::from(prefix) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// eth0 (ifindex 4) carrying `addresses`, with the given flags.
    fn snapshot(admin_up: bool, lower_up: bool, addresses: &[(&str, &str, u8)]) -> LinkSnapshot {
        LinkSnapshot {
            valid: true,
            links: BTreeMap::from([(
                4,
                LinkState {
                    name: "eth0".into(),
                    altnames: Vec::new(),
                    admin_up,
                    lower_up,
                    vrf: None,
                },
            )]),
            addresses: BTreeMap::from([(
                4,
                addresses
                    .iter()
                    .map(|(local, prefix, len)| InterfaceAddress {
                        local: local.parse().unwrap(),
                        prefix: prefix.parse().unwrap(),
                        prefix_len: *len,
                    })
                    .collect(),
            )]),
        }
    }

    const V4: &[(&str, &str, u8)] = &[("10.0.0.1", "10.0.0.0", 30)];

    fn down(
        snapshot: &LinkSnapshot,
        local: &str,
        peer: &str,
        known: Option<u32>,
    ) -> Option<LinkDownCause> {
        snapshot
            .connection_down(sock(local), sock(peer), None, known)
            .map(|down| down.cause)
    }

    /// Configuration accepts every name the kernel can look up. Reading one
    /// of them as another interface would hold strict BFD for good.
    #[test]
    fn a_link_answers_to_every_name_the_kernel_finds_it_by() {
        let mut links = snapshot(true, true, &[]);
        links.links.get_mut(&4).unwrap().altnames = vec!["enp1s0".into()];
        let (tx, rx) = watch::channel(Arc::new(links.clone()));
        let feed = LinkStateFeed::new(rx, true);
        for name in ["eth0", "enp1s0", "eth0:1"] {
            assert!(!feed.scope_reassigned(name, 4), "{name}");
        }
        assert!(feed.scope_reassigned("eth1", 4));
        assert!(feed.scope_reassigned("eth1:1", 4));
        // The alternative name moved to another interface.
        links.links.get_mut(&4).unwrap().altnames.clear();
        tx.send_replace(Arc::new(links));
        assert!(feed.scope_reassigned("enp1s0", 4));
    }

    #[test]
    fn snapshot_resolves_altnames_but_prefers_an_exact_primary() {
        let mut links = snapshot(true, true, &[]);
        links
            .links
            .get_mut(&4)
            .unwrap()
            .altnames
            .push("swp1".into());
        assert_eq!(links.ifindex_of("swp1"), Some(4));
        assert_eq!(links.ifindex_of("eth0"), Some(4));
        assert_eq!(links.ifindex_of("swp2"), None);
        // A primary with a higher index wins even in a mixed snapshot.
        links.links.insert(
            7,
            LinkState {
                name: "swp1".into(),
                altnames: Vec::new(),
                admin_up: false,
                lower_up: false,
                vrf: None,
            },
        );
        assert_eq!(links.ifindex_of("swp1"), Some(7));
        assert_eq!(links.ifindex_of("swp1:1"), Some(7));
        links.valid = false;
        assert_eq!(links.ifindex_of("swp1"), None);
    }

    #[test]
    fn healthy_link_is_not_down() {
        let up = snapshot(true, true, V4);
        assert_eq!(
            up.carrier(sock("10.0.0.1:179"), sock("10.0.0.2:4000"), None),
            Some(4)
        );
        assert_eq!(down(&up, "10.0.0.1:179", "10.0.0.2:4000", None), None);
    }

    /// Customers of two VRFs and a neighbor outside them can use one subnet.
    /// Each connection follows the interface in its own routing domain.
    #[test]
    fn an_interface_of_another_vrf_does_not_carry_the_connection() {
        let (local, peer) = (sock("10.0.0.1:179"), sock("10.0.0.2:4000"));
        let mut links = snapshot(true, true, V4);
        let eth0 = links.links[&4].clone();
        // eth0 is the customer's port, in the VRF device 3. eth1 is global.
        links.links.get_mut(&4).unwrap().vrf = Some(3);
        links.links.insert(7, eth0);
        let address = links.addresses[&4].clone();
        links.addresses.insert(7, address);
        assert_eq!(links.carrier(local, peer, None), Some(7));
        assert_eq!(links.carrier(local, peer, Some(3)), Some(4));
        assert_eq!(links.carrier(local, peer, Some(9)), None);

        let stopped = |links: &LinkSnapshot, vrf| {
            links
                .connection_down(local, peer, vrf, None)
                .map(|down| down.ifindex)
        };
        links.links.get_mut(&4).unwrap().lower_up = false;
        assert_eq!(stopped(&links, None), None, "the customer's port is down");
        assert_eq!(stopped(&links, Some(3)), Some(4));
        links.links.get_mut(&4).unwrap().lower_up = true;
        links.links.get_mut(&7).unwrap().lower_up = false;
        assert_eq!(stopped(&links, None), Some(7), "its own port is down");
        assert_eq!(stopped(&links, Some(3)), None);
    }

    #[test]
    fn each_cause_in_the_current_state_is_down() {
        let (local, peer) = ("10.0.0.1:179", "10.0.0.2:4000");
        assert_eq!(
            down(&snapshot(true, false, V4), local, peer, None),
            Some(LinkDownCause::CarrierLost)
        );
        assert_eq!(
            down(&snapshot(false, false, V4), local, peer, None),
            Some(LinkDownCause::AdminDown)
        );
        // The address is gone; only the remembered carrier ties it to eth0.
        assert_eq!(down(&snapshot(true, true, &[]), local, peer, None), None);
        assert_eq!(
            down(&snapshot(true, true, &[]), local, peer, Some(4)),
            Some(LinkDownCause::AddressRemoved)
        );
        assert_eq!(
            down(
                &LinkSnapshot {
                    valid: true,
                    ..LinkSnapshot::default()
                },
                local,
                peer,
                Some(4)
            ),
            Some(LinkDownCause::InterfaceRemoved)
        );
    }

    /// A link entry missing while its addresses remain is an inconsistent
    /// table, not a deletion (which removes the addresses too).
    #[test]
    fn addresses_without_their_link_are_unknown() {
        let mut orphan = snapshot(true, true, V4);
        orphan.links.clear();
        assert_eq!(
            down(&orphan, "10.0.0.1:179", "10.0.0.2:4000", Some(4)),
            None
        );
        let ll = &[("fe80::1", "fe80::", 64)];
        let mut orphan = snapshot(true, true, ll);
        orphan.links.clear();
        assert_eq!(
            down(&orphan, "[fe80::1%4]:179", "[fe80::2%4]:4000", None),
            None
        );
    }

    #[test]
    fn an_invalid_snapshot_proves_nothing() {
        let mut gone = snapshot(true, false, V4);
        gone.valid = false;
        assert_eq!(down(&gone, "10.0.0.1:179", "10.0.0.2:4000", Some(4)), None);
        // An empty table that is not valid (failed dump) is not "everything
        // was removed".
        let empty = LinkSnapshot::default();
        assert_eq!(down(&empty, "10.0.0.1:179", "10.0.0.2:4000", Some(4)), None);
    }

    #[test]
    fn address_moved_or_readded_is_not_down() {
        // Removed and re-added before the check: the level state is healthy.
        assert_eq!(
            down(
                &snapshot(true, true, V4),
                "10.0.0.1:179",
                "10.0.0.2:4000",
                Some(4)
            ),
            None
        );
    }

    #[test]
    fn loopback_sourced_and_multihop_sessions_are_not_judged() {
        let carrier_down = snapshot(true, false, &[("10.0.0.1", "10.0.0.0", 24)]);
        assert_eq!(
            down(&carrier_down, "192.0.2.1:179", "10.0.0.2:4000", None),
            None
        );
        assert_eq!(
            down(&carrier_down, "10.0.0.1:179", "198.51.100.9:4000", None),
            None
        );
    }

    #[test]
    fn point_to_point_and_host_prefixes() {
        let ptp = snapshot(true, false, &[("10.0.0.1", "10.9.9.9", 32)]);
        assert_eq!(
            down(&ptp, "10.0.0.1:179", "10.9.9.9:4000", None),
            Some(LinkDownCause::CarrierLost)
        );
        let host = snapshot(true, false, &[("2001:db8::1", "2001:db8::1", 128)]);
        assert_eq!(
            down(&host, "[2001:db8::1]:179", "[2001:db8::2]:4000", None),
            None
        );
    }

    #[test]
    fn v4_mapped_socket_addresses_match() {
        let carrier_down = snapshot(true, false, V4);
        assert_eq!(
            down(
                &carrier_down,
                "[::ffff:10.0.0.1]:179",
                "[::ffff:10.0.0.2]:4000",
                None
            ),
            Some(LinkDownCause::CarrierLost)
        );
    }

    #[test]
    fn link_local_uses_the_socket_scope() {
        let ll = &[("fe80::1", "fe80::", 64)];
        let carrier_down = snapshot(true, false, ll);
        assert_eq!(
            down(&carrier_down, "[fe80::1%4]:179", "[fe80::2%4]:4000", None),
            Some(LinkDownCause::CarrierLost)
        );
        // Same fe80::1 on another interface (ifindex 5, absent: removed).
        assert_eq!(
            down(&carrier_down, "[fe80::1%5]:179", "[fe80::2%5]:4000", None),
            Some(LinkDownCause::InterfaceRemoved)
        );
        assert_eq!(
            down(
                &snapshot(true, true, ll),
                "[fe80::1%4]:179",
                "[fe80::2%4]:4000",
                None
            ),
            None
        );
        // No zone cannot be proven.
        assert_eq!(
            down(&carrier_down, "[fe80::1]:179", "[fe80::2]:4000", None),
            None
        );
    }

    /// The same link-local address exists on many links; only the scope of
    /// the socket names the right one.
    #[test]
    fn a_link_local_session_is_carried_by_its_socket_scope() {
        let healthy = snapshot(true, true, &[("fe80::1", "fe80::", 64)]);
        for (local, remote, carrier) in [
            ("[fe80::1%4]:179", "[fe80::2%4]:4000", Some(4)),
            ("[fe80::1]:179", "[fe80::2]:4000", None),
        ] {
            assert_eq!(healthy.carrier(sock(local), sock(remote), None), carrier);
        }
    }

    #[test]
    fn prefix_length_boundaries() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_prefix(ip("10.1.2.3"), ip("0.0.0.0"), 0));
        assert!(!in_prefix(ip("10.1.2.3"), ip("10.1.2.3"), 33));
        assert!(!in_prefix(ip("10.1.2.3"), ip("::"), 0));
        assert!(in_prefix(ip("::1"), ip("::"), 0));
        assert!(!in_prefix(ip("::1"), ip("::"), 129));
    }
}
