//! Read surface over the input `retain_pre_policy` keeps.
//!
//! One page is built on the session task: it shows each route as import
//! policy is given it, with the validation state it has now. The caller reads
//! pages directly from the session; the peer manager only resolves the
//! neighbor.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_fsm::SessionState;
use rustbgpd_policy::NextHopAction;
use rustbgpd_policy::ir::CompiledChain;
use rustbgpd_rib::route::AspaContextId;
use rustbgpd_rib::{AttrSet, PeerId, PeerScope, Route, RouteOrigin};
use rustbgpd_rpki::ValidationSnapshot;
use rustbgpd_wire::{
    Afi, AspaValidation, Ipv4Prefix, Ipv6Prefix, PathAttribute, Prefix, RpkiValidation, Safi,
};
use tokio::sync::{mpsc, oneshot};

use super::inbound::RouteAttrBundle;
use super::validation_retention::{
    RetainedKey, RetainedReach, RetainedRoute, ValidationRetention, family_index, prefix_afi,
};
use super::{LazyLocalAddr, PeerSession, resolve_import_nexthop};
use crate::handle::{PeerCommand, PeerHandle, SessionQueryOutcome};

/// Most routes one page returns.
pub const PRE_POLICY_MAX_PAGE_SIZE: usize = 1000;

/// Why a family's retained input is not everything the peer announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrePolicyGap {
    /// Retention started after routes may have arrived.
    StartedLate,
    /// The peer is re-sending the family.
    Refreshing,
    /// A refresh ended and the routes the peer did not re-send are being
    /// removed.
    Sweeping,
    /// The last refresh did not finish before its deadline.
    RefreshTimedOut,
    /// A received-prefix or path limit withheld a route import policy was
    /// given.
    LimitWithheld,
    /// The family has more routes than retention keeps.
    CeilingExceeded,
    /// The RIB still holds routes of the previous connection, which are not
    /// in this session's input.
    GracefulRestart,
}

impl PrePolicyGap {
    /// Stable token for operator surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StartedLate => "started_late",
            Self::Refreshing => "refreshing",
            Self::Sweeping => "sweeping",
            Self::RefreshTimedOut => "refresh_timed_out",
            Self::LimitWithheld => "limit_withheld",
            Self::CeilingExceeded => "ceiling_exceeded",
            Self::GracefulRestart => "graceful_restart",
        }
    }
}

/// The one thing that completes a family's retained input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrePolicyAction {
    /// Request a route refresh.
    RouteRefresh,
    /// Reset the session: the peer cannot mark where a refresh ends.
    SessionReset,
    /// Nothing: it completes on its own.
    Wait,
}

impl PrePolicyAction {
    /// Stable token for operator surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RouteRefresh => "route_refresh",
            Self::SessionReset => "session_reset",
            Self::Wait => "wait",
        }
    }
}

/// State of one negotiated unicast family's retained input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrePolicyFamily {
    /// IPv4 or IPv6 unicast.
    pub afi: Afi,
    /// `None` when the family is complete.
    pub gap: Option<(PrePolicyGap, PrePolicyAction)>,
    /// Routes held now.
    pub routes: usize,
    /// Routes the family may hold.
    pub ceiling: usize,
    /// The peer's End-of-RIB arrived on this session. Before it, a complete
    /// family holds what has arrived so far.
    pub end_of_rib: bool,
}

/// What a page was read from. Equal versions mean the same routes and the
/// same validation data.
#[derive(Debug, Clone)]
pub struct PrePolicyVersion {
    store: (u64, u64),
    validation: Option<ValidationSnapshot>,
}

impl PrePolicyVersion {
    /// Version of a store state, read with `validation`.
    #[must_use]
    pub fn new(store: (u64, u64), validation: Option<ValidationSnapshot>) -> Self {
        Self { store, validation }
    }

    /// Identifies one store: it changes when the session or the setting
    /// restarts, and stays the same while routes come and go.
    #[must_use]
    pub fn store_instance(&self) -> u64 {
        self.store.0
    }
}

impl PartialEq for PrePolicyVersion {
    fn eq(&self, other: &Self) -> bool {
        fn same<T>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
        }
        let tables = |version: &Self| {
            version.validation.as_ref().map_or((None, None), |tables| {
                (tables.vrp_table.clone(), tables.aspa_table.clone())
            })
        };
        let (own, others) = (tables(self), tables(other));
        self.store == other.store
            && same(own.0.as_ref(), others.0.as_ref())
            && same(own.1.as_ref(), others.1.as_ref())
    }
}

/// One retained route.
#[derive(Debug, Clone)]
pub struct PrePolicyRoute {
    /// The route as import policy is given it.
    pub route: Route,
    /// Whether import policy accepted it when it was last evaluated. An
    /// accepted-prefix limit can still withhold it.
    pub accepted: bool,
}

/// What `next-hop self` installs for an imported route of this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrePolicyNextHopSelf {
    /// For an IPv4 prefix; `None` keeps the received next hop.
    pub ipv4: Option<IpAddr>,
    /// For an IPv6 prefix; `None` keeps the received next hop.
    pub ipv6: Option<IpAddr>,
}

impl PrePolicyNextHopSelf {
    /// The next hop for a route of `prefix` received with `received`.
    #[must_use]
    pub fn resolve(&self, prefix: Prefix, received: IpAddr) -> IpAddr {
        match prefix {
            Prefix::V4(_) => self.ipv4,
            Prefix::V6(_) => self.ipv6,
        }
        .unwrap_or(received)
    }
}

/// One page of a session's retained input, with everything a caller needs to
/// evaluate a policy on it.
#[derive(Debug, Clone)]
pub struct PrePolicyPage {
    /// `retain_pre_policy` is on. When it is off nothing else is filled in.
    pub enabled: bool,
    /// The session is Established. Otherwise no family or route is listed.
    pub established: bool,
    /// Every negotiated unicast family.
    pub families: Vec<PrePolicyFamily>,
    /// Routes in `(prefix, path_id)` order, IPv4 before IPv6.
    pub routes: Vec<PrePolicyRoute>,
    /// More routes follow the last one.
    pub has_more: bool,
    /// Neighbor table as of the turn the page was read, so rows keep the
    /// endpoint they were read with across a later rebind.
    pub peer_scope: PeerScope,
    /// What the page was read from.
    pub version: PrePolicyVersion,
    /// Neighbor ASN import policy sees.
    pub peer_asn: Option<u32>,
    /// Peer group import policy sees.
    pub peer_group: Option<String>,
    /// What `next-hop self` resolves to in import policy.
    pub next_hop_self: PrePolicyNextHopSelf,
    /// `local_asn` prepended to `AS_PATH` before import policy runs when the
    /// session is eBGP (non-RS-client) with `local_asn_mode = "prepend-both"`.
    /// `ListPrePolicyRoutes` leaves routes as received; `ComparePolicy`
    /// applies this through the same helper as the live inbound path.
    pub import_local_asn_prepend: Option<u32>,
    /// The installed import chain.
    pub chain: Option<Arc<CompiledChain>>,
}

/// Reads one session's retained input. Holding it does not keep the session
/// alive.
#[derive(Debug, Clone)]
pub struct PrePolicyReader(mpsc::WeakSender<PeerCommand>);

impl PrePolicyReader {
    /// Reader for the session that receives `commands`.
    #[must_use]
    pub fn new(commands: &mpsc::Sender<PeerCommand>) -> Self {
        Self(commands.downgrade())
    }

    /// The page after `after`, of `afi` or of both families.
    pub async fn page(
        &self,
        afi: Option<Afi>,
        after: Option<(Prefix, u32)>,
        page_size: usize,
        deadline: Duration,
    ) -> SessionQueryOutcome<PrePolicyPage> {
        let Some(commands) = self.0.upgrade() else {
            return SessionQueryOutcome::SessionGone;
        };
        PeerHandle::query_outcome(commands, deadline, |reply| {
            PeerCommand::ListPrePolicyRoutes {
                afi,
                after,
                page_size,
                reply,
            }
        })
        .await
    }
}

/// What a page's routes share when they share an attribute set.
struct SharedInput {
    attributes: Arc<AttrSet>,
    origin_asn: Option<u32>,
    aspa_state: AspaValidation,
}

impl PeerSession {
    /// Local ASN prepended to inbound `AS_PATH` before import policy runs for
    /// `local_asn_mode = "prepend-both"`.
    pub(super) fn inbound_local_asn_prepend(&self, is_ebgp: bool) -> Option<u32> {
        (is_ebgp
            && !self.config.route_server_client
            && self.config.peer.local_asn != self.config.peer.global_asn
            && self.config.peer.local_asn_mode == rustbgpd_fsm::LocalAsnMode::PrependBoth)
            .then_some(self.config.peer.local_asn)
    }

    /// Answer [`PeerCommand::ListPrePolicyRoutes`]. Read-only, and bounded by
    /// [`PRE_POLICY_MAX_PAGE_SIZE`].
    pub(super) fn answer_pre_policy_routes(
        &mut self,
        afi: Option<Afi>,
        after: Option<&RetainedKey>,
        page_size: usize,
        reply: oneshot::Sender<PrePolicyPage>,
    ) {
        let established = self.fsm.state() == SessionState::Established;
        let is_ebgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn != self.config.peer.local_asn);
        let aspa_context = self.aspa_context_id();
        let store = self
            .validation_retention
            .as_ref()
            .filter(|_| self.config.retain_pre_policy);
        let validation = self.validation_rx.as_ref().map(|rx| rx.borrow().clone());
        let mut page = PrePolicyPage {
            enabled: self.config.retain_pre_policy,
            established,
            families: Vec::new(),
            routes: Vec::new(),
            has_more: false,
            peer_scope: PeerScope::default(),
            version: PrePolicyVersion::new(
                store.map_or((0, 0), ValidationRetention::version),
                validation,
            ),
            peer_asn: self.negotiated.as_ref().map(|n| n.peer_asn),
            peer_group: self.config.peer_group.clone(),
            next_hop_self: self.pre_policy_next_hop_self(),
            import_local_asn_prepend: established
                .then(|| self.inbound_local_asn_prepend(is_ebgp))
                .flatten(),
            chain: self
                .import_policy
                .as_ref()
                .map(rustbgpd_policy::PolicyChain::compiled_shared),
        };
        if let Some(store) = store.filter(|_| established) {
            page.families = self.pre_policy_families(store);
            let limit = page_size.clamp(1, PRE_POLICY_MAX_PAGE_SIZE);
            let mut rows = store.rows(afi, after).peekable();
            let mut shared = HashMap::new();
            if rows.peek().is_some() {
                let rib_peer = self.rib_peer();
                page.peer_scope = PeerScope::capture();
                page.routes = rows
                    .by_ref()
                    .take(limit)
                    .map(|(key, input)| PrePolicyRoute {
                        route: self.pre_policy_route(
                            *key,
                            input,
                            page.version.validation.as_ref(),
                            aspa_context,
                            rib_peer,
                            &mut shared,
                        ),
                        accepted: input.permitted(),
                    })
                    .collect();
            }
            page.has_more = rows.next().is_some();
        }
        let _ = reply.send(page);
    }

    /// Ask live import's own resolution for each family.
    pub(super) fn pre_policy_next_hop_self(&self) -> PrePolicyNextHopSelf {
        let mut local_addr = LazyLocalAddr::default();
        let extended_nexthop_ipv4 = self.use_extended_nexthop_ipv4();
        let mut resolve = |unspecified: IpAddr, prefix| {
            let resolved = resolve_import_nexthop(
                Some(&NextHopAction::Self_),
                unspecified,
                prefix,
                self.read_half.as_ref(),
                &mut local_addr,
                extended_nexthop_ipv4,
                &self.config,
            );
            // The received next hop comes back when there is no local one.
            (resolved != unspecified).then_some(resolved)
        };
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0));
        PrePolicyNextHopSelf {
            ipv4: resolve(Ipv4Addr::UNSPECIFIED.into(), v4),
            ipv6: resolve(Ipv6Addr::UNSPECIFIED.into(), v6),
        }
    }

    /// State of every negotiated unicast family of an Established session.
    fn pre_policy_families(&self, store: &ValidationRetention) -> Vec<PrePolicyFamily> {
        let ceilings = self.pre_policy_ceilings();
        self.negotiated_unicast()
            .into_iter()
            .map(|(afi, safi)| {
                let gap = store.gap(afi).or_else(|| {
                    self.rib_may_retain((afi, safi))
                        .then_some(PrePolicyGap::GracefulRestart)
                });
                PrePolicyFamily {
                    afi,
                    gap: gap.map(|gap| {
                        let action = match gap {
                            PrePolicyGap::Refreshing
                            | PrePolicyGap::Sweeping
                            | PrePolicyGap::GracefulRestart => PrePolicyAction::Wait,
                            _ if self.refresh_completes_retention() => {
                                PrePolicyAction::RouteRefresh
                            }
                            _ => PrePolicyAction::SessionReset,
                        };
                        (gap, action)
                    }),
                    routes: store.held(afi),
                    ceiling: ceilings[family_index(afi)],
                    end_of_rib: self.received_eor_families.contains(&(afi, safi)),
                }
            })
            .collect()
    }

    /// Rebuild the route import policy is given for one retained input.
    fn pre_policy_route(
        &self,
        (prefix, path_id): RetainedKey,
        input: &RetainedRoute,
        validation: Option<&ValidationSnapshot>,
        aspa_context: AspaContextId,
        peer: PeerId,
        shared: &mut HashMap<(*const AttrSet, bool, Afi), SharedInput>,
    ) -> Route {
        let is_ebgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn != self.config.peer.local_asn);
        let afi = prefix_afi(prefix);
        let (attrs, reach) = input.input();
        let body = matches!(reach, RetainedReach::Body);
        let common = shared
            .entry((Arc::as_ptr(attrs), body, afi))
            .or_insert_with(|| {
                let visible: Vec<PathAttribute> = attrs
                    .iter()
                    .filter_map(|attr| self.policy_attribute(is_ebgp, attr))
                    .collect();
                let mut bundle = RouteAttrBundle::new(&visible, None);
                let attributes = Arc::clone(if body {
                    bundle.unicast()
                } else {
                    bundle.mp_unicast()
                });
                let as_path = visible.iter().find_map(|attr| match attr {
                    PathAttribute::AsPath(path) => Some(path),
                    _ => None,
                });
                SharedInput {
                    attributes,
                    origin_asn: rustbgpd_rpki::rpki_origin(
                        as_path,
                        (!is_ebgp).then_some(self.config.peer.local_asn),
                    ),
                    aspa_state: validation.filter(|_| is_ebgp).map_or(
                        AspaValidation::Unknown,
                        |tables| {
                            tables
                                .validate_aspa_detailed(
                                    as_path,
                                    (afi, Safi::Unicast),
                                    self.aspa_validation_context(),
                                )
                                .state
                        },
                    ),
                }
            });
        let (next_hop, link_local_next_hop) = match reach {
            RetainedReach::Body => (Self::body_next_hop(attrs), None),
            RetainedReach::Mp {
                next_hop,
                link_local_next_hop,
                ..
            } => (next_hop, link_local_next_hop),
        };
        Route {
            prefix,
            next_hop,
            link_local_next_hop,
            next_hop_scope: self.link_local_next_hop_scope(next_hop, link_local_next_hop),
            peer,
            attributes: Arc::clone(&common.attributes),
            received_as_path: None,
            received_at: input.received_at(),
            origin_type: if is_ebgp {
                RouteOrigin::Ebgp
            } else {
                RouteOrigin::Ibgp
            },
            peer_router_id: self
                .negotiated
                .as_ref()
                .map_or(std::net::Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id,
            validation_state: validation.map_or(RpkiValidation::NotFound, |tables| {
                tables.validate_rpki(&prefix, common.origin_asn)
            }),
            aspa_state: common.aspa_state,
            aspa_context,
        }
    }
}
