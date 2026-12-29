use std::collections::BTreeSet;
use std::net::IpAddr;

use sha2::{Digest, Sha256};
use tonic::Status;

use crate::import_roster::ImportRosterReader;
use crate::peer_types::{
    PeerKey, PolicyEvent, SessionEvent, SessionLifecycleEventType, SessionNotificationEventType,
};
use crate::proto;
use crate::rib_service::{parse_route_event_prefix_filter, route_event_afi_filter};
use rustbgpd_rib::RouteEventType;
use rustbgpd_wire::{Afi, Prefix, RouteDistinguisher};

#[derive(Clone)]
pub(crate) struct WatchEventsFilter {
    categories: BTreeSet<i32>,
    event_types: BTreeSet<i32>,
    peer: Option<PeerKey>,
    afi: Option<Afi>,
    prefix: Option<Prefix>,
}

impl WatchEventsFilter {
    pub(super) fn has_scoped_peer(&self) -> bool {
        self.peer
            .as_ref()
            .is_some_and(|peer| peer.interface.is_some())
    }

    pub(super) fn matches_route_event(&self, event: &rustbgpd_rib::RouteEvent) -> bool {
        if !self.wants_route_events() {
            return false;
        }

        let event_type = route_event_type_to_bgp_event_type(event.event_type);
        if !self.event_types.is_empty() && !self.event_types.contains(&(event_type as i32)) {
            return false;
        }

        if let Some(afi) = self.afi {
            match (afi, event.prefix) {
                (Afi::Ipv4, Prefix::V4(_)) | (Afi::Ipv6, Prefix::V6(_)) => {}
                _ => return false,
            }
        }

        if let Some(peer) = &self.peer
            && !event.involves(peer.address, peer.interface.as_deref())
        {
            return false;
        }

        if let Some(prefix) = self.prefix
            && event.prefix != prefix
        {
            return false;
        }

        true
    }

    pub(super) fn wants_route_events(&self) -> bool {
        (self.categories.is_empty()
            || self
                .categories
                .contains(&(proto::EventCategory::Route as i32)))
            && self.event_types_match_route_category()
    }

    pub(super) fn wants_session_events(&self) -> bool {
        (self.categories.is_empty()
            || self
                .categories
                .contains(&(proto::EventCategory::Session as i32)))
            && self.afi.is_none()
            && self.prefix.is_none()
            && self.event_types_match_session_category()
    }

    pub(super) fn wants_policy_events(&self) -> bool {
        let policy_category_requested = self
            .categories
            .contains(&(proto::EventCategory::Policy as i32));
        let policy_type_allowed = self.event_types_match_policy_category();
        let policy_selected = policy_category_requested
            || (self.categories.is_empty() && !self.event_types.is_empty() && policy_type_allowed);
        policy_selected && self.afi.is_none() && self.prefix.is_none() && policy_type_allowed
    }

    pub(super) fn wants_dataplane_events(&self) -> bool {
        let dataplane_category_requested = self
            .categories
            .contains(&(proto::EventCategory::Dataplane as i32));
        let dataplane_type_allowed = self.event_types_match_dataplane_category();
        let dataplane_selected = dataplane_category_requested
            || (self.categories.is_empty()
                && !self.event_types.is_empty()
                && dataplane_type_allowed);
        dataplane_selected && dataplane_type_allowed
    }

    pub(super) fn matches_dataplane_bgp_event(&self, event: &proto::BgpEvent) -> bool {
        if !self.wants_dataplane_events()
            || event.category != proto::EventCategory::Dataplane as i32
        {
            return false;
        }
        let Ok(event_type) = proto::BgpEventType::try_from(event.event_type) else {
            return false;
        };
        if event_type == proto::BgpEventType::StreamLagged {
            return true;
        }
        if !dataplane_bgp_event_type_allowed(event_type) {
            return false;
        }
        if !self.event_types.is_empty() && !self.event_types.contains(&event.event_type) {
            return false;
        }

        let has_route_filters = self.peer.is_some() || self.afi.is_some() || self.prefix.is_some();
        if has_route_filters && !dataplane_bgp_event_type_has_route(event_type) {
            return false;
        }

        if let Some(peer) = &self.peer {
            let interface = match &event.payload {
                Some(proto::bgp_event::Payload::DataplaneRoute(route)) => {
                    (!route.peer_interface.is_empty()).then_some(route.peer_interface.as_str())
                }
                _ => None,
            };
            if event.peer_address.parse::<IpAddr>().ok() != Some(peer.address)
                || interface != peer.interface.as_deref()
            {
                return false;
            }
        }
        if let Some(afi) = self.afi {
            match (afi, event.afi_safi) {
                (Afi::Ipv4, value) if value == proto::AddressFamily::Ipv4Unicast as i32 => {}
                (Afi::Ipv6, value) if value == proto::AddressFamily::Ipv6Unicast as i32 => {}
                _ => return false,
            }
        }
        if let Some(prefix) = self.prefix {
            let event_prefix =
                parse_route_event_prefix_filter(&event.prefix, event.prefix_length, self.afi)
                    .ok()
                    .flatten();
            if event_prefix != Some(prefix) {
                return false;
            }
        }

        true
    }

    pub(super) fn wants_evpn_events(&self) -> bool {
        let evpn_category_requested = self
            .categories
            .contains(&(proto::EventCategory::Evpn as i32));
        let evpn_type_allowed = self.event_types_match_evpn_category();
        let evpn_selected = evpn_category_requested
            || (self.categories.is_empty() && !self.event_types.is_empty() && evpn_type_allowed);
        evpn_selected && self.afi.is_none() && self.prefix.is_none() && evpn_type_allowed
    }

    pub(super) fn wants_bfd_events(&self) -> bool {
        // BFD events are peer-scoped but carry no family/prefix, so a
        // family/prefix-filtered request never selects them (like session /
        // EVPN). Opt-in: not part of the default route+session set.
        let bfd_category_requested = self
            .categories
            .contains(&(proto::EventCategory::Bfd as i32));
        let bfd_type_allowed = self.event_types_match_bfd_category();
        let bfd_selected = bfd_category_requested
            || (self.categories.is_empty() && !self.event_types.is_empty() && bfd_type_allowed);
        bfd_selected && self.afi.is_none() && self.prefix.is_none() && bfd_type_allowed
    }

    pub(super) fn matches_bfd_event(&self, event: &proto::BgpEvent) -> bool {
        if !self.wants_bfd_events() || event.category != proto::EventCategory::Bfd as i32 {
            return false;
        }
        let Ok(event_type) = proto::BgpEventType::try_from(event.event_type) else {
            return false;
        };
        if event_type == proto::BgpEventType::StreamLagged {
            return true;
        }
        if !bfd_bgp_event_type_allowed(event_type) {
            return false;
        }
        if !self.event_types.is_empty() && !self.event_types.contains(&event.event_type) {
            return false;
        }
        if let Some(peer) = &self.peer {
            let interface = match &event.payload {
                Some(proto::bgp_event::Payload::Bfd(session)) => {
                    (!session.peer_interface.is_empty()).then_some(session.peer_interface.as_str())
                }
                _ => None,
            };
            if event.peer_address.parse::<IpAddr>().ok() != Some(peer.address)
                || interface != peer.interface.as_deref()
            {
                return false;
            }
        }
        true
    }

    pub(super) fn matches_session_event(&self, event: &SessionEvent) -> bool {
        if !self.wants_session_events() {
            return false;
        }

        let (event_type, event_peer, event_label) = match event {
            SessionEvent::Lifecycle(event) => (
                session_lifecycle_event_type_to_bgp_event_type(event.event_type),
                event.peer,
                event.peer_label.as_deref(),
            ),
            SessionEvent::Notification(event) => (
                session_notification_event_type_to_bgp_event_type(event.event_type),
                event.peer,
                event.peer_label.as_deref(),
            ),
        };
        if !self.event_types.is_empty() && !self.event_types.contains(&(event_type as i32)) {
            return false;
        }

        if let Some(peer) = &self.peer
            && !peer.names_event(event_peer, event_label)
        {
            return false;
        }

        true
    }

    pub(super) fn matches_policy_event(&self, event: &PolicyEvent) -> bool {
        if !self.wants_policy_events() {
            return false;
        }

        if !self.event_types.is_empty()
            && !self
                .event_types
                .contains(&(proto::BgpEventType::PolicyChanged as i32))
        {
            return false;
        }

        if let Some(peer) = &self.peer
            && !event
                .peer
                .is_some_and(|address| peer.names_event(address, event.peer_label.as_deref()))
        {
            return false;
        }

        true
    }

    pub(super) fn matches_evpn_event(&self, event: &rustbgpd_rib::EvpnRouteEvent) -> bool {
        if !self.wants_evpn_events() {
            return false;
        }

        let event_type = route_event_type_to_evpn_bgp_event_type(event.event_type);
        if !self.event_types.is_empty() && !self.event_types.contains(&(event_type as i32)) {
            return false;
        }

        if let Some(peer) = &self.peer
            && !event.involves(peer.address, peer.interface.as_deref())
        {
            return false;
        }

        true
    }

    fn event_types_match_route_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                matches!(
                    proto::BgpEventType::try_from(*event_type),
                    Ok(proto::BgpEventType::RouteAdded
                        | proto::BgpEventType::RouteWithdrawn
                        | proto::BgpEventType::RouteBestChanged
                        | proto::BgpEventType::RoutePolicyFiltered
                        | proto::BgpEventType::StreamLagged)
                )
            })
    }

    fn event_types_match_session_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                matches!(
                    proto::BgpEventType::try_from(*event_type),
                    Ok(proto::BgpEventType::SessionStateChanged
                        | proto::BgpEventType::SessionEstablished
                        | proto::BgpEventType::SessionLost
                        | proto::BgpEventType::PeerEnabled
                        | proto::BgpEventType::PeerDisabled
                        | proto::BgpEventType::PeerAdded
                        | proto::BgpEventType::PeerRemoved
                        | proto::BgpEventType::MaxPrefixWarning
                        | proto::BgpEventType::NotificationSent
                        | proto::BgpEventType::NotificationReceived
                        | proto::BgpEventType::StreamLagged)
                )
            })
    }

    fn event_types_match_policy_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                matches!(
                    proto::BgpEventType::try_from(*event_type),
                    Ok(proto::BgpEventType::PolicyChanged | proto::BgpEventType::StreamLagged)
                )
            })
    }

    fn event_types_match_dataplane_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                proto::BgpEventType::try_from(*event_type)
                    .is_ok_and(dataplane_bgp_event_type_allowed)
            })
    }

    fn event_types_match_evpn_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                matches!(
                    proto::BgpEventType::try_from(*event_type),
                    Ok(proto::BgpEventType::EvpnRouteAdded
                        | proto::BgpEventType::EvpnRouteWithdrawn
                        | proto::BgpEventType::EvpnRouteBestChanged
                        | proto::BgpEventType::StreamLagged)
                )
            })
    }

    fn event_types_match_bfd_category(&self) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|event_type| {
                proto::BgpEventType::try_from(*event_type).is_ok_and(bfd_bgp_event_type_allowed)
            })
    }
}

fn bfd_bgp_event_type_allowed(event_type: proto::BgpEventType) -> bool {
    matches!(
        event_type,
        proto::BgpEventType::BfdSessionUp
            | proto::BgpEventType::BfdSessionDown
            | proto::BgpEventType::BfdSessionStateChanged
            | proto::BgpEventType::StreamLagged
    )
}

fn dataplane_bgp_event_type_allowed(event_type: proto::BgpEventType) -> bool {
    matches!(
        event_type,
        proto::BgpEventType::DataplaneStatusChanged
            | proto::BgpEventType::DataplaneRouteInstalled
            | proto::BgpEventType::DataplaneRouteWithdrawn
            | proto::BgpEventType::DataplaneRouteFailed
            | proto::BgpEventType::StreamLagged
    )
}

fn dataplane_bgp_event_type_has_route(event_type: proto::BgpEventType) -> bool {
    matches!(
        event_type,
        proto::BgpEventType::DataplaneRouteInstalled
            | proto::BgpEventType::DataplaneRouteWithdrawn
            | proto::BgpEventType::DataplaneRouteFailed
    )
}

pub(crate) struct SessionEventHistoryFilter {
    pub(super) peer: Option<PeerKey>,
    pub(super) event_types: BTreeSet<SessionLifecycleEventType>,
    pub(super) limit: usize,
}

pub(crate) struct PolicyEventHistoryFilter {
    pub(super) peer: Option<PeerKey>,
    pub(super) limit: usize,
}

pub(crate) struct EvpnEventHistoryFilter {
    pub(super) peer: Option<PeerKey>,
    pub(super) event_types: BTreeSet<RouteEventType>,
    pub(super) route_type: Option<u8>,
    pub(super) rd: Option<RouteDistinguisher>,
    pub(super) limit: usize,
    pub(super) before_seq: Option<u64>,
    pub(super) query_identity: String,
}

pub(super) fn route_event_type_to_bgp_event_type(
    event_type: RouteEventType,
) -> proto::BgpEventType {
    match event_type {
        RouteEventType::Added => proto::BgpEventType::RouteAdded,
        RouteEventType::Withdrawn => proto::BgpEventType::RouteWithdrawn,
        RouteEventType::BestChanged => proto::BgpEventType::RouteBestChanged,
        RouteEventType::PolicyFiltered => proto::BgpEventType::RoutePolicyFiltered,
    }
}

pub(super) fn route_event_type_to_evpn_bgp_event_type(
    event_type: RouteEventType,
) -> proto::BgpEventType {
    match event_type {
        RouteEventType::Added => proto::BgpEventType::EvpnRouteAdded,
        RouteEventType::Withdrawn => proto::BgpEventType::EvpnRouteWithdrawn,
        RouteEventType::BestChanged => proto::BgpEventType::EvpnRouteBestChanged,
        RouteEventType::PolicyFiltered => proto::BgpEventType::Unspecified,
    }
}

fn bgp_event_type_to_session_event_type(
    event_type: proto::BgpEventType,
) -> Option<SessionLifecycleEventType> {
    match event_type {
        proto::BgpEventType::SessionStateChanged => Some(SessionLifecycleEventType::StateChanged),
        proto::BgpEventType::SessionEstablished => Some(SessionLifecycleEventType::Established),
        proto::BgpEventType::SessionLost => Some(SessionLifecycleEventType::Lost),
        proto::BgpEventType::PeerEnabled => Some(SessionLifecycleEventType::PeerEnabled),
        proto::BgpEventType::PeerDisabled => Some(SessionLifecycleEventType::PeerDisabled),
        proto::BgpEventType::PeerAdded => Some(SessionLifecycleEventType::PeerAdded),
        proto::BgpEventType::PeerRemoved => Some(SessionLifecycleEventType::PeerRemoved),
        proto::BgpEventType::MaxPrefixWarning => Some(SessionLifecycleEventType::MaxPrefixWarning),
        proto::BgpEventType::Unspecified
        | proto::BgpEventType::RouteAdded
        | proto::BgpEventType::RouteWithdrawn
        | proto::BgpEventType::RouteBestChanged
        | proto::BgpEventType::RoutePolicyFiltered
        | proto::BgpEventType::EvpnRouteAdded
        | proto::BgpEventType::EvpnRouteWithdrawn
        | proto::BgpEventType::EvpnRouteBestChanged
        | proto::BgpEventType::NotificationSent
        | proto::BgpEventType::NotificationReceived
        | proto::BgpEventType::PolicyChanged
        | proto::BgpEventType::DataplaneStatusChanged
        | proto::BgpEventType::DataplaneRouteInstalled
        | proto::BgpEventType::DataplaneRouteWithdrawn
        | proto::BgpEventType::DataplaneRouteFailed
        | proto::BgpEventType::BfdSessionUp
        | proto::BgpEventType::BfdSessionDown
        | proto::BgpEventType::BfdSessionStateChanged
        | proto::BgpEventType::StreamLagged => None,
    }
}

fn parse_category_filter(categories: &[i32]) -> Result<BTreeSet<i32>, Status> {
    let mut parsed = BTreeSet::new();
    for category in categories {
        let category = proto::EventCategory::try_from(*category)
            .map_err(|_| Status::invalid_argument("unknown event category"))?;
        match category {
            proto::EventCategory::Route
            | proto::EventCategory::Session
            | proto::EventCategory::Policy
            | proto::EventCategory::Dataplane
            | proto::EventCategory::Evpn
            | proto::EventCategory::Bfd => {
                parsed.insert(category as i32);
            }
            proto::EventCategory::Unspecified => {
                return Err(Status::invalid_argument(
                    "EVENT_CATEGORY_UNSPECIFIED is not a valid filter",
                ));
            }
        }
    }
    Ok(parsed)
}

fn parse_event_type_filter(event_types: &[i32]) -> Result<BTreeSet<i32>, Status> {
    let mut parsed = BTreeSet::new();
    for event_type in event_types {
        let event_type = proto::BgpEventType::try_from(*event_type)
            .map_err(|_| Status::invalid_argument("unknown event type"))?;
        match event_type {
            proto::BgpEventType::RouteAdded
            | proto::BgpEventType::RouteWithdrawn
            | proto::BgpEventType::RouteBestChanged
            | proto::BgpEventType::RoutePolicyFiltered
            | proto::BgpEventType::SessionStateChanged
            | proto::BgpEventType::SessionEstablished
            | proto::BgpEventType::SessionLost
            | proto::BgpEventType::PeerEnabled
            | proto::BgpEventType::PeerDisabled
            | proto::BgpEventType::PeerAdded
            | proto::BgpEventType::PeerRemoved
            | proto::BgpEventType::MaxPrefixWarning
            | proto::BgpEventType::NotificationSent
            | proto::BgpEventType::NotificationReceived
            | proto::BgpEventType::PolicyChanged
            | proto::BgpEventType::DataplaneStatusChanged
            | proto::BgpEventType::DataplaneRouteInstalled
            | proto::BgpEventType::DataplaneRouteWithdrawn
            | proto::BgpEventType::DataplaneRouteFailed
            | proto::BgpEventType::EvpnRouteAdded
            | proto::BgpEventType::EvpnRouteWithdrawn
            | proto::BgpEventType::EvpnRouteBestChanged
            | proto::BgpEventType::BfdSessionUp
            | proto::BgpEventType::BfdSessionDown
            | proto::BgpEventType::BfdSessionStateChanged
            | proto::BgpEventType::StreamLagged => {
                parsed.insert(event_type as i32);
            }
            proto::BgpEventType::Unspecified => {
                return Err(Status::invalid_argument(
                    "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter",
                ));
            }
        }
    }
    Ok(parsed)
}

fn parse_session_event_type_filter(
    event_types: &[i32],
) -> Result<BTreeSet<SessionLifecycleEventType>, Status> {
    let mut parsed = BTreeSet::new();
    for event_type in event_types {
        let event_type = proto::BgpEventType::try_from(*event_type)
            .map_err(|_| Status::invalid_argument("unknown event type"))?;
        if event_type == proto::BgpEventType::Unspecified {
            return Err(Status::invalid_argument(
                "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter",
            ));
        }
        let Some(session_type) = bgp_event_type_to_session_event_type(event_type) else {
            return Err(Status::invalid_argument(
                "ListSessionEvents only supports session event types",
            ));
        };
        parsed.insert(session_type);
    }
    Ok(parsed)
}

fn parse_policy_event_type_filter(event_types: &[i32]) -> Result<(), Status> {
    for event_type in event_types {
        let event_type = proto::BgpEventType::try_from(*event_type)
            .map_err(|_| Status::invalid_argument("unknown event type"))?;
        match event_type {
            proto::BgpEventType::PolicyChanged => {}
            proto::BgpEventType::Unspecified => {
                return Err(Status::invalid_argument(
                    "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter",
                ));
            }
            proto::BgpEventType::RouteAdded
            | proto::BgpEventType::RouteWithdrawn
            | proto::BgpEventType::RouteBestChanged
            | proto::BgpEventType::RoutePolicyFiltered
            | proto::BgpEventType::SessionStateChanged
            | proto::BgpEventType::SessionEstablished
            | proto::BgpEventType::SessionLost
            | proto::BgpEventType::PeerEnabled
            | proto::BgpEventType::PeerDisabled
            | proto::BgpEventType::PeerAdded
            | proto::BgpEventType::PeerRemoved
            | proto::BgpEventType::MaxPrefixWarning
            | proto::BgpEventType::NotificationSent
            | proto::BgpEventType::NotificationReceived
            | proto::BgpEventType::DataplaneStatusChanged
            | proto::BgpEventType::DataplaneRouteInstalled
            | proto::BgpEventType::DataplaneRouteWithdrawn
            | proto::BgpEventType::DataplaneRouteFailed
            | proto::BgpEventType::EvpnRouteAdded
            | proto::BgpEventType::EvpnRouteWithdrawn
            | proto::BgpEventType::EvpnRouteBestChanged
            | proto::BgpEventType::BfdSessionUp
            | proto::BgpEventType::BfdSessionDown
            | proto::BgpEventType::BfdSessionStateChanged
            | proto::BgpEventType::StreamLagged => {
                return Err(Status::invalid_argument(
                    "ListPolicyEvents only supports policy event types",
                ));
            }
        }
    }
    Ok(())
}

fn parse_evpn_event_type_filter(event_types: &[i32]) -> Result<BTreeSet<RouteEventType>, Status> {
    let mut parsed = BTreeSet::new();
    for event_type in event_types {
        let event_type = proto::BgpEventType::try_from(*event_type)
            .map_err(|_| Status::invalid_argument("unknown event type"))?;
        match event_type {
            proto::BgpEventType::EvpnRouteAdded => {
                parsed.insert(RouteEventType::Added);
            }
            proto::BgpEventType::EvpnRouteWithdrawn => {
                parsed.insert(RouteEventType::Withdrawn);
            }
            proto::BgpEventType::EvpnRouteBestChanged => {
                parsed.insert(RouteEventType::BestChanged);
            }
            proto::BgpEventType::Unspecified => {
                return Err(Status::invalid_argument(
                    "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter",
                ));
            }
            proto::BgpEventType::RouteAdded
            | proto::BgpEventType::RouteWithdrawn
            | proto::BgpEventType::RouteBestChanged
            | proto::BgpEventType::RoutePolicyFiltered
            | proto::BgpEventType::SessionStateChanged
            | proto::BgpEventType::SessionEstablished
            | proto::BgpEventType::SessionLost
            | proto::BgpEventType::PeerEnabled
            | proto::BgpEventType::PeerDisabled
            | proto::BgpEventType::PeerAdded
            | proto::BgpEventType::PeerRemoved
            | proto::BgpEventType::MaxPrefixWarning
            | proto::BgpEventType::NotificationSent
            | proto::BgpEventType::NotificationReceived
            | proto::BgpEventType::PolicyChanged
            | proto::BgpEventType::DataplaneStatusChanged
            | proto::BgpEventType::DataplaneRouteInstalled
            | proto::BgpEventType::DataplaneRouteWithdrawn
            | proto::BgpEventType::DataplaneRouteFailed
            | proto::BgpEventType::BfdSessionUp
            | proto::BgpEventType::BfdSessionDown
            | proto::BgpEventType::BfdSessionStateChanged
            | proto::BgpEventType::StreamLagged => {
                return Err(Status::invalid_argument(
                    "ListEvpnEvents only supports EVPN event types",
                ));
            }
        }
    }
    Ok(parsed)
}

fn parse_evpn_route_type_filter(route_type: u32) -> Result<Option<u8>, Status> {
    if route_type == 0 {
        return Ok(None);
    }
    let route_type = u8::try_from(route_type)
        .map_err(|_| Status::invalid_argument("EVPN route_type_filter must be 1..=6"))?;
    if (1..=6).contains(&route_type) {
        Ok(Some(route_type))
    } else {
        Err(Status::invalid_argument(
            "EVPN route_type_filter must be 1..=6",
        ))
    }
}

pub(super) fn session_lifecycle_event_type_to_bgp_event_type(
    event_type: SessionLifecycleEventType,
) -> proto::BgpEventType {
    match event_type {
        SessionLifecycleEventType::StateChanged => proto::BgpEventType::SessionStateChanged,
        SessionLifecycleEventType::Established => proto::BgpEventType::SessionEstablished,
        SessionLifecycleEventType::Lost => proto::BgpEventType::SessionLost,
        SessionLifecycleEventType::PeerEnabled => proto::BgpEventType::PeerEnabled,
        SessionLifecycleEventType::PeerDisabled => proto::BgpEventType::PeerDisabled,
        SessionLifecycleEventType::PeerAdded => proto::BgpEventType::PeerAdded,
        SessionLifecycleEventType::PeerRemoved => proto::BgpEventType::PeerRemoved,
        SessionLifecycleEventType::MaxPrefixWarning => proto::BgpEventType::MaxPrefixWarning,
    }
}

pub(super) fn session_notification_event_type_to_bgp_event_type(
    event_type: SessionNotificationEventType,
) -> proto::BgpEventType {
    match event_type {
        SessionNotificationEventType::Sent => proto::BgpEventType::NotificationSent,
        SessionNotificationEventType::Received => proto::BgpEventType::NotificationReceived,
    }
}

pub(crate) fn parse_watch_events_filter(
    req: &proto::WatchEventsRequest,
    roster: Option<&ImportRosterReader>,
) -> Result<WatchEventsFilter, Status> {
    let categories = parse_category_filter(&req.categories)?;
    let event_types = parse_event_type_filter(&req.event_types)?;
    validate_live_category_event_types(&categories, &event_types)?;
    let afi = route_event_afi_filter(req.afi_safi)?;
    let prefix = parse_route_event_prefix_filter(&req.prefix, req.prefix_length, afi)?;
    let peer = crate::peer_selector::parse_neighbor(
        "neighbor_address",
        &req.neighbor_address,
        "",
        roster,
    )?;

    Ok(WatchEventsFilter {
        categories,
        event_types,
        peer,
        afi,
        prefix,
    })
}

fn validate_live_category_event_types(
    categories: &BTreeSet<i32>,
    event_types: &BTreeSet<i32>,
) -> Result<(), Status> {
    if event_types.is_empty() {
        return Ok(());
    }
    let categories = categories.iter().fold(0, |mask, value| {
        mask | category_mask(proto::EventCategory::try_from(*value).expect("parsed category"))
    });
    let categories = if categories == 0 { 0x3f } else { categories };
    let event_types = event_types.iter().fold(0, |mask, value| {
        mask | live_event_type_mask(proto::BgpEventType::try_from(*value).expect("parsed type"))
    });
    if categories & event_types != 0 {
        Ok(())
    } else {
        Err(Status::invalid_argument(
            "event category/type filters have no possible intersection for WatchEvents",
        ))
    }
}

fn category_mask(category: proto::EventCategory) -> u8 {
    match category {
        proto::EventCategory::Unspecified => 0,
        proto::EventCategory::Route => 1,
        proto::EventCategory::Session => 2,
        proto::EventCategory::Policy => 4,
        proto::EventCategory::Dataplane => 8,
        proto::EventCategory::Evpn => 16,
        proto::EventCategory::Bfd => 32,
    }
}

fn live_event_type_mask(event_type: proto::BgpEventType) -> u8 {
    match event_type {
        proto::BgpEventType::Unspecified => 0,
        proto::BgpEventType::RouteAdded
        | proto::BgpEventType::RouteWithdrawn
        | proto::BgpEventType::RouteBestChanged
        | proto::BgpEventType::RoutePolicyFiltered => 1,
        proto::BgpEventType::SessionStateChanged
        | proto::BgpEventType::SessionEstablished
        | proto::BgpEventType::SessionLost
        | proto::BgpEventType::PeerEnabled
        | proto::BgpEventType::PeerDisabled
        | proto::BgpEventType::PeerAdded
        | proto::BgpEventType::PeerRemoved
        | proto::BgpEventType::MaxPrefixWarning
        | proto::BgpEventType::NotificationSent
        | proto::BgpEventType::NotificationReceived => 2,
        proto::BgpEventType::PolicyChanged => 4,
        proto::BgpEventType::DataplaneStatusChanged
        | proto::BgpEventType::DataplaneRouteInstalled
        | proto::BgpEventType::DataplaneRouteWithdrawn
        | proto::BgpEventType::DataplaneRouteFailed => 8,
        proto::BgpEventType::EvpnRouteAdded
        | proto::BgpEventType::EvpnRouteWithdrawn
        | proto::BgpEventType::EvpnRouteBestChanged => 16,
        proto::BgpEventType::BfdSessionUp
        | proto::BgpEventType::BfdSessionDown
        | proto::BgpEventType::BfdSessionStateChanged => 32,
        proto::BgpEventType::StreamLagged => 1 | 2 | 4 | 8 | 16 | 32,
    }
}

// History names recorded endpoints, including neighbors absent from the current roster.
pub(crate) fn parse_list_session_events_filter(
    req: &proto::ListSessionEventsRequest,
) -> Result<SessionEventHistoryFilter, Status> {
    let event_types = parse_session_event_type_filter(&req.event_types)?;
    let peer =
        crate::peer_selector::parse_neighbor("neighbor_address", &req.neighbor_address, "", None)?;

    Ok(SessionEventHistoryFilter {
        peer,
        event_types,
        limit: req.limit as usize,
    })
}

pub(crate) fn parse_list_policy_events_filter(
    req: &proto::ListPolicyEventsRequest,
) -> Result<PolicyEventHistoryFilter, Status> {
    parse_policy_event_type_filter(&req.event_types)?;
    let peer =
        crate::peer_selector::parse_neighbor("neighbor_address", &req.neighbor_address, "", None)?;

    Ok(PolicyEventHistoryFilter {
        peer,
        limit: req.limit as usize,
    })
}

pub(super) fn encode_evpn_events_page_token(before_seq: u64, query_identity: &str) -> String {
    crate::rib_service::sign_page_token(&format!("evpn-events:v1:{before_seq:x}:{query_identity}"))
}

fn evpn_events_query_identity(
    peer: Option<&PeerKey>,
    event_types: &BTreeSet<RouteEventType>,
    route_type: Option<u8>,
    rd: Option<RouteDistinguisher>,
) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut bytes = Vec::new();
    bytes.push(1); // identity encoding version
    match peer {
        None => bytes.push(0),
        Some(key) => {
            match key.address {
                IpAddr::V4(v4) => {
                    bytes.push(4);
                    bytes.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    bytes.push(6);
                    bytes.extend_from_slice(&v6.octets());
                }
            }
            match &key.interface {
                None => bytes.push(0),
                Some(iface) => {
                    bytes.push(1);
                    bytes.extend_from_slice(
                        &u64::try_from(iface.len())
                            .expect("interface name length fits in u64")
                            .to_be_bytes(),
                    );
                    bytes.extend_from_slice(iface.as_bytes());
                }
            }
        }
    }
    bytes.extend_from_slice(
        &u64::try_from(event_types.len())
            .expect("EVPN event-type filter count fits in u64")
            .to_be_bytes(),
    );
    for event_type in event_types {
        let tag = match event_type {
            RouteEventType::Added => 1u8,
            RouteEventType::Withdrawn => 2u8,
            RouteEventType::BestChanged => 3u8,
            RouteEventType::PolicyFiltered => 4u8,
        };
        bytes.push(tag);
    }
    match route_type {
        None => bytes.push(0),
        Some(rt) => {
            bytes.push(1);
            bytes.push(rt);
        }
    }
    match rd {
        None => bytes.push(0),
        Some(rd) => {
            bytes.push(1);
            bytes.extend_from_slice(&rd.octets());
        }
    }

    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_evpn_events_page_token(token: &str, expected_identity: &str) -> Result<u64, Status> {
    let payload = crate::rib_service::verified_page_token_payload(token)
        .ok_or_else(|| Status::invalid_argument("invalid page_token"))?;
    let mut parts = payload.split(':');
    let (Some("evpn-events"), Some("v1"), Some(seq_hex), Some(identity), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(Status::invalid_argument("invalid page_token"));
    };
    let seq = u64::from_str_radix(seq_hex, 16)
        .ok()
        .filter(|seq| *seq > 0)
        .ok_or_else(|| Status::invalid_argument("invalid page_token"))?;
    if identity != expected_identity {
        return Err(Status::invalid_argument(
            "page_token belongs to different EVPN event filters",
        ));
    }
    Ok(seq)
}

pub(crate) fn parse_list_evpn_events_filter(
    req: &proto::ListEvpnEventsRequest,
) -> Result<EvpnEventHistoryFilter, Status> {
    let event_types = parse_evpn_event_type_filter(&req.event_types)?;
    let peer =
        crate::peer_selector::parse_neighbor("neighbor_address", &req.neighbor_address, "", None)?;
    let route_type = parse_evpn_route_type_filter(req.route_type_filter)?;
    let rd = crate::route_distinguisher::parse_family_rd(&req.rd_filter)?;
    let query_identity = evpn_events_query_identity(peer.as_ref(), &event_types, route_type, rd);
    let before_seq = if req.page_token.is_empty() {
        None
    } else {
        Some(decode_evpn_events_page_token(
            &req.page_token,
            &query_identity,
        )?)
    };

    Ok(EvpnEventHistoryFilter {
        peer,
        event_types,
        route_type,
        rd,
        limit: req.limit as usize,
        before_seq,
        query_identity,
    })
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;

    /// A scoped selector matches route events by the interface they
    /// recorded and session events by their scoped label; a bare
    /// link-local selector is refused.
    #[test]
    fn scoped_neighbor_filter_matches_only_its_interface() {
        let peer: IpAddr = "fe80::1".parse().unwrap();
        let request = |neighbor: &str| proto::WatchEventsRequest {
            neighbor_address: neighbor.to_string(),
            ..Default::default()
        };
        let Err(error) = parse_watch_events_filter(&request("fe80::1"), None) else {
            panic!("a bare link-local selector must be refused");
        };
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        let filter = parse_watch_events_filter(&request("fe80::1%eth0"), None).unwrap();

        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(203, 0, 113, 0),
            24,
        ));
        let mut route = crate::test_support::route_event(prefix, peer);
        let scope = |interface| {
            rustbgpd_rib::route::AspaContextId::intern_scoped(
                rustbgpd_wire::AspaValidationContext::default(),
                Some(interface),
            )
        };
        route.peer_scope = scope("eth0");
        assert!(filter.matches_route_event(&route));
        route.peer_scope = scope("eth1");
        assert!(!filter.matches_route_event(&route));
        route.peer_scope = rustbgpd_rib::route::AspaContextId::DEFAULT;
        assert!(!filter.matches_route_event(&route));

        let mut session =
            crate::test_support::lifecycle_event(peer, SessionLifecycleEventType::Established);
        session.peer_label = Some("fe80::1%eth0".to_string());
        assert!(filter.matches_session_event(&SessionEvent::Lifecycle(session.clone())));
        session.peer_label = Some("fe80::1%eth1".to_string());
        assert!(!filter.matches_session_event(&SessionEvent::Lifecycle(session)));
    }

    fn assert_scoped_payload_filter(
        category: proto::EventCategory,
        event_type: proto::BgpEventType,
        payload: proto::bgp_event::Payload,
    ) {
        let filter = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![category as i32],
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut event = proto::BgpEvent {
            category: category as i32,
            event_type: event_type as i32,
            peer_address: "fe80::1".into(),
            payload: Some(payload),
            ..Default::default()
        };
        for (interface, expected) in [("eth1", false), ("eth0", true), ("", false)] {
            match event.payload.as_mut().unwrap() {
                proto::bgp_event::Payload::DataplaneRoute(route) => {
                    route.peer_interface = interface.into();
                }
                proto::bgp_event::Payload::Bfd(session) => {
                    session.peer_interface = interface.into();
                }
                _ => unreachable!(),
            }
            let matched = if category == proto::EventCategory::Bfd {
                filter.matches_bfd_event(&event)
            } else {
                filter.matches_dataplane_bgp_event(&event)
            };
            assert_eq!(matched, expected, "{category:?}: {interface}");
        }
    }

    #[test]
    fn scoped_dataplane_filter_uses_the_recorded_payload_interface() {
        assert_scoped_payload_filter(
            proto::EventCategory::Dataplane,
            proto::BgpEventType::DataplaneRouteInstalled,
            proto::bgp_event::Payload::DataplaneRoute(proto::DataplaneRouteEvent::default()),
        );
    }

    #[test]
    fn scoped_bfd_filter_uses_the_recorded_payload_interface() {
        assert_scoped_payload_filter(
            proto::EventCategory::Bfd,
            proto::BgpEventType::BfdSessionUp,
            proto::bgp_event::Payload::Bfd(proto::BfdSessionEvent::default()),
        );
    }

    #[test]
    fn scoped_evpn_filter_matches_current_or_previous_event_time_scope() {
        let filter = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Evpn as i32],
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let peer = "fe80::1".parse().unwrap();
        let mut event =
            crate::test_support::evpn_event(RouteEventType::BestChanged, Some(peer), Some(peer));
        event.peer_interface = Some("eth1".into());
        event.previous_peer_interface = Some("eth1".into());
        assert!(!filter.matches_evpn_event(&event));
        event.peer_interface = Some("eth0".into());
        assert!(filter.matches_evpn_event(&event));
        event.peer_interface = Some("eth1".into());
        event.previous_peer_interface = Some("eth0".into());
        assert!(filter.matches_evpn_event(&event));
        event.previous_peer_interface = None;
        assert!(!filter.matches_evpn_event(&event));
    }

    #[test]
    fn smet_event_filter_accepts_type_six_and_rejects_unmodeled_types() {
        let filter = parse_list_evpn_events_filter(&proto::ListEvpnEventsRequest {
            route_type_filter: 6,
            rd_filter: "65000:100".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(filter.route_type, Some(6));
        assert_eq!(filter.rd, Some("65000:100".parse().unwrap()));
        for route_type_filter in 7..=11 {
            assert!(
                parse_list_evpn_events_filter(&proto::ListEvpnEventsRequest {
                    route_type_filter,
                    ..Default::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn live_event_type_matrix_is_exhaustive() {
        for raw in 0..=100 {
            let Ok(event_type) = proto::BgpEventType::try_from(raw) else {
                continue;
            };
            let expected = match raw {
                1..=4 => 1,
                10..=16 | 20..=21 | 53 => 2,
                22 => 4,
                30..=33 => 8,
                40..=42 => 16,
                50..=52 => 32,
                100 => 1 | 2 | 4 | 8 | 16 | 32,
                0 | 23 => 0,
                _ => unreachable!("known enum value covered"),
            };
            assert_eq!(live_event_type_mask(event_type), expected, "{event_type:?}");
        }
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use crate::test_support;

    #[test]
    fn route_event_filters_reject_non_route_category_type_and_afi() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(203, 0, 113, 0),
            24,
        ));
        let event = test_support::route_event(prefix, peer);

        let wrong_category = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Policy as i32],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(!wrong_category.matches_route_event(&event));

        let wrong_type = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                event_types: vec![proto::BgpEventType::RouteWithdrawn as i32],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(!wrong_type.matches_route_event(&event));

        let wrong_afi = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                afi_safi: proto::AddressFamily::Ipv6Unicast as i32,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(!wrong_afi.matches_route_event(&event));

        let matching = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(matching.matches_route_event(&event));
    }

    #[test]
    fn parse_filters_reject_unknown_and_unsupported_values() {
        for (categories, event_types, expected) in [
            (vec![999], vec![], "unknown event category"),
            (vec![], vec![999], "unknown event type"),
        ] {
            let err = parse_watch_events_filter(
                &proto::WatchEventsRequest {
                    categories,
                    event_types,
                    ..Default::default()
                },
                None,
            )
            .err()
            .expect("invalid filter must be rejected");
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert_eq!(err.message(), expected);
        }

        let err = parse_list_session_events_filter(&proto::ListSessionEventsRequest {
            event_types: vec![999],
            ..Default::default()
        })
        .err()
        .expect("invalid session filter must be rejected");
        assert_eq!(err.message(), "unknown event type");
        let err = parse_list_session_events_filter(&proto::ListSessionEventsRequest {
            event_types: vec![proto::BgpEventType::Unspecified as i32],
            ..Default::default()
        })
        .err()
        .expect("unspecified session filter must be rejected");
        assert_eq!(
            err.message(),
            "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter"
        );

        let err = parse_list_policy_events_filter(&proto::ListPolicyEventsRequest {
            event_types: vec![999],
            ..Default::default()
        })
        .err()
        .expect("invalid policy filter must be rejected");
        assert_eq!(err.message(), "unknown event type");
        let err = parse_list_policy_events_filter(&proto::ListPolicyEventsRequest {
            event_types: vec![proto::BgpEventType::Unspecified as i32],
            ..Default::default()
        })
        .err()
        .expect("unspecified policy filter must be rejected");
        assert_eq!(
            err.message(),
            "BGP_EVENT_TYPE_UNSPECIFIED is not a valid filter"
        );
    }
}
