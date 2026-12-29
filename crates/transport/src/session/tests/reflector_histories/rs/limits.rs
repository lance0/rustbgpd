//! Prefix limits at the boundary on real member sessions and the real RIB.
//!
//! Member 8 receives the inbound IPv6 limit, warns at the bound, and latches
//! with Cease/1 and no automatic reconnect timer; it reconnects with its
//! raised state clean. Member 9's outbound IPv4 limit withholds a net-new
//! prefix at the exact count and releases it when the maximum is raised.
use super::super::super::{
    counter_samples, max_prefix::counter_value, max_prefix_cease_data, read_until_notification,
};
use super::super::ledger::Key;
use super::*;
use rustbgpd_rib::{OutboundPrefixLimitConfig, OutboundPrefixLimitPair, RibUpdate};
use rustbgpd_wire::notification::{NotificationCode, cease_subcode};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use tokio::sync::oneshot;

impl Day {
    pub(super) async fn limits(&mut self) {
        self.check("limits baseline").await;
        self.limits_inbound().await;
        self.limit_outbound().await;
    }

    async fn limits_inbound(&mut self) {
        {
            let session = &mut self.w.peers.get_mut(&8).unwrap().session;
            session.config.max_prefixes_ipv6 = Some(2);
            session.config.max_prefix_warning_percent = Some(100);
            session.config.max_prefix_action = crate::config::MaxPrefixAction::Shutdown;
        }
        self.put(8, 11, 1).await;
        assert_eq!(
            counter_value(
                &self.w.peers[&8].session.metrics,
                "bgp_max_prefix_warning_total",
                &self.w.peers[&8].session.peer_label,
                "ipv6_unicast",
            ),
            None,
            "usage below the bound must not warn"
        );
        self.put(8, 12, 1).await;
        assert_eq!(
            counter_value(
                &self.w.peers[&8].session.metrics,
                "bgp_max_prefix_warning_total",
                &self.w.peers[&8].session.peer_label,
                "ipv6_unicast",
            ),
            Some(1.0),
            "usage at the bound must warn once"
        );
        self.check("inbound warning").await;

        {
            let session = &mut self.w.peers.get_mut(&8).unwrap().session;
            session
                .process_update(super::routes::update(8, 13, 1))
                .await;
            session.flush_rib_backlog().await;
        }
        let peer = self.w.peers.get_mut(&8).unwrap();
        assert_eq!(peer.session.fsm.state(), SessionState::Idle);
        assert!(peer.session.stop_requested, "max-prefix must latch off");
        assert!(
            peer.session.reconnect_timer.is_none(),
            "max-prefix must suppress the automatic reconnect timer"
        );
        assert_eq!(peer.session.known_prefix_count(), 0);
        assert_eq!(
            counter_value(
                &peer.session.metrics,
                "bgp_max_prefix_warning_total",
                &peer.session.peer_label,
                "ipv6_unicast",
            ),
            Some(1.0),
            "over-limit must not repeat the boundary warning"
        );
        assert_eq!(max_prefix_exceeded(&peer.session), 1.0);
        let notification = read_until_notification(&mut peer.wire).await;
        assert_eq!(notification.code, NotificationCode::Cease);
        assert_eq!(notification.subcode, cease_subcode::MAX_PREFIXES);
        assert_eq!(
            notification.data.as_ref(),
            max_prefix_cease_data(Afi::Ipv6, Safi::Unicast, 2).as_slice()
        );
        peer.session.join_closed_writer().await;

        // The hard reset removed member 8 and all of its paths from the RIB.
        self.input.paths.retain(|&(source, _), _| source != 8);
        self.w.peers.remove(&8);
        self.w.seen.remove(&8);
        self.check("inbound latched").await;

        // Reconnect is a fresh session: the latch is gone and the initial
        // table returns with no prefix limit configured.
        self.join(8, 2, false).await;
        assert_eq!(self.w.peers[&8].session.config.max_prefixes_ipv6, None);
        self.check("inbound reconnect").await;
    }

    async fn limit_outbound(&mut self) {
        let v4: BTreeSet<Prefix> = self.w.seen[&9]
            .rows
            .keys()
            .filter_map(|key| match key {
                Key::Unicast(prefix, _) if matches!(prefix, Prefix::V4(_)) => Some(*prefix),
                _ => None,
            })
            .collect();
        let limit = u32::try_from(v4.len()).expect("prefix count fits u32");
        assert!(limit > 0, "member 9 advertises baseline IPv4 prefixes");

        self.set_outbound_limit(1, Some(limit)).await;
        self.check("outbound armed").await;
        self.put(8, 1, 1).await;
        self.input.withheld = Some((9, 1));
        self.check("outbound withheld").await;
        self.set_outbound_limit(2, Some(limit + 1)).await;
        self.input.withheld = None;
        let mut released = false;
        for _ in 0..16 {
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            if !self.w.peers[&9].session.outbound_rx.is_empty() {
                released = true;
                break;
            }
        }
        assert!(
            released,
            "raising an outbound limit must release the withheld prefix"
        );
        self.check("outbound released").await;

        self.set_outbound_limit(3, None).await;
        self.erase(8, 1).await;
        self.check("limits restored").await;
    }

    async fn set_outbound_limit(&mut self, txn: u64, ipv4: Option<u32>) {
        let endpoint = self.w.peers[&9]
            .session
            .rib_peer()
            .endpoint()
            .expect("member 9 is a live peer");
        let pair = OutboundPrefixLimitPair {
            ipv4: ipv4.and_then(NonZeroU32::new),
            ipv6: None,
        };
        let config = OutboundPrefixLimitConfig {
            neighbors: [(endpoint, pair)].into_iter().collect(),
            ..OutboundPrefixLimitConfig::default()
        };
        let (reply, prepared) = oneshot::channel();
        self.w
            .tx
            .send(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply })
            .await
            .expect("RIB manager is running");
        prepared
            .await
            .expect("prepare replies")
            .expect("outbound limit preflight accepts the current usage");
        let (reply, applied) = oneshot::channel();
        self.w
            .tx
            .send(RibUpdate::ApplyOutboundPrefixLimits {
                txn,
                activate: true,
                reply,
            })
            .await
            .expect("RIB manager is running");
        applied
            .await
            .expect("apply replies")
            .expect("outbound limit activation succeeds");
    }
}

fn max_prefix_exceeded(session: &PeerSession) -> f64 {
    counter_samples(&session.metrics, "bgp_max_prefix_exceeded_total")
        .into_iter()
        .find(|(labels, _)| {
            labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
        })
        .map_or(0.0, |(_, value)| value)
}
