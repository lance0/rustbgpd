//! Bounded pre-policy Adj-RIB-In pages for BMP.
//!
//! A collector asks the BMP manager for the table after Peer Up. The manager
//! calls the weak [`BmpPreSource`] the session attached to that Peer Up, which
//! queues one page command on the session's command channel. The page reads
//! the retained input directly and encodes each route with the negotiated
//! AS4 and Add-Path framing, without running import policy or filtering by
//! verdict.

use std::future::Future;
use std::pin::Pin;
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use rustbgpd_bmp::types::{BmpPeerEpoch, BmpPostDumpChunk, BmpPreSource};
use rustbgpd_bmp::{BmpPostDumpCursor, BmpPostDumpKey, BmpPostDumpMessage, BmpPostDumpRequest};
use rustbgpd_rib::AttrSet;
use rustbgpd_wire::{
    Afi, EXTENDED_MAX_MESSAGE_LEN, EncodeError, Ipv4NlriEntry, MpReachNlri, NlriEntry,
    PathAttribute, Prefix, Safi, UpdateMessage,
};
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

use super::PeerSession;
use super::pre_policy::PrePolicyGap;
use super::validation_retention::RetainedReach;
use crate::handle::PeerCommand;

/// Most route-monitoring or End-of-RIB messages one BMP pre-policy page holds.
pub const BMP_PRE_POLICY_PAGE_SIZE: usize = 256;

#[cfg(test)]
thread_local! {
    /// The same bound for tests that need many pages of a small table.
    pub(super) static TEST_PAGE_SIZE: std::cell::Cell<usize> =
        const { std::cell::Cell::new(BMP_PRE_POLICY_PAGE_SIZE) };
}

/// Weak route from a BMP Peer Up back to its session's command channel.
#[derive(Debug)]
struct SessionPreSource(mpsc::WeakSender<PeerCommand>);

impl BmpPreSource for SessionPreSource {
    fn request(
        &self,
        request: BmpPostDumpRequest,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            let Some(commands) = self.0.upgrade() else {
                return false;
            };
            commands
                .send(PeerCommand::BmpPrePolicyPage {
                    request: Box::new(request),
                })
                .await
                .is_ok()
        })
    }
}

impl PeerSession {
    /// Store the weak command route that BMP pre-policy pages use.
    pub(crate) fn set_bmp_pre_commands(&mut self, commands: Option<mpsc::WeakSender<PeerCommand>>) {
        self.bmp_pre_commands = commands;
    }

    /// Let collectors ask for the table if this session keeps its input. The
    /// setting can change under a Peer Up that they have: a new pair of Peer
    /// Down and Peer Up would empty every view of the neighbor, and nothing
    /// sends the live-only ones again.
    pub(super) fn attach_bmp_pre_source(&self, epoch: &BmpPeerEpoch) {
        if self.bmp_tx.is_some()
            && self.config.retain_pre_policy
            && let Some(commands) = &self.bmp_pre_commands
        {
            epoch.attach_pre(SessionPreSource(commands.clone()));
        }
    }

    /// Answer one bounded pre-policy Adj-RIB-In page for BMP.
    ///
    /// Read-only. The page is bounded by [`BMP_PRE_POLICY_PAGE_SIZE`] visited
    /// rows and emitted messages. It comes straight from the retained input
    /// (`rows` and `input`), so denied and withheld routes are in the table
    /// too. A family sends End-of-RIB only when its retained input is complete
    /// and every row could be sent.
    ///
    /// The setting can go off and on between two pages. What the emptied store
    /// lacks then, the neighbor sends again and the live changes carry it,
    /// before the store is complete and the family ends.
    pub(super) fn answer_bmp_pre_policy_page(&self, request: BmpPostDumpRequest) {
        let BmpPostDumpRequest {
            neighbors,
            connections,
            cursor,
            reply,
        } = request;
        let ([neighbor], [connection]) = (neighbors.as_ref(), connections.as_ref()) else {
            return;
        };
        let (neighbor, connection) = (*neighbor, *connection);
        let Some(store) = self.validation_retention.as_ref().filter(|store| {
            connection == self.bmp_connection
                && self.config.retain_pre_policy
                && self.fsm.state() == rustbgpd_fsm::SessionState::Established
                && store.holds_pre_policy()
        }) else {
            finish(reply, Vec::new(), None);
            return;
        };
        let mut state = cursor.unwrap_or(BmpPostDumpCursor {
            neighbor,
            family: 0,
            after: None,
            emit_eor: false,
            incomplete: false,
            vpn_page: None,
        });
        let mut messages = Vec::new();
        let now = SystemTime::now();
        let four_octet_as = self.negotiated.as_ref().is_some_and(|n| n.four_octet_as);
        #[cfg(not(test))]
        let mut budget = BMP_PRE_POLICY_PAGE_SIZE;
        #[cfg(test)]
        let mut budget = TEST_PAGE_SIZE.get();
        while let Some(&afi) = [Afi::Ipv4, Afi::Ipv6].get(usize::from(state.family)) {
            let family = (afi, Safi::Unicast);
            if self.negotiated_families().contains(&family) {
                let after = match state.after {
                    Some(BmpPostDumpKey::Unicast(prefix, id)) => Some((prefix, id)),
                    _ => None,
                };
                let add_path = self.receives_add_path_for_family(family);
                for (&key, retained) in store.rows(Some(afi), after.as_ref()) {
                    if budget == 0 {
                        finish(reply, messages, Some(state));
                        return;
                    }
                    budget -= 1;
                    state.after = Some(BmpPostDumpKey::Unicast(key.0, key.1));
                    if store.is_dead(&key) {
                        continue;
                    }
                    let (attrs, reach) = retained.input();
                    let update_pdu = match encode_pre_policy_announce(
                        key,
                        attrs,
                        reach,
                        four_octet_as,
                        add_path,
                    ) {
                        Ok(update_pdu) => update_pdu,
                        Err(error) => {
                            self.leave_out_bmp_pre_route(key, &error, state.incomplete);
                            state.incomplete = true;
                            continue;
                        }
                    };
                    messages.push(BmpPostDumpMessage {
                        end_of_rib: false,
                        neighbor,
                        update_pdu,
                        timestamp: retained.received_at().approx_wall_time(now).unwrap_or(now),
                    });
                }
                // Rows that an ended refresh left behind are skipped above.
                let complete = matches!(store.gap(afi), None | Some(PrePolicyGap::Sweeping));
                if complete && !state.incomplete && !self.rib_may_retain(family) {
                    if budget == 0 {
                        finish(reply, messages, Some(state));
                        return;
                    }
                    budget -= 1;
                    let Some(update_pdu) =
                        rustbgpd_rib::bmp_sync::synthesize_end_of_rib(afi, Safi::Unicast)
                    else {
                        return;
                    };
                    messages.push(BmpPostDumpMessage {
                        end_of_rib: true,
                        neighbor,
                        update_pdu,
                        timestamp: now,
                    });
                }
            }
            state.family += 1;
            state.after = None;
            state.incomplete = false;
        }
        finish(reply, messages, None);
    }

    /// Count a route that the table cannot carry, and log the first of its
    /// family. The neighbor announces it, so it is not withdrawn. This happens
    /// when a neighbor without four-octet AS numbers sends an `AS4_PATH` for the
    /// end of the path only: the rebuilt one has the whole path.
    fn leave_out_bmp_pre_route(&self, key: (Prefix, u32), error: &EncodeError, logged: bool) {
        self.metrics
            .record_bmp_source_drop(&self.peer_label, "encode_error");
        if !logged {
            warn!(
                peer = %self.peer_label,
                prefix = %key.0,
                path_id = key.1,
                %error,
                "route left out of the BMP pre-policy table; its family gets no End-of-RIB (logged once per family)"
            );
        }
    }
}

fn finish(
    reply: oneshot::Sender<BmpPostDumpChunk>,
    messages: Vec<BmpPostDumpMessage>,
    next: Option<BmpPostDumpCursor>,
) {
    let _ = reply.send(BmpPostDumpChunk {
        messages,
        next,
        retry: false,
    });
}

fn encode_update(update: &UpdateMessage) -> Result<Bytes, EncodeError> {
    let mut buf = BytesMut::with_capacity(update.encoded_len());
    update.encode_with_limit(&mut buf, EXTENDED_MAX_MESSAGE_LEN)?;
    Ok(buf.freeze())
}

fn encode_pre_policy_announce(
    key: (Prefix, u32),
    attrs: &AttrSet,
    reach: RetainedReach,
    four_octet_as: bool,
    add_path: bool,
) -> Result<Bytes, EncodeError> {
    let (prefix, path_id) = key;
    let update = match reach {
        RetainedReach::Body => {
            let Prefix::V4(prefix) = prefix else {
                return Err(EncodeError::ValueOutOfRange {
                    field: "IPv4 NLRI",
                    value: prefix.to_string(),
                });
            };
            UpdateMessage::try_build_monitoring_announcement(
                &[Ipv4NlriEntry { path_id, prefix }],
                attrs.iter(),
                four_octet_as,
                add_path,
            )?
        }
        RetainedReach::Mp {
            afi,
            next_hop,
            link_local_next_hop,
        } => {
            let mut mp_reach =
                MpReachNlri::unicast(afi, next_hop, vec![NlriEntry { path_id, prefix }]);
            mp_reach.link_local_next_hop = link_local_next_hop;
            let mp_reach = PathAttribute::MpReachNlri(Box::new(mp_reach));
            UpdateMessage::try_build_monitoring_announcement(
                &[],
                attrs.except_next_hop().chain(std::iter::once(&mp_reach)),
                four_octet_as,
                add_path,
            )?
        }
    };
    encode_update(&update)
}
