//! Manager-owned source-capacity disable and explicit recovery.

use std::sync::Arc;

use rustbgpd_api::peer_types::{
    OwnedDampeningControlOutcome as Outcome, PeerKey, PeerLifecycleError,
};
use rustbgpd_rib::RibUpdate;
use rustbgpd_rib::dampening::{DampeningCapacityNotice, DampeningControlError};
use rustbgpd_rib::update::{PeerSourceContext, ReceivedRouteSource};
use tokio::sync::oneshot;

use super::{OperatorReadAdmission, PeerManager, RIB_REPLY_TIMEOUT};

impl PeerManager {
    /// Send `commands` in order on the primary lane of `peer`'s RIB, then
    /// await `response`. Mailbox admission and the acknowledgement share one
    /// `RIB_REPLY_TIMEOUT` deadline.
    ///
    /// The acknowledgement queues behind every earlier primary-lane update,
    /// which can take seconds after a large export commit, so the wait serves
    /// readiness. Operator reads stay queued: capacity disable or enable has
    /// not yet been acknowledged against the RIB's capacity block.
    async fn rib_control<T>(
        &mut self,
        peer: &PeerKey,
        commands: Vec<RibUpdate>,
        response: oneshot::Receiver<T>,
        what: &'static str,
    ) -> Result<T, PeerLifecycleError> {
        let rib_tx = self.rib_for(peer);
        let round_trip = async move {
            for command in commands {
                rib_tx
                    .send(command)
                    .await
                    .map_err(|_| format!("{what} queue closed"))?;
            }
            response
                .await
                .map_err(|_| format!("{what} acknowledgement lost"))
        };
        let deadline = tokio::time::Instant::now() + RIB_REPLY_TIMEOUT;
        self.await_with_readiness(
            tokio::time::timeout_at(deadline, round_trip),
            OperatorReadAdmission::Fenced {
                reason: "the dampening source is mid-transition",
            },
        )
        .await
        .map_err(|_| PeerLifecycleError::internal(format!("{what} timed out")))?
        .map_err(PeerLifecycleError::internal)
    }

    pub(super) async fn disable_dampening_capacity(
        &mut self,
        notice: DampeningCapacityNotice,
    ) -> Outcome {
        let Some(context) = &notice.source.context else {
            return Outcome::Applied;
        };
        let Some(original) = &context.dampening_admission else {
            return Outcome::Applied;
        };
        let peer = PeerKey::new(
            notice.source.peer.addr(),
            context.peer_interface.clone(),
            (notice.source.peer.endpoint()).and_then(|endpoint| endpoint.vrf),
        );
        let Some(managed) = self.peers.get(&peer) else {
            return Outcome::Applied;
        };
        let Some(admission) = managed.transport_config.dampening_admission.clone() else {
            return Outcome::Applied;
        };
        // A queued notice cannot disable a newly committed owner at this address,
        // or a source whose explicit recovery has already completed.
        if admission.owner.id() != original.owner.id()
            || admission.capacity_failure().map(|(asn, _)| asn) != notice.source.peer_asn
            || admission.capacity_disable_complete()
        {
            return Outcome::Applied;
        }
        self.forfeit_max_prefix_restart(&peer);
        self.invalidate_max_prefix_restart(&peer);
        let pending = {
            let managed = self
                .peers
                .get_mut(&peer)
                .expect("source ownership checked above");
            managed.enabled = false;
            managed.pending_inbound.take()
        };
        self.publish_peer_admin_enabled_metric(&peer, false);
        self.set_bfd_peer_disabled(&peer, true);
        if let Some(pending) = pending {
            let session_id = pending.session_id;
            pending.handle.abort_for_transport_safety_and_wait().await;
            self.unregister_session(session_id);
            if self
                .send_rib_update_in(
                    peer.vrf.as_deref(),
                    RibUpdate::PeerDown {
                        peer: self.rib_peer_of(&peer),
                        session_id,
                    },
                    OperatorReadAdmission::Fenced {
                        reason: "the dampening source is mid-transition",
                    },
                )
                .await
                .is_err()
            {
                return Outcome::Ambiguous(PeerLifecycleError::internal(
                    "RIB unavailable while fencing capacity-blocked collision actor",
                ));
            }
        }
        // This joins the old primary before sending its exact PeerDown and
        // installs a fresh Idle actor with the same pre-owned recovery latch.
        self.replace_unstoppable_primary(&peer, true).await;
        let (reply, response) = oneshot::channel();
        match self
            .rib_control(
                &peer,
                vec![RibUpdate::QueryLocRibCount { reply }],
                response,
                "RIB capacity-disable barrier",
            )
            .await
        {
            Ok(_) => {
                // The primary-lane barrier follows every joined producer's
                // PeerDown, so all old pending chunks/distribution are gone.
                admission.acknowledge_capacity_disable();
                self.publish_peer_lifecycle_event(
                    &peer,
                    rustbgpd_api::peer_types::SessionLifecycleEventType::PeerDisabled,
                    notice.reason.to_string(),
                );
                Outcome::Applied
            }
            Err(error) => Outcome::Ambiguous(error),
        }
    }

    pub(super) async fn enable_peer_owned(&mut self, peer: PeerKey) -> Outcome {
        let Some(managed) = self.peers.get(&peer) else {
            return Outcome::RejectedNoEffect(PeerLifecycleError::NotFound(peer));
        };
        let admission = managed.transport_config.dampening_admission.clone();
        let failure = admission
            .as_ref()
            .and_then(rustbgpd_rib::dampening::DampeningAdmission::capacity_failure);
        let Some((asn, reason)) = failure else {
            return match self.enable_peer(peer).await {
                Ok(()) => Outcome::Applied,
                Err(error) => Outcome::RejectedNoEffect(error),
            };
        };
        let admission = admission.expect("capacity failure has its admission latch");
        // An operator request may overtake the queued disable while it waits
        // for this coordinator. It must not reopen the still-live old source.
        if managed.enabled || !admission.capacity_disable_complete() {
            return Outcome::RejectedNoEffect(PeerLifecycleError::Unavailable(
                "dampening capacity disable is still settling; retry explicit enable after disable completes".into(),
            ));
        }
        let source = ReceivedRouteSource {
            peer: self.rib_peer_of(&peer),
            session_id: managed.session_id(),
            peer_asn: Some(asn),
            context: Some(Arc::new(PeerSourceContext {
                exact_export_families: Vec::new(),
                dampening_admission: Some(admission.clone()),
                peer_interface: managed.transport_config.peer_interface.clone(),
                accepted_dynamic_range: managed.transport_config.accepted_dynamic_range.clone(),
                route_server_client: managed.transport_config.route_server_client,
            })),
        };
        let (reply, response) = oneshot::channel();
        let receipt = match self
            .rib_control(
                &peer,
                vec![RibUpdate::PrepareDampeningEnable {
                    source,
                    reason,
                    reply,
                }],
                response,
                "dampening RIB control",
            )
            .await
        {
            Ok(Ok(receipt)) => receipt,
            Ok(Err(error)) => {
                let message = error.to_string();
                return Outcome::RejectedNoEffect(match error {
                    DampeningControlError::StaleAuthority
                    | DampeningControlError::RecoveryInProgress => {
                        PeerLifecycleError::Unavailable(message)
                    }
                    _ => PeerLifecycleError::Precondition(message),
                });
            }
            Err(error) => return Outcome::Ambiguous(error),
        };
        // Prepare reopens RIB admission with charged headroom before Start.
        // This owner retains the receipt even though the old block is cleared.
        let enabled = self.enable_peer(peer.clone()).await;
        let (reply, response) = oneshot::channel();
        match self
            .rib_control(
                &peer,
                vec![RibUpdate::CompleteDampeningEnable {
                    receipt,
                    enabled: enabled.is_ok(),
                    reply,
                }],
                response,
                "dampening RIB control",
            )
            .await
        {
            Ok(Ok(())) => match enabled {
                Ok(()) => Outcome::Applied,
                Err(error) => {
                    // Start was not admitted; the fresh Idle actor remains the
                    // joined recovery target. Complete has restored the block.
                    admission.acknowledge_capacity_disable();
                    Outcome::RejectedNoEffect(error)
                }
            },
            Ok(Err(error)) => Outcome::Ambiguous(PeerLifecycleError::internal(error.to_string())),
            Err(error) => Outcome::Ambiguous(error),
        }
    }
}
