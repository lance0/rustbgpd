use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::Arc;

use rustbgpd_api::peer_types::{
    ConfiguredOwnerPublicationError as PublicationError,
    ConfiguredOwnerPublicationOperation as PublicationOperation,
    ConfiguredOwnerPublicationReceipt as PublicationReceipt, PeerKey,
};
use rustbgpd_rib::RibUpdate;
use rustbgpd_rib::dampening::{DampeningAdmission, DampeningOwner};
use rustbgpd_rib::update::AcceptedDynamicRange;
use tokio::sync::{mpsc, oneshot};

use crate::config::Config;

use super::{OperatorReadAdmission, PeerManager, RIB_REPLY_TIMEOUT};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum OwnerIdentity {
    Static(PeerKey, u32),
    Dynamic(IpAddr, u8, String, u32),
}

#[derive(Clone)]
struct OwnerEntry {
    owner: Arc<DampeningOwner>,
    // One publication authority per owner; static recovery survives replacement.
    // Dynamic children fork only recovery state, keeping this authority.
    admission: DampeningAdmission,
}

struct PendingPublication {
    receipt: PublicationReceipt,
    reservations: BTreeMap<OwnerIdentity, OwnerEntry>,
    /// A session took a tentative admission from this publication, so its
    /// acknowledgement must wait behind the RIB's primary-lane barrier.
    session_captured: bool,
    /// A stage of `[[fib_tables]]` alone has no trial, but can be undone.
    keeps_holds: bool,
}

pub(super) struct ConfiguredOwners {
    committed: BTreeMap<OwnerIdentity, OwnerEntry>,
    pending: Option<PendingPublication>,
    last_publication: PublicationReceipt,
    next_publication: u64,
    next_owner: u64,
}

impl ConfiguredOwners {
    pub(super) fn new(config: &Config) -> Self {
        let mut owners = Self {
            committed: BTreeMap::new(),
            pending: None,
            last_publication: PublicationReceipt(0),
            next_publication: 1,
            next_owner: 1,
        };
        for identity in Self::projection(config) {
            let entry = owners
                .allocate()
                .expect("an allocated configuration cannot exhaust u64 owner identities");
            owners.committed.insert(identity, entry);
        }
        owners
    }

    fn projection(config: &Config) -> BTreeSet<OwnerIdentity> {
        config
            .neighbors
            .iter()
            .filter_map(|neighbor| {
                let address = neighbor.address.parse().ok()?;
                Some(OwnerIdentity::Static(
                    PeerKey::new(address, neighbor.interface.clone(), neighbor.vrf()),
                    neighbor.remote_asn.resolve(config.global.asn),
                ))
            })
            .chain(config.dynamic_neighbors.iter().filter_map(|range| {
                let (address, length) = crate::config::effective_prefix_str(&range.prefix)?;
                Some(OwnerIdentity::Dynamic(
                    address,
                    length,
                    range.peer_group.clone(),
                    range.remote_asn,
                ))
            }))
            .collect()
    }

    fn allocate(&mut self) -> Result<OwnerEntry, PublicationError> {
        let next = self
            .next_owner
            .checked_add(1)
            .ok_or(PublicationError::IdentityExhausted)?;
        let id = NonZeroU64::new(self.next_owner).ok_or(PublicationError::IdentityExhausted)?;
        self.next_owner = next;
        let owner = Arc::new(DampeningOwner::new(id));
        let admission = DampeningAdmission::new(Arc::clone(&owner));
        Ok(OwnerEntry { owner, admission })
    }

    fn begin(&mut self) -> Result<PublicationReceipt, PublicationError> {
        if self.pending.is_some() {
            return Err(PublicationError::StaleAuthority);
        }
        let next = self
            .next_publication
            .checked_add(1)
            .ok_or(PublicationError::IdentityExhausted)?;
        let receipt = PublicationReceipt(self.next_publication);
        self.next_publication = next;
        self.pending = Some(PendingPublication {
            receipt,
            reservations: BTreeMap::new(),
            session_captured: false,
            keeps_holds: false,
        });
        Ok(receipt)
    }

    fn capture(&mut self, identity: OwnerIdentity) -> Result<Option<OwnerEntry>, PublicationError> {
        let Some(pending) = &self.pending else {
            // Legacy direct lifecycle callers cannot create committed authority.
            return Ok(self.committed.get(&identity).cloned());
        };
        if let Some(entry) = pending.reservations.get(&identity) {
            return Ok(Some(entry.clone()));
        }
        let mut entry = if let Some(entry) = self.committed.get(&identity) {
            entry.clone()
        } else {
            self.allocate()?
        };
        entry.admission = entry.admission.tentative_publication();
        self.pending
            .as_mut()
            .expect("publication remains owned during synchronous reservation")
            .reservations
            .insert(identity, entry.clone());
        Ok(Some(entry))
    }

    pub(super) fn keep_holds(&mut self) {
        if let Some(pending) = &mut self.pending {
            pending.keeps_holds = true;
        }
    }

    pub(super) fn pending_receipt(&self) -> Option<PublicationReceipt> {
        self.pending.as_ref().map(|pending| pending.receipt)
    }

    fn discard(&mut self, receipt: PublicationReceipt) -> Result<(), PublicationError> {
        if self.pending.as_ref().map(|pending| pending.receipt) != Some(receipt) {
            return Err(PublicationError::StaleAuthority);
        }
        // Clean compensation has restored the prior snapshot and static
        // sessions. Staged transactions reject new dynamic children; existing
        // collisions retain their captured roles. Reload runs inside this actor.
        // Release restored sessions without upgrading their already accepted
        // input, whose publication classification was captured by transport.
        for (identity, entry) in &self.pending.as_ref().unwrap().reservations {
            if self.committed.contains_key(identity) {
                entry.admission.acknowledge_publication();
            }
        }
        self.pending = None;
        Ok(())
    }

    /// A session-owned capture: the admission reaches transport and must not
    /// be acknowledged before the RIB has drained the input queued ahead of it.
    fn capture_for_session(
        &mut self,
        identity: OwnerIdentity,
    ) -> Result<Option<OwnerEntry>, PublicationError> {
        let entry = self.capture(identity)?;
        if let Some(pending) = &mut self.pending {
            pending.session_captured = true;
        }
        Ok(entry)
    }

    /// Whether publishing `next` would leave the RIB exactly as it is: the
    /// same owner roster it last acknowledged, and no session admission
    /// waiting on the RIB barrier.
    fn publication_is_noop(&self, next: &BTreeMap<OwnerIdentity, OwnerEntry>) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| !pending.session_captured)
            && next.keys().eq(self.committed.keys())
    }

    fn prepare(
        &mut self,
        receipt: PublicationReceipt,
        config: &Config,
    ) -> Result<BTreeMap<OwnerIdentity, OwnerEntry>, PublicationError> {
        if self.pending.as_ref().map(|pending| pending.receipt) != Some(receipt) {
            return Err(PublicationError::StaleAuthority);
        }
        Self::projection(config)
            .into_iter()
            .map(|identity| {
                let entry = self
                    .capture(identity.clone())?
                    .ok_or(PublicationError::StaleAuthority)?;
                Ok((identity, entry))
            })
            .collect()
    }
}

impl PeerManager {
    pub(super) fn configured_owner_admission_for_static(
        &mut self,
        peer: PeerKey,
        asn: u32,
    ) -> Result<Option<DampeningAdmission>, PublicationError> {
        Ok(self
            .configured_owners
            .capture_for_session(OwnerIdentity::Static(peer, asn))?
            .map(|entry| entry.admission))
    }

    pub(super) fn configured_owner_admission_for_dynamic(
        &mut self,
        range: &AcceptedDynamicRange,
        asn: u32,
    ) -> Result<Option<DampeningAdmission>, PublicationError> {
        Ok(self
            .configured_owners
            .capture_for_session(OwnerIdentity::Dynamic(
                range.addr,
                range.prefix_len,
                range.peer_group.clone(),
                asn,
            ))?
            .map(|entry| entry.admission.independent_recovery()))
    }

    /// Owns its sender so a caller can serve readiness while it is parked.
    ///
    /// With `bound`, admission and the acknowledgement share one deadline.
    /// `None` waits for both, for a publication whose settlement owner bounds
    /// the operation: Publish follows a committed reload, so no failure of it
    /// is a clean refusal, and a dequeued publication cannot be cancelled. A
    /// timer could only turn a busy but live RIB into a fence.
    async fn send_configured_owners(
        ribs: Vec<mpsc::Sender<RibUpdate>>,
        receipt: PublicationReceipt,
        owners: Vec<Arc<DampeningOwner>>,
        bound: Option<std::time::Duration>,
    ) -> Result<(), PublicationError> {
        let deadline = bound.map(|bound| tokio::time::Instant::now() + bound);
        for rib_tx in ribs {
            let (reply, response) = oneshot::channel();
            let send = rib_tx.send(RibUpdate::PublishDampeningOwners {
                publication: receipt.0,
                owners: owners.clone(),
                reply,
            });
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, send).await.map_err(|_| {
                    PublicationError::RibNotAccepted("RIB owner publication queue timed out".into())
                })?,
                None => send.await,
            }
            .map_err(|error| PublicationError::RibNotAccepted(error.to_string()))?;
            let reply = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, response)
                    .await
                    .map_err(|_| PublicationError::RibAcknowledgementLost)?,
                None => response.await,
            };
            reply
                .map_err(|_| PublicationError::RibAcknowledgementLost)?
                .map_err(|error| PublicationError::RibRejected(error.to_string()))?;
        }
        Ok(())
    }

    /// Every RIB's sender, the global one first.
    fn all_ribs(&self) -> Vec<mpsc::Sender<RibUpdate>> {
        std::iter::once(&self.rib_tx)
            .chain(self.vrf_ribs.0.values().map(|rib| &rib.tx))
            .cloned()
            .collect()
    }

    pub(super) async fn publish_initial_configured_owners(&self) -> Result<(), PublicationError> {
        if self.configured_owners.committed.is_empty() {
            return Ok(());
        }
        Self::send_configured_owners(
            self.all_ribs(),
            self.configured_owners.last_publication,
            self.configured_owners
                .committed
                .values()
                .map(|entry| Arc::clone(&entry.owner))
                .collect(),
            // Startup has no settlement owner, and the RIB has no backlog yet.
            Some(RIB_REPLY_TIMEOUT),
        )
        .await
    }

    pub(super) async fn configured_owner_publication(
        &mut self,
        operation: PublicationOperation,
    ) -> Result<PublicationReceipt, PublicationError> {
        match operation {
            PublicationOperation::Begin => self.configured_owners.begin(),
            PublicationOperation::Discard(receipt) => {
                self.configured_owners.discard(receipt)?;
                Ok(receipt)
            }
            PublicationOperation::Publish(receipt) => {
                if receipt == self.configured_owners.last_publication {
                    return Ok(receipt);
                }
                let next = self
                    .configured_owners
                    .prepare(receipt, &self.current_config)?;
                // A reload that keeps every configured owner and started no
                // session leaves nothing for the RIB to install or order, so
                // settlement does not queue behind post-commit export work.
                if !self.configured_owners.publication_is_noop(&next) {
                    let send = Self::send_configured_owners(
                        self.all_ribs(),
                        receipt,
                        next.values()
                            .map(|entry| Arc::clone(&entry.owner))
                            .collect(),
                        // Every Publish runs under the settlement owner that
                        // dispatched it, which bounds both halves of the wait.
                        None,
                    );
                    // SIGHUP settlement runs this after a reload completes,
                    // when the RIB's primary queue can hold seconds of
                    // post-commit export work, so neither admission nor the
                    // acknowledgement has a deadline of its own. The
                    // configuration is already committed and reads never
                    // touch the owner catalogue, so serve them too.
                    self.await_with_readiness(send, OperatorReadAdmission::Served)
                        .await?;
                }
                for entry in next.values() {
                    entry.admission.acknowledge_publication();
                }
                self.configured_owners.committed = next;
                let keeps_holds = (self.configured_owners.pending.take())
                    .is_some_and(|pending| pending.keeps_holds);
                self.configured_owners.last_publication = receipt;
                // A transaction on trial can still bring the prior file back.
                if self.limit_trial.is_none() && !keeps_holds {
                    self.end_holds_without_neighbor();
                }
                Ok(receipt)
            }
        }
    }
}
