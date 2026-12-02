//! Single-use rollback observation. Only an open, registered connection can
//! be captured. Its matching end transfers the read to the session's FIFO.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rustbgpd_rib::{ImportRollbackTeardown as Observation, PeerId, RibUpdate};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::PollSender;

type Reply = oneshot::Sender<Observation>;

/// A transaction's capture of one registered connection, not a teardown
/// record. Dropping the last copy cancels an unrequested read at either owner.
#[derive(Clone, Debug)]
pub struct ImportRollbackTeardown(Arc<Capture>);

#[derive(Debug)]
struct Capture {
    peer: PeerId,
    session_id: u64,
    revoked: AtomicBool,
    request: Mutex<Option<oneshot::Sender<Reply>>>,
    read: Mutex<Option<OrderedRead>>,
}

impl ImportRollbackTeardown {
    /// A later connection in the same actor invalidates even an already
    /// answered observation. The caller separately checks the primary actor.
    #[must_use]
    pub fn still_current(&self) -> bool {
        !self.0.revoked.load(Ordering::Acquire)
    }

    /// Request the read once, after restoring the original policy. A closed,
    /// expired, mismatched or superseded reply is not evidence of teardown.
    pub async fn confirm(&self, deadline: Instant) -> bool {
        let Some(request) = self
            .0
            .request
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return false;
        };
        if !self.still_current() || Instant::now() >= deadline {
            return false;
        }
        let (reply, answer) = oneshot::channel();
        request.send(reply).is_ok()
            && matches!(tokio::time::timeout_at(deadline, answer).await,
                Ok(Ok(Observation::Confirmed { peer, session_id }))
                    if peer == self.0.peer && session_id == self.0.session_id)
            && Instant::now() < deadline
            && self.still_current()
    }
}

/// The actor publishes only its *live* registration. Once the transaction
/// drops its capture there is no request to service, or ended identity to read.
#[derive(Debug, Default)]
pub(crate) struct RollbackEpoch {
    open: Option<rustbgpd_rib::update::ExportRegistration>,
    capture: Weak<Capture>,
}

impl RollbackEpoch {
    pub(crate) fn registration(
        &self,
        peer: PeerId,
        session_id: u64,
    ) -> Option<&rustbgpd_rib::update::ExportRegistration> {
        self.open.as_ref().filter(|r| r.names(peer, session_id))
    }

    pub(crate) fn replace(&mut self, open: Option<rustbgpd_rib::update::ExportRegistration>) {
        if let Some(old) = std::mem::take(&mut self.capture).upgrade() {
            old.revoked.store(true, Ordering::Release);
            old.read
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        self.open = open;
    }

    pub(crate) fn capture(
        &mut self,
        peer: PeerId,
        session_id: u64,
    ) -> Option<ImportRollbackTeardown> {
        if self.registration(peer, session_id).is_none() || self.capture.strong_count() != 0 {
            return None;
        }
        let (request, receiver) = oneshot::channel();
        let capture = Arc::new(Capture {
            peer,
            session_id,
            revoked: AtomicBool::new(false),
            request: Mutex::new(Some(request)),
            read: Mutex::new(Some(OrderedRead {
                peer,
                session_id,
                receiver,
            })),
        });
        self.capture = Arc::downgrade(&capture);
        Some(ImportRollbackTeardown(capture))
    }

    pub(crate) fn end(&mut self, peer: PeerId, session_id: u64) -> Option<OrderedRead> {
        self.registration(peer, session_id)?;
        self.open = None;
        self.capture
            .upgrade()?
            .read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

#[derive(Debug)]
pub(crate) struct OrderedRead {
    peer: PeerId,
    session_id: u64,
    receiver: oneshot::Receiver<Reply>,
}

impl OrderedRead {
    /// Cancel-safe while the session waits on its other inputs.
    pub(crate) async fn requested(read: &mut Option<Self>) -> Option<RibUpdate> {
        let read = read.as_mut()?;
        let reply = (&mut read.receiver).await.ok()?;
        (!reply.is_closed()).then_some(RibUpdate::ConfirmImportRollbackTeardown {
            peer: read.peer,
            session_id: read.session_id,
            reply,
        })
    }

    /// The former session's FIFO owner has delivered the entire tail. Reuse
    /// its sender; do not retain a reservation while waiting for a request.
    pub(crate) async fn finish(self, reserve: &mut PollSender<RibUpdate>) {
        let Ok(mut reply) = self.receiver.await else {
            return;
        };
        tokio::select! {
            biased;
            () = reply.closed() => {},
            reserved = std::future::poll_fn(|cx| reserve.poll_reserve(cx)) => {
                if reserved.is_ok() {
                    let _ = reserve.send_item(RibUpdate::ConfirmImportRollbackTeardown {
                        peer: self.peer,
                        session_id: self.session_id,
                        reply,
                    });
                }
            }
        }
    }
}
