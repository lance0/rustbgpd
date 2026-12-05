//! Eight busy sources and the quiet source for the admission fixture.
//!
//! Each session is a real [`PeerSession`] with its own budget, fleet share,
//! epoch identity and outbound channel. Registration and route input use the
//! session's production senders; the primary RIB channel is never written
//! directly.
use super::*;

const BUSY_SOURCES: usize = BUSY as usize;
const QUIET_SOURCE: u8 = BUSY + 1;

/// The prefix for one source and one row; distinct for every pair.
pub(super) fn prefix(source: u8, row: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, source, row, 0), 24))
}

pub(super) struct Sources {
    sessions: Vec<PeerSession>,
    ready: [bool; BUSY_SOURCES + 1],
    /// Next row each busy source's remote producer will hand to its session.
    next: [u8; BUSY_SOURCES],
    /// Rows the producer has buffered for each busy source.
    target: u8,
}

impl Sources {
    pub(super) fn new(rib_tx: &mpsc::Sender<RibUpdate>, fleet: &FleetIngest) -> Self {
        let sessions = (1..=QUIET_SOURCE)
            .map(|index| {
                let mut session = fleet_session(index, rib_tx, fleet);
                // As the peer manager assigns: distinct non-zero epochs, not
                // the legacy unnamed sender.
                session.session_identity = SessionIdentity::primary(u64::from(index));
                session
            })
            .collect();
        Self {
            sessions,
            ready: [false; BUSY_SOURCES + 1],
            next: [0; BUSY_SOURCES],
            target: 0,
        }
    }

    /// Register each source through its own production sender. Every
    /// `PeerUp` carries the session's real epoch, outbound channel and an
    /// IPv4-unicast family, so the RIB returns an initial End-of-RIB.
    pub(super) fn register(&mut self) {
        for session in &mut self.sessions {
            register_session(session);
        }
    }

    /// Consume every source's initial outbound End-of-RIB.
    pub(super) fn registrations_ready(&mut self) -> bool {
        for (index, session) in self.sessions.iter_mut().enumerate() {
            if self.ready[index] {
                continue;
            }
            while let Ok(update) = session.outbound_rx.try_recv() {
                if update
                    .end_of_rib
                    .iter()
                    .any(|&(afi, safi)| afi == Afi::Ipv4 && safi == Safi::Unicast)
                {
                    self.ready[index] = true;
                    break;
                }
            }
        }
        self.ready.iter().all(|ready| *ready)
    }

    /// Buffer `rows` announcements for every busy source and hand them to
    /// the sessions until each one is held, as a peer's socket would. Returns
    /// the prefixes whose envelopes actually entered the RIB channel.
    pub(super) fn offer(&mut self, rows: u8) -> HashSet<Prefix> {
        self.target = rows;
        let mut admitted = HashSet::new();
        self.feed(Some(&mut admitted));
        admitted
    }

    /// The quiet source's one-row change `row`. At most its previous change
    /// is unfinished, so it must not be held.
    pub(super) fn offer_quiet(&mut self, row: u8) {
        let session = &mut self.sessions[BUSY_SOURCES];
        let update = announcement(session, prefix(QUIET_SOURCE, row));
        session
            .deliver_routes_to_rib(update)
            .expect("the RIB channel is open");
        assert!(
            session.rib_backlog.is_empty(),
            "the quiet source's update must not be held"
        );
        assert!(
            session.fleet_acquire.is_none(),
            "the quiet source's update must not wait for fleet rows"
        );
    }

    /// Rows the quiet source has sent and the RIB has not finished.
    pub(super) fn quiet_unfinished(&self) -> usize {
        self.sessions[BUSY_SOURCES]
            .ingest_budget
            .as_ref()
            .map_or(0, |budget| budget.unfinished())
    }

    /// Run each source's fleet wait, deliver returned channel capacity, then
    /// resume each producer while its session is not held.
    pub(super) async fn advance(&mut self) {
        pump(&mut self.sessions).await;
        self.feed(None);
    }

    /// Every registration receipt is in, every producer row has been handed
    /// to its session, nothing is held, credits are back and the fleet is at
    /// its baseline.
    pub(super) fn settled(&self) -> bool {
        self.next.iter().all(|&next| next == self.target)
            && self.sessions.iter().all(|session| {
                session.fleet_acquire.is_none()
                    && session.rib_backlog.is_empty()
                    && session.rib_reserve.is_none()
                    && session
                        .ingest_budget
                        .as_ref()
                        .is_some_and(|budget| budget.unfinished() == 0)
            })
    }

    fn held(&self, index: usize) -> bool {
        let session = &self.sessions[index];
        !session.rib_backlog.is_empty()
            || session.fleet_acquire.is_some()
            || session.rib_reserve.is_some()
    }

    /// Hand buffered rows to unheld sessions in round-robin order, stopping
    /// each at a held head.
    fn feed(&mut self, mut admitted: Option<&mut HashSet<Prefix>>) {
        loop {
            let mut progressed = false;
            for index in 0..BUSY_SOURCES {
                if self.held(index) || self.next[index] >= self.target {
                    continue;
                }
                let row = self.next[index];
                self.next[index] += 1;
                let source = u8::try_from(index + 1).expect("busy source index fits u8");
                let route_prefix = prefix(source, row);
                let update = announcement(&self.sessions[index], route_prefix);
                self.sessions[index]
                    .deliver_routes_to_rib(update)
                    .expect("the RIB channel is open");
                if !self.held(index)
                    && let Some(set) = admitted.as_deref_mut()
                {
                    set.insert(route_prefix);
                }
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
    }
}

fn announcement(session: &PeerSession, prefix: Prefix) -> RibUpdate {
    let mut route = make_route(100);
    route.prefix = prefix;
    route.peer = session.rib_peer();
    route.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
    let batch = RibUpdate::RoutesReceived {
        peer: session.rib_peer(),
        session_id: session.session_identity.id,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    RibUpdate::WireRoutesReceived(rustbgpd_rib::update::WireRoutesReceived::new(batch, 0))
}
