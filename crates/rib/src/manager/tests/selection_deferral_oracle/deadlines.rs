//! Two owners of one timer, with input for the later owner queued during
//! the first drain. The first clock reading, not the time the drain ends,
//! decides whether the later owner expires before that input.
//!
//! `session/fsm.rs` emits the session context, `PeerUp` and graceful restart.
//! `session/inbound.rs` delivers UPDATEs, RT membership and End-of-RIB;
//! `session/io.rs::queue_route_refresh_request` sends the ORF unlock. All
//! race inputs use the primary FIFO, never a call to the expiry handler.

use super::super::selection_deferral_rtc_join::connect as connect_vpn;
use super::super::timer_cutoffs::{
    connect_llgr_peer, connect_peer, followed, followed_trace, llgr_end, received, restart,
    trace_of,
};
use super::*;
use std::sync::{Arc, atomic::AtomicBool};
use tokio::time::Instant;

const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 91);
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 92);
const WITNESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 93);
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

#[derive(Clone, Copy, Debug)]
enum Timer {
    Llgr,
    Orf,
    Rtc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    BeforeCapture,
    BetweenDeadlines,
    AfterCapture,
}

#[derive(Clone, Copy, Debug)]
struct Race {
    timer: Timer,
    gap: Duration,
    arrival: Arrival,
    batches: usize,
}

impl Race {
    fn drain(self, h: &mut Harness, first: Instant, input: impl FnOnce(&mut Harness)) {
        let past = first + self.gap + Duration::from_millis(1);
        for _ in 0..self.batches {
            h.queue_bulk();
        }
        // run_actor captures primary_backlog for every due timer before
        // drain_before_expiry admits anything. Input behind the bulk but
        // already queued at capture still precedes both expirations.
        match self.arrival {
            Arrival::BeforeCapture => {
                input(h);
                h.advance_and_poll(past);
            }
            Arrival::BetweenDeadlines => {
                h.advance_and_poll(first);
                input(h);
                h.advance_and_poll(past);
            }
            Arrival::AfterCapture => {
                h.advance_and_poll(past);
                input(h);
            }
        }
        h.settle();
    }

    fn llgr(self, h: &mut Harness) {
        let m = &mut h.manager;
        let _first = connect_llgr_peer(m, FIRST, 1);
        let _second = connect_llgr_peer(m, SECOND, 1);
        let mut witness = connect_llgr_peer(m, WITNESS, 1);
        let other = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        for (peer, prefix) in [(FIRST, other), (SECOND, followed())] {
            m.handle_update(received(peer, 1, vec![make_route(prefix, peer)]));
            drain_route_chunks(m);
        }
        m.handle_update(llgr_end(FIRST));
        let first = Instant::now() + Duration::from_secs(10);
        h.rt.block_on(tokio::time::advance(self.gap));
        m.handle_update(llgr_end(SECOND));
        let _returning = connect_llgr_peer(m, SECOND, 2);
        while witness.try_recv().is_ok() {}
        self.drain(h, first, |h| {
            h.queue(received(SECOND, 2, vec![make_route(followed(), SECOND)]));
            h.queue(eor(2, FAMILY));
        });
        let updates: Vec<_> = std::iter::from_fn(|| witness.try_recv().ok()).collect();
        assert_eq!(trace_of(&updates, other), ["withdraw"]);
        let expected: &[&str] = if self.arrival == Arrival::AfterCapture {
            &["withdraw", "announce"]
        } else {
            &["announce"]
        };
        assert_eq!(trace_of(&updates, followed()), expected, "LLGR: {self:?}");
    }

    fn orf(self, h: &mut Harness) {
        let m = &mut h.manager;
        let _first = connect_peer(m, FIRST, 1, false, false);
        let _second = connect_peer(m, SECOND, 1, false, false);
        m.handle_update(received(
            SOURCE,
            SOURCE_SESSION,
            vec![make_route(followed(), SOURCE)],
        ));
        drain_route_chunks(m);
        let reconnect = |m: &mut RibManager, peer| {
            m.handle_update(restart(peer, 1, 120, 360));
            connect_peer(m, peer, 2, false, true)
        };
        let mut a = reconnect(m, FIRST);
        let first = Instant::now() + crate::manager::ORF_EOR_HOLD_CAP;
        h.rt.block_on(tokio::time::advance(self.gap));
        let mut b = reconnect(m, SECOND);
        assert!(followed_trace(&mut a).is_empty() && followed_trace(&mut b).is_empty());
        self.drain(h, first, |h| {
            h.queue(RibUpdate::RouteRefreshRequest {
                peer: peer_v4(SECOND),
                session_id: 2,
                afi: FAMILY.0,
                safi: FAMILY.1,
                queued: Arc::new(AtomicBool::new(true)),
            });
        });
        assert_eq!(followed_trace(&mut a), ["eor"]);
        // A plain refresh has its own trailing marker when the initial
        // marker already went out at the cap (FamilyReplayKind::PeerRefresh).
        let expected: &[&str] = if self.arrival == Arrival::AfterCapture {
            &["eor", "announce", "eor"]
        } else {
            &["announce", "eor"]
        };
        assert_eq!(followed_trace(&mut b), expected, "ORF: {self:?}");
    }

    fn rtc(self, h: &mut Harness) {
        let m = &mut h.manager;
        let _source = connect_vpn(m, WITNESS, 1, &[VPN], &[]);
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(WITNESS),
            session_id: 1,
            announced: vec![make_vpn_rib_route_with_rts(WITNESS, 73, vec![rt(100)])],
            withdrawn: vec![],
        });
        drain_route_chunks(m);
        let mut a = connect_vpn(m, FIRST, 1, &[VPN, RTC], &[]);
        let first = Instant::now() + crate::manager::RTC_EOR_HOLD_CAP;
        h.rt.block_on(tokio::time::advance(self.gap));
        let mut b = connect_vpn(m, SECOND, 1, &[VPN, RTC], &[]);
        assert!(vpn_trace(&mut a).is_empty() && vpn_trace(&mut b).is_empty());
        self.drain(h, first, |h| {
            h.queue(RibUpdate::RtcRoutesReceived {
                peer: peer_v4(SECOND),
                session_id: 1,
                announced: vec![make_rtc_rib_route(SECOND, 100, 100)],
                withdrawn: vec![],
            });
            h.queue(eor(1, RTC));
        });
        assert_eq!(vpn_trace(&mut a), ["eor"]);
        let expected = if self.arrival == Arrival::AfterCapture {
            ["eor", "announce"]
        } else {
            ["announce", "eor"]
        };
        assert_eq!(vpn_trace(&mut b), expected, "RTC: {self:?}");
    }
}

fn eor(session_id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(SECOND),
        session_id,
        afi,
        safi,
    }
}

fn vpn_trace(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<&'static str> {
    let mut trace = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        assert_eq!(update.vpn_withdraw, [] as [crate::route::VpnRibRouteKey; 0]);
        trace.extend(update.vpn_announce.iter().map(|_| "announce"));
        if update.end_of_rib.contains(&VPN) {
            trace.push("eor");
        }
    }
    trace
}

proptest! {
    #![proptest_config(oracle_config())]
    #[test]
    fn later_owner_obeys_capture(
        timer in prop_oneof![Just(Timer::Llgr), Just(Timer::Orf), Just(Timer::Rtc)],
        gap_ms in 1..5_000u64,
        arrival in prop_oneof![
            Just(Arrival::BeforeCapture),
            Just(Arrival::BetweenDeadlines),
            Just(Arrival::AfterCapture),
        ],
        batches in 1..=3usize,
    ) {
        let mut h = Harness::new(Config {
            grouped: false, add_path: false, per_client_best: false,
            orf: false, limit: false, late: true,
        });
        let rt = Rc::clone(&h.rt);
        let _clock = rt.enter();
        let race = Race { timer, gap: Duration::from_millis(gap_ms), arrival, batches };
        match race.timer {
            Timer::Llgr => race.llgr(&mut h),
            Timer::Orf => race.orf(&mut h),
            Timer::Rtc => race.rtc(&mut h),
        }
    }
}
