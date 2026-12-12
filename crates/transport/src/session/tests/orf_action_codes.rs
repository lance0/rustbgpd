//! End-to-end literal-wire tests for RFC 5291 §4 Address-Prefix ORF action
//! codes and released FRR (<= 10.7.1) interoperability through `PeerSession`
//! and a real `RibManager`.

use super::*;
use std::collections::BTreeSet;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

fn p1() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24)
}

fn p2() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 10, 2, 0), 24)
}

fn p3() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 168, 50, 0), 24)
}

/// Build a literal BGP ROUTE-REFRESH frame carrying one IPv4 unicast
/// Address-Prefix (type 64) ORF group without touching `constants::orf`.
fn raw_ipv4_orf_frame(when: u8, entries: &[u8]) -> Vec<u8> {
    let group_len = u16::try_from(entries.len()).expect("entry bytes fit in u16");
    let total_len = u16::try_from(19 + 4 + 1 + 1 + 2 + entries.len()).expect("frame fits in u16");
    let mut frame = Vec::with_capacity(usize::from(total_len));
    frame.extend_from_slice(&[0xFF; 16]); // BGP marker
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(5); // ROUTE-REFRESH
    frame.extend_from_slice(&[0x00, 0x01]); // AFI = IPv4 (1)
    frame.push(0x00); // subtype / reserved = 0
    frame.push(0x01); // SAFI = Unicast (1)
    frame.push(when); // When-to-refresh: 0x01 = IMMEDIATE, 0x02 = DEFER
    frame.push(0x40); // ORF-Type = Address-Prefix (64)
    frame.extend_from_slice(&group_len.to_be_bytes());
    frame.extend_from_slice(entries);
    frame
}

struct OrfHarness {
    session: PeerSession,
    actor: tokio::task::JoinHandle<()>,
    advertised: BTreeSet<Ipv4Prefix>,
}

impl OrfHarness {
    async fn start() -> Self {
        let (mut session, inbox) = make_test_session_with_rib(65001, 65002);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let actor = tokio::spawn(
            rustbgpd_rib::RibManager::new(inbox, query_rx, None, None, BgpMetrics::new()).run(),
        );

        // Seed three IPv4 unicast routes from an unrelated source peer.
        let source_ip = Ipv4Addr::new(10, 0, 0, 9);
        let source = PeerId::from_addr(IpAddr::V4(source_ip));
        register_test_source(&session.rib_tx, source, 0).await;
        session
            .rib_tx
            .send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: source,
                announced: vec![
                    make_sourced_route(source_ip, p1(), 65009),
                    make_sourced_route(source_ip, p2(), 65009),
                    make_sourced_route(source_ip, p3(), 65009),
                ],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();

        let mut neg = negotiated_session(65002, false);
        neg.peer_route_refresh = true;
        neg.negotiated_orf_recv = vec![FAMILY];
        session
            .execute_actions(vec![Action::SessionEstablished(Box::new(neg))])
            .await;
        enter_test_fsm_established(&mut session);

        // Drain the gated initial End-of-RIB; no routes are sent until ORF arrives.
        let initial = tokio::time::timeout(Duration::from_secs(2), session.outbound_rx.recv())
            .await
            .expect("initial EoR arrived")
            .expect("outbound channel open");
        assert!(
            initial.announce.is_empty() && initial.end_of_rib == vec![FAMILY],
            "expected gated empty initial EoR, got {} announces and eor {:?}",
            initial.announce.len(),
            initial.end_of_rib
        );

        Self {
            session,
            actor,
            advertised: BTreeSet::new(),
        }
    }

    /// Feed a literal ROUTE-REFRESH frame through the session reader, wait
    /// until the RIB has handled it, and return how many outbound envelopes
    /// were enqueued for this message. The session does not wait for the RIB,
    /// so this sends a query behind the ORF update: the RIB enqueues the
    /// resync while it handles the update, before it answers the query.
    async fn send_raw_orf(&mut self, when: u8, entries: &[u8]) -> usize {
        let frame = raw_ipv4_orf_frame(when, entries);
        self.session.read_buf.buf.extend_from_slice(&frame);
        self.session.process_read_buffer().await;
        initial_eor_limits::barrier(&self.session.rib_tx).await;

        let mut envelopes = 0;
        while let Ok(update) = self.session.outbound_rx.try_recv() {
            envelopes += 1;
            for (prefix, _) in &update.withdraw {
                if let Prefix::V4(v4) = prefix {
                    self.advertised.remove(v4);
                }
            }
            for route in update.announce.iter() {
                if let Prefix::V4(v4) = route.prefix {
                    self.advertised.insert(v4);
                }
            }
        }
        envelopes
    }

    async fn shutdown(self) {
        self.actor.abort();
        assert!(self.actor.await.unwrap_err().is_cancelled());
    }
}

/// An RFC 5291 neighbor removes one entry (`0x40`) and later removes all
/// entries (`0x80`). Removing one entry must leave the remaining entry active
/// (not reset the whole filter to permit-all).
#[tokio::test]
async fn rfc5291_remove_one_then_remove_all_with_literal_bytes() {
    let mut h = OrfHarness::start().await;

    // Install two ADD permit entries (0x00): seq 10 -> P1, seq 20 -> P2.
    #[rustfmt::skip]
    let add_two: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x01, // ADD permit seq 10 10.10.1.0/24
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x02, // ADD permit seq 20 10.10.2.0/24
    ];
    let envelopes = h.send_raw_orf(0x01, add_two).await;
    assert_eq!(envelopes, 1, "IMMEDIATE ADD must trigger one resync");
    assert_eq!(h.advertised, BTreeSet::from([p1(), p2()]));

    // Remove only seq 10 using RFC 5291 REMOVE (0x40).
    #[rustfmt::skip]
    let remove_one: &[u8] = &[
        0x40, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x01, // REMOVE permit seq 10 10.10.1.0/24
    ];
    let envelopes = h.send_raw_orf(0x01, remove_one).await;
    assert_eq!(envelopes, 1, "IMMEDIATE REMOVE must trigger one resync");
    assert_eq!(
        h.advertised,
        BTreeSet::from([p2()]),
        "0x40 REMOVE must remove only seq 10, keeping seq 20 active (not permit-all)"
    );

    // Remove all remaining entries using RFC 5291 REMOVE-ALL (0x80, 1 octet).
    let envelopes = h.send_raw_orf(0x01, &[0x80]).await;
    assert_eq!(envelopes, 1, "IMMEDIATE REMOVE-ALL must trigger one resync");
    assert_eq!(
        h.advertised,
        BTreeSet::from([p1(), p2(), p3()]),
        "0x80 REMOVE-ALL must clear the filter to permit-all"
    );

    h.shutdown().await;
}

/// RFC 5291 §4 allows REMOVE-ALL (`0x80`) followed by ADD entries in the same
/// message. The exact 11-byte sequence `80 00 00 00 0a 00 00 18 0a 0a 00`
/// clears the previous filter and installs `ADD permit seq 2560 10.0.0.0/10 le 24`.
#[tokio::test]
async fn rfc5291_remove_all_followed_by_add_in_one_message_replaces_filter() {
    let mut h = OrfHarness::start().await;

    // Install initial filter: seq 5 permits only P3 (192.168.50.0/24).
    #[rustfmt::skip]
    let add_p3: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x18, 0xc0, 0xa8, 0x32,
    ];
    assert_eq!(h.send_raw_orf(0x01, add_p3).await, 1);
    assert_eq!(h.advertised, BTreeSet::from([p3()]));

    // Atomic replace in one message: 0x80 (REMOVE-ALL) + 10-byte ADD permit
    // seq 2560, min 0, max 24, 10.0.0.0/10.
    #[rustfmt::skip]
    let remove_all_and_add: &[u8] = &[
        0x80,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x00,
    ];
    let envelopes = h.send_raw_orf(0x01, remove_all_and_add).await;
    assert_eq!(envelopes, 1);
    assert_eq!(
        h.advertised,
        BTreeSet::from([p1(), p2()]),
        "REMOVE-ALL + ADD must replace the old filter with 10.0.0.0/10 le 24"
    );

    h.shutdown().await;
}

/// Released FRR (<= 10.7.1) updates a prefix-list by sending `DEFER` + `[0xC0]`
/// followed by `IMMEDIATE` + the new `ADD` list. Under plain RFC 5291, `0xC0`
/// decodes as malformed and resets via `RemoveAll` while preserving `DEFER`, so
/// the first message produces zero resyncs and the pair ends with exactly the
/// new filter and one resync.
#[tokio::test]
async fn old_frr_defer_0xc0_then_immediate_add_replaces_filter_with_one_resync() {
    let mut h = OrfHarness::start().await;

    // Initial FRR session-up ORF: permit only P1.
    #[rustfmt::skip]
    let add_p1: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x01,
    ];
    assert_eq!(h.send_raw_orf(0x01, add_p1).await, 1);
    assert_eq!(h.advertised, BTreeSet::from([p1()]));

    // FRR edit message 1: DEFER (0x02) + 1-byte 0xC0. Must clear the filter
    // without triggering an intermediate permit-all flood.
    let defer_envelopes = h.send_raw_orf(0x02, &[0xC0]).await;
    assert_eq!(
        defer_envelopes, 0,
        "DEFER + 0xC0 must not trigger an intermediate resync"
    );
    assert_eq!(h.advertised, BTreeSet::from([p1()]));

    // FRR edit message 2: IMMEDIATE (0x01) + new ADD list permitting only P2.
    #[rustfmt::skip]
    let add_p2: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x02,
    ];
    let immediate_envelopes = h.send_raw_orf(0x01, add_p2).await;
    assert_eq!(
        immediate_envelopes, 1,
        "IMMEDIATE + ADD after DEFER + 0xC0 must perform exactly one resync"
    );
    assert_eq!(h.advertised, BTreeSet::from([p2()]));

    h.shutdown().await;
}

/// Released FRR (<= 10.7.1) removes its inbound prefix-list by sending
/// `IMMEDIATE` + `[0xC0]` alone. Under plain RFC 5291, `0xC0` triggers the
/// RFC 5291 §6 reset and clears the filter to permit-all.
#[tokio::test]
async fn old_frr_immediate_0xc0_clears_filter_to_permit_all() {
    let mut h = OrfHarness::start().await;

    #[rustfmt::skip]
    let add_p1: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x18, 0x0a, 0x0a, 0x01,
    ];
    assert_eq!(h.send_raw_orf(0x01, add_p1).await, 1);
    assert_eq!(h.advertised, BTreeSet::from([p1()]));

    let envelopes = h.send_raw_orf(0x01, &[0xC0]).await;
    assert_eq!(envelopes, 1, "IMMEDIATE + 0xC0 must trigger one resync");
    assert_eq!(
        h.advertised,
        BTreeSet::from([p1(), p2(), p3()]),
        "IMMEDIATE + 0xC0 must clear the filter to permit-all"
    );

    h.shutdown().await;
}
