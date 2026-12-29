//! Recovery through restart, retained stale tiers, and route refresh.
use super::*;
use ledger::Event::{Announce, Marker, Refresh};
use rustbgpd_wire::RouteRefreshMessage;
use std::collections::BTreeMap;

impl Day {
    pub(super) async fn recover(&mut self, mode: u64) {
        let hard = mode == 0;
        let preserved = mode % 2 == 1;
        let llgr = mode >= 3;
        let initial: BTreeMap<u8, u8> = self
            .input
            .paths
            .iter()
            .filter_map(|(&(source, slot), &version)| (source == 1).then_some((slot, version)))
            .collect();
        let tag = format!("recover mode {mode}");

        self.recover_detach(1, hard).await;
        if hard {
            self.input.paths.retain(|&(source, _), _| source != 1);
        }
        self.input.long_stale = false;
        self.check(&format!("{tag} down")).await;

        if llgr {
            self.recover_advance(Duration::from_secs(121)).await;
            self.input.long_stale = true;
            self.check(&format!("{tag} long-lived")).await;
        }

        self.join(1, 2, preserved).await;
        if !preserved {
            self.input.paths.retain(|&(source, _), _| source != 1);
            self.input.long_stale = false;
        }
        self.check(&format!("{tag} reconnect")).await;

        self.put(1, 0, 2).await;
        self.recover_eor(1).await;
        self.input.paths.retain(|&(source, _), _| source != 1);
        self.input.paths.insert((1, 0), 2);
        self.input.long_stale = false;
        self.check(&format!("{tag} sweep")).await;

        self.recover_restore(&initial).await;
        self.check(&format!("{tag} restored")).await;

        if mode == 4 {
            self.recover_expiry(&initial, &tag).await;
        }
    }

    /// Stay down past both timers: GR promotes, then LLGR expires the route.
    async fn recover_expiry(&mut self, initial: &BTreeMap<u8, u8>, tag: &str) {
        self.recover_detach(1, false).await;
        self.input.long_stale = false;
        self.check(&format!("{tag} expiry down")).await;

        self.recover_advance(Duration::from_secs(121)).await;
        self.input.long_stale = true;
        self.check(&format!("{tag} expiry long-lived")).await;

        self.recover_advance(Duration::from_secs(3601)).await;
        self.input.paths.retain(|&(source, _), _| source != 1);
        self.input.long_stale = false;
        self.check(&format!("{tag} expired")).await;

        self.join(1, 3, false).await;
        self.check(&format!("{tag} expiry reconnect")).await;

        for (&slot, &version) in initial {
            self.put(1, slot, version).await;
        }
        self.recover_eor(1).await;
        self.check(&format!("{tag} expiry restored")).await;
    }

    pub(super) async fn refreshes(&mut self) {
        self.w
            .seen
            .get_mut(&5)
            .expect("basic refresh member connected")
            .markers
            .retain(|family| *family != V4);

        for id in [4, 5] {
            self.w.seen.get_mut(&id).unwrap().clear_trace();
        }
        self.refresh_v4_request(4, false).await;
        self.refresh_v4_request(5, false).await;
        self.check("refresh basic and enhanced").await;

        assert_eq!(self.w.seen[&4].refresh, [(1, 1, 1), (1, 1, 2)]);
        assert_eq!(self.w.seen[&5].refresh, []);
        for id in [4, 5] {
            assert!(self.w.seen[&id].sent.contains(&V4), "member {id} v4 replay");
        }
        assert_eq!(self.w.seen[&5].markers.len(), 2);
        assert!(self.w.seen[&5].markers.contains(&V4));

        assert_eq!(self.w.seen[&5].trace, [Announce(V4), Marker(V4)]);
        let bracketed = [
            Refresh {
                afi: 1,
                safi: 1,
                subtype: 1,
            },
            Announce(V4),
            Refresh {
                afi: 1,
                safi: 1,
                subtype: 2,
            },
        ];
        assert_eq!(self.w.seen[&4].trace, bracketed);
        self.w.seen.get_mut(&4).unwrap().clear_trace();
        self.refresh_v4_request(4, true).await;
        self.check("refresh ORF").await;
        assert_eq!(self.w.seen[&4].trace, bracketed);

        assert_eq!(self.w.seen[&4].refresh, [(1, 1, 1), (1, 1, 2)]);
        assert!(self.w.seen[&4].sent.contains(&V4), "member 4 ORF v4 replay");
    }

    async fn recover_detach(&mut self, id: u8, hard: bool) {
        let mut old = self
            .w
            .peers
            .remove(&id)
            .expect("recovery member must be connected");
        sessions::disconnect(&mut old, hard).await;
    }

    async fn recover_advance(&mut self, duration: Duration) {
        tokio::time::advance(duration).await;
        while !self
            .w
            .peers
            .values()
            .any(|peer| !peer.session.outbound_rx.is_empty())
        {
            tokio::task::yield_now().await;
        }
    }

    async fn recover_eor(&mut self, id: u8) {
        for family in [V4, V6] {
            self.w.eor(id, family).await;
        }
    }

    async fn recover_restore(&mut self, initial: &BTreeMap<u8, u8>) {
        let extra: Vec<u8> = self
            .input
            .paths
            .keys()
            .filter_map(|&(source, slot)| (source == 1).then_some(slot))
            .filter(|slot| !initial.contains_key(slot))
            .collect();
        for slot in extra {
            self.erase(1, slot).await;
        }
        for (&slot, &version) in initial {
            if self.input.paths.get(&(1, slot)) != Some(&version) {
                self.put(1, slot, version).await;
            }
        }
    }

    async fn refresh_v4_request(&mut self, id: u8, orf: bool) {
        let request = if orf {
            RouteRefreshMessage::new_with_orf(
                V4.0,
                V4.1,
                OrfPayload {
                    when_to_refresh: WhenToRefresh::Immediate,
                    groups: vec![OrfEntryGroup {
                        orf_type: OrfType::AddressPrefix,
                        entries: OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
                            action: OrfAction::Add,
                            match_: OrfMatch::Permit,
                            sequence: 1,
                            min_len: 0,
                            max_len: 32,
                            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
                        }]),
                    }],
                },
            )
        } else {
            RouteRefreshMessage::new(V4.0, V4.1)
        };
        self.request(id, request).await;
    }

    pub(super) async fn request(&mut self, id: u8, request: RouteRefreshMessage) {
        let frame = rustbgpd_wire::encode_message(&Message::RouteRefresh(request))
            .expect("encode v4 route refresh");
        let session = &mut self
            .w
            .peers
            .get_mut(&id)
            .expect("refresh member connected")
            .session;
        session.read_buf.buf.extend_from_slice(&frame);
        session.process_read_buffer().await;
    }
}
