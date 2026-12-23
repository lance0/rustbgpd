//! Routes with equal attributes are often neighbors in address order. A first
//! table sent in that order carries them in shared UPDATEs, page by page.
use super::*;

const PER_SET: u16 = 8;
const SETS: u16 = ROUTES / PER_SET;
/// One UPDATE per attribute set, and one more for each page end that could
/// split a set: ten pages of the table and a partial one.
const MOST_UPDATES: usize = SETS as usize + 11;

fn slash24(index: u16) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + (u32::from(index) << 8)), 24)
}

/// Each run of [`PER_SET`] neighbors has attributes of its own. The table
/// arrives in no particular order.
fn table() -> Vec<Route> {
    (0..u32::from(ROUTES))
        .map(|n| u16::try_from(n * 7_919 % u32::from(ROUTES)).unwrap())
        .map(|index| make_sourced_route(A, slash24(index), 70_000 + u32::from(index / PER_SET)))
        .collect()
}

struct Client {
    session: PeerSession,
    frames: tokio::task::JoinHandle<Vec<Vec<u8>>>,
    pages: usize,
    done: bool,
    _commands: mpsc::Sender<PeerCommand>,
}

impl Client {
    /// Each client's writer holds one envelope, so the table goes out no
    /// faster than the test drains it.
    async fn join(tx: &mpsc::Sender<RibUpdate>, last_octet: u8) -> Self {
        let mut config = initial_dump_config(None);
        config
            .remote_addr
            .set_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)));
        config.peer.families = vec![UNICAST];
        let (command_sender, commands) = mpsc::channel(1);
        let mut session = PeerSession::new(
            config,
            BgpMetrics::new(),
            commands,
            tx.clone(),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        (session.outbound_tx, session.outbound_rx) = mpsc::channel(1);
        let wire = open_member(&mut session, &[UNICAST], false).await;
        Self {
            session,
            frames: tokio::spawn(frames_until_fence(wire, Vec::new())),
            pages: 0,
            done: false,
            _commands: command_sender,
        }
    }

    async fn page(&mut self) {
        let update = self.session.outbound_rx.recv().await.expect("live writer");
        self.pages += usize::from(!update.announce.is_empty());
        self.done = !update.end_of_rib.is_empty();
        self.session.test_drain_outbound(update).await;
    }

    async fn finish(&mut self) {
        while !self.done {
            self.page().await;
        }
        send_fence(&mut self.session).await;
    }

    /// The UPDATEs that carried the client's table.
    async fn updates(self) -> usize {
        assert!(self.pages > 1, "the table must take several pages");
        let frames = self.frames.await.unwrap();
        let wire = trace(&frames);
        assert_terminal_ipv4_eor(&wire);
        assert_eq!(wire.state.len(), usize::from(ROUTES));
        assert!(wire.events.values().all(|events| events.len() == 1));
        for index in 0..ROUTES {
            assert_eq!(
                wire.state[&wire_key(slash24(index))],
                expected_ebgp_attrs(70_000 + u32::from(index / PER_SET))
            );
        }
        frames.len() - 1
    }
}

#[tokio::test]
async fn a_first_table_shares_updates_between_neighbors_with_equal_attributes() {
    let run = Box::pin(async {
        let (tx, rx) = mpsc::channel(32);
        let (_queries, queries) = mpsc::channel(1);
        let mut manager = rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new());
        manager.bench_seed_loc_rib(table());
        let actor = tokio::spawn(manager.run());

        // Client 2 founds the group. Client 3 joins the published group, and
        // client 4 joins while client 3 is half done.
        let mut founder = Client::join(&tx, 2).await;
        founder.finish().await;
        let mut joiner = Client::join(&tx, 3).await;
        while joiner.pages < 5 {
            joiner.page().await;
        }
        let mut late = Client::join(&tx, 4).await;
        tokio::join!(joiner.finish(), late.finish());

        let updates = [
            founder.updates().await,
            joiner.updates().await,
            late.updates().await,
        ];
        actor.abort();
        eprintln!("UPDATEs of the founder, a joiner and a late joiner: {updates:?}");
        assert!(
            updates.iter().all(|count| *count <= MOST_UPDATES),
            "{updates:?}"
        );
    });
    tokio::time::timeout(Duration::from_secs(90), run)
        .await
        .expect("the first tables to finish");
}
