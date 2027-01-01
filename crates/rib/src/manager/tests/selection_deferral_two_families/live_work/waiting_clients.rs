//! Clients whose policy change waits for a release and then has to pause.
use super::*;

const PAUSED: u8 = 24;

/// What keeps every client from taking its pages when the release ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Pause {
    /// A second reload holds their exports.
    Reload,
    /// Their writers are full. Room in a writer comes without a wakeup.
    FullWriter,
}

fn waiting(m: &RibManager) -> usize {
    (0..PAUSED)
        .filter(|&n| m.held_policy_pending(peer_v4(client(n))))
        .count()
}

thread_local! {
    static WAITING: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read(tables: &mut [Table], outputs: &mut [Output]) {
    for (table, rx) in tables.iter_mut().zip(outputs) {
        table.read(rx, false);
    }
}

#[tokio::test(start_paused = true)]
async fn paused_clients_go_on_together() {
    for pause in [Pause::Reload, Pause::FullWriter] {
        let (tx, rx) = mpsc::channel(4_096);
        let mut m = manager_waiting_for(rx, &[(V6_WAITER, V4)]);
        m.handle_update(update(SOURCE, v4_rows(ROWS)));
        drain_route_chunks(&mut m);
        let mut outputs: Vec<_> = (0..PAUSED)
            .map(|n| join(&mut m, client(n), Some(TAG)))
            .collect();
        for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V4]) {
            m.handle_update(msg);
        }
        let writers: Vec<_> = (0..PAUSED)
            .map(|n| m.outbound_peers[&peer_v4(client(n))].clone())
            .collect();
        let mut tables: Vec<_> = (0..PAUSED).map(|_| Table::default()).collect();
        m.actor_turn_check = Some(|m| WAITING.set(waiting(m)));
        let mut actor = std::pin::pin!(m.run_actor());
        let (reply, mut done) = oneshot::channel();
        tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(PAUSED, TAG + 1),
            reply,
        })
        .unwrap();
        for _ in 0..3_000 {
            step(actor.as_mut());
            read(&mut tables, &mut outputs);
            tokio::task::yield_now().await;
        }
        assert!(done.try_recv().unwrap().is_ok(), "{pause:?}");
        assert_eq!(WAITING.get(), usize::from(PAUSED), "{pause:?}");

        let mut room = Vec::new();
        let hold = |peers| {
            let (reply, _) = oneshot::channel();
            tx.try_send(RibUpdate::SetExportReloadHolds { peers, reply })
                .unwrap();
        };
        match pause {
            Pause::Reload => hold(
                (0..PAUSED)
                    .map(|n| crate::PeerEndpoint::new(IpAddr::V4(client(n)), None, None))
                    .collect(),
            ),
            Pause::FullWriter => room.extend(
                writers
                    .iter()
                    .map(|writer| writer.try_reserve_many(writer.capacity()).unwrap()),
            ),
        }
        tx.try_send(end_of_rib(V6_WAITER, V4)).unwrap();
        // The release ends and the clients pause for half a second.
        let mut freed = None;
        let mut last = None;
        for tick in 0..6_000 {
            for _ in 0..40 {
                step(actor.as_mut());
                read(&mut tables, &mut outputs);
                tokio::task::yield_now().await;
            }
            if tick == 50 {
                assert_eq!(WAITING.get(), usize::from(PAUSED), "{pause:?}");
                room.clear();
                if pause == Pause::Reload {
                    hold(std::collections::BTreeSet::default());
                }
                freed = Some(tokio::time::Instant::now());
            } else if let Some(freed) = freed
                && WAITING.get() == 0
            {
                last = Some(freed.elapsed());
                break;
            }
            tokio::time::advance(Duration::from_millis(10)).await;
        }
        for (n, table) in tables.iter().enumerate() {
            let context = format!("{pause:?}, client {n}");
            assert_eq!(table.rows.len(), ROWS as usize, "{context}");
            assert_eq!(
                table.markers.iter().filter(|&&f| f == V4).count(),
                1,
                "{context}"
            );
        }
        // One tick per client, after at most one second for the first.
        let first = if pause == Pause::Reload { 0 } else { 1_000 };
        let limit = Duration::from_millis(first + 10 * (u64::from(PAUSED) + 2));
        assert!(
            last.is_some_and(|last| last <= limit),
            "{pause:?}: {last:?}"
        );
    }
}
