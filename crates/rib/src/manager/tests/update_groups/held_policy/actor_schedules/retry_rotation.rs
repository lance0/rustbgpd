use super::*;

fn permit(prefix: Ipv4Prefix, length: Option<u8>, tag: u32) -> PolicyChain {
    let mut rule = deny_statement(prefix);
    rule.ge = length;
    rule.le = length;
    rule.action = PolicyAction::Permit;
    rule.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![rule],
        default_action: PolicyAction::Deny,
    }])
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one schedule, checked from the hold to the last writer"
)]
async fn fast_pages_do_not_restart_the_parked_writer_rotation() {
    let page = u32::try_from(crate::loc_rib::REGISTRATION_PAGE_SIZE).unwrap();
    let rows = 6 * page + 1;
    let witness = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key = (Prefix::V4(witness), 0);
    let small = permit(witness, None, NEW);
    let large = permit(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        Some(32),
        NEW,
    );
    let mut fleet = replacement_readiness_fleet_n(&permit(witness, None, OLD), 6);
    let (h, a, b) = (fleet.members[0], fleet.members[1], fleet.members[2]);
    assert!(h < a && a < b);
    replace(&mut fleet.manager, &fleet.members[4..5], &large);
    replace(&mut fleet.manager, &fleet.members[5..], &small);
    for start in (0..rows).step_by(128) {
        let announced = (start..rows.min(start + 128))
            .map(|n| make_indexed_route(n, SOURCE))
            .collect();
        fleet.manager.handle_update(input(announced, &[]));
        drain_route_chunks(&mut fleet.manager);
        for rx in &mut fleet.receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }

    let mut clients: [Client; 3] = std::array::from_fn(|i| {
        fleet
            .manager
            .handle_route_refresh_request(fleet.members[i], FAMILY.0, FAMILY.1);
        let mut client = Client::default();
        client.read(&mut fleet.receivers[i]);
        assert_eq!(client.routes.len(), 1);
        assert_eq!(client.routes[&key], (peer_v4(SOURCE), vec![OLD]));
        client.order.clear();
        client.markers = 0;
        client
    });
    let _waiter = arm(&mut fleet);
    for peer in [h, a, b] {
        fleet.manager.owe_eor(peer, FAMILY);
    }
    replace(&mut fleet.manager, &[h], &large);
    replace(&mut fleet.manager, &[a, b], &small);
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!(client.order, [] as [(bool, Prefix, u32); 0]);
        assert_eq!(client.markers, 0);
    }
    fill(&fleet.manager, a);
    fill(&fleet.manager, b);
    let tx = mailbox(&mut fleet.manager);
    let metrics = fleet.manager.metrics.clone();
    let mut actor = std::pin::pin!(fleet.manager.run_actor());
    tx.try_send(eor(FIRST, 83, FAMILY)).unwrap();
    let [healthy, _, drained] = &mut clients;
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        healthy.read(&mut fleet.receivers[0]);
        if healthy.routes.len() > 1 {
            break;
        }
    }
    assert!(healthy.routes.len() > 1, "no first current page on H");
    assert_eq!(fleet.receivers[2].capacity(), 0);
    drained.read(&mut fleet.receivers[2]);
    assert_eq!(drained.order, [] as [(bool, Prefix, u32); 0]);
    assert_eq!(drained.markers, 0);

    // Let the timer offer a parked writer, then let H deliver another page at
    // the same instant. Its fast page must not undo the timer's advancement.
    for _ in 0..3 {
        let previous = healthy.routes.len();
        tokio::time::advance(DIRTY_RESYNC_INTERVAL).await;
        let now = tokio::time::Instant::now();
        for _ in 0..POLLS {
            turn(actor.as_mut()).await;
            healthy.read(&mut fleet.receivers[0]);
            drained.read(&mut fleet.receivers[2]);
            if healthy.routes.len() > previous {
                break;
            }
        }
        assert_eq!(tokio::time::Instant::now(), now);
        assert!(healthy.routes.len() > previous, "H missed a fast page");
    }
    assert_eq!(fleet.receivers[1].capacity(), 0, "A stayed full");
    assert!(healthy.routes.len() < rows as usize);
    assert_eq!(healthy.markers, 0);
    assert_eq!(
        (drained.routes.get(&key), drained.markers),
        (Some(&(peer_v4(SOURCE), vec![NEW])), 1),
        "after three ordinary retries: H has {}/{rows} rows, B saw {:?}",
        healthy.routes.len(),
        drained.order
    );

    // H ends with its last page. A's page still waits for its full writer, and
    // must not hold the resync timer at the short interval of a backlog.
    let ticks = || {
        counter_metric_value(
            &metrics,
            "bgp_rib_dirty_resync_total",
            &[("outcome", "still_dirty")],
        )
    };
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        healthy.read(&mut fleet.receivers[0]);
    }
    assert_eq!((healthy.routes.len(), healthy.markers), (rows as usize, 1));
    let before = ticks();
    for _ in 0..500 {
        tokio::time::advance(Duration::from_millis(10)).await;
        for _ in 0..4 {
            turn(actor.as_mut()).await;
        }
    }
    let spent = ticks() - before;
    assert!(
        (1.0..=6.0).contains(&spent),
        "{spent} ticks in five seconds"
    );
}
