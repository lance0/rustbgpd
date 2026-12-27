use super::*;
use rustbgpd_wire::capability::LlgrFamily;

pub(super) fn capabilities(open: &mut OpenMessage, i: u32, returning: bool) {
    if i == 2 {
        return;
    }
    let restart = returning && matches!(i, 3 | 7);
    let families = [Afi::Ipv4, Afi::Ipv6];
    open.capabilities.push(Capability::GracefulRestart {
        restart_state: restart,
        notification: false,
        restart_time: if i == 7 { 3 } else { 30 },
        families: families
            .map(|afi| GracefulRestartFamily {
                afi,
                safi: Safi::Unicast,
                forwarding_preserved: restart,
            })
            .into(),
    });
    if i != 3 {
        open.capabilities.push(Capability::LongLivedGracefulRestart(
            families
                .map(|afi| LlgrFamily {
                    afi,
                    safi: Safi::Unicast,
                    forwarding_preserved: restart,
                    stale_time: u32::from(REJOIN_GR_SECS),
                })
                .into(),
        ));
    }
}

async fn metrics() -> String {
    let addr = SocketAddr::from(([127, 0, 0, 1], 9179));
    fetch_metrics(addr, Instant::now() + METRICS_DEADLINE)
        .await
        .unwrap_or_else(|e| fail(e))
}

/// UPDATE bytes the daemon still holds because peer `i`'s socket is full.
pub(super) async fn writer_bytes(i: u32) -> u64 {
    let name = format!(
        "bgp_peer_outbound_writer_bytes{{peer=\"{}\"}}",
        stub_addr(i)
    );
    metric_value(&metrics().await, &name).unwrap_or_else(|e| fail(e))
}

// GR and LLGR both contribute to the stale gauge. The survivor tables
// distinguish promotion from ordinary retention by the LLGR_STALE tag.
async fn wait_gr(i: u32, connected: bool, stale: u32) {
    let peer = stub_addr(i);
    let session = format!("bgp_peer_session_established{{interface=\"\",peer=\"{peer}\"}}");
    let active = format!("bgp_gr_active_peers{{peer=\"{peer}\"}}");
    let routes = format!("bgp_gr_stale_routes{{peer=\"{peer}\"}}");
    let expected = (
        Some(u64::from(connected)),
        Some(u64::from(stale != 0)),
        Some(u64::from(stale)),
    );
    loop {
        let body = metrics().await;
        let sample = |name: &str| optional_metric_value(&body, name).unwrap_or_else(|e| fail(e));
        let observed = (sample(&session), sample(&active), sample(&routes));
        if observed == expected {
            return;
        }
        // The returning peer has already received its snapshot and EOR.
        // Lost input at this point cannot be repaired by waiting for replay.
        if connected && stale != 0 {
            fail(format!("peer {i} GR before replay: session/active/stale {observed:?}, expected {expected:?}"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn check_sweep(i: u32, keep: u32) {
    wait_gr(i, true, 0).await;
    // A scrape spanning EOR can mix the old prefix count with cleared GR
    // gauges. Read the count strictly after settlement, before any repair.
    let name = format!(
        "bgp_rib_prefixes{{family=\"ipv4_unicast\",peer=\"{}\"}}",
        stub_addr(i)
    );
    let count = metric_value(&metrics().await, &name).unwrap_or_else(|e| fail(e));
    if count != u64::from(keep) {
        fail(format!(
            "peer {i} after GR sweep: {count} prefixes, expected {keep}"
        ));
    }
}

async fn announce(stub: &Stub, i: u32, prefixes: &[Ipv4Prefix]) {
    for msg in announce_msgs(i, prefixes) {
        send(stub, msg).await;
    }
}

async fn recover(ctx: &Arc<Ctx>, stub: &mut Stub, round: u32, i: u32) {
    let obs = &ctx.obs[i as usize];
    if !obs.established.load(Ordering::Relaxed) {
        fail(format!("peer {i} already down before recovery"));
    }
    // Suppress automatic refresh replies through the survivor sweep. Abort
    // both socket halves without Cease, joining before reusing the observer.
    obs.source_replay_blocked.store(true, Ordering::Release);
    if i != 3 {
        gone(Some(i)); // peer 3's routes may leave only at its End-of-RIB
    }
    let since = Instant::now();
    stub.reader.abort();
    stub.writer.abort();
    let _ = (&mut stub.reader).await;
    let _ = (&mut stub.writer).await;
    obs.established.store(false, Ordering::Relaxed);
    if i == 3 {
        park(round, 2);
    }

    let gr = i != 2;
    let retained = if gr { ctx.per_peer } else { 0 };
    let kept = retained + u32::from(i == V6_SOURCE);
    bases(ctx, round, since, Some(i), i, retained, i == 7).await;
    if gr {
        wait_gr(i, false, kept).await;
    }

    *stub = establish_stub(Arc::clone(ctx), i, true)
        .await
        .unwrap_or_else(|e| fail(format!("peer {i} reconnect: {e}")))
        .0;
    if gr {
        until("rejoin IPv4 and IPv6 EOR", || {
            let v = obs.live.lock().unwrap();
            v.eor && v.eor6
        })
        .await;
    }
    // Include the joiner before sending even the first source UPDATE. Peer
    // 2 has no EOR, so its exact live table alone gates replay.
    bases(ctx, round, Instant::now(), None, i, retained, i == 7).await;
    if gr {
        wait_gr(i, true, kept).await;
    }

    let keep = match (i, (round - 1) % 3) {
        (3, 1) => ctx.per_peer / 2,
        (3, 2) => 0,
        _ => ctx.per_peer,
    };
    let prefixes = own_slice(ctx, i);
    let extra = keep == 0 && std::env::var("RELOADSTALL_PLANT").as_deref() == Ok("stale");
    let since = Instant::now();
    announce(stub, i, &prefixes[..keep as usize + usize::from(extra)]).await;
    let full = keep == ctx.per_peer;
    if i == V6_SOURCE {
        if full {
            send(stub, announce6_msgs(i, &[base_prefix6(0)]).pop().unwrap()).await;
        } else {
            gone(Some(i));
            V6_LIVE.store(false, Ordering::Release);
        }
    }
    if gr {
        send(stub, withdraw_msg(&[])).await;
        send(stub, eor6()).await;
        check_sweep(i, keep).await;
    }
    bases(ctx, round, since, None, i, keep, false).await;
    gone(None);
    if !full {
        V6_LIVE.store(true, Ordering::Release);
        let since = Instant::now();
        send(stub, announce6_msgs(i, &[base_prefix6(0)]).pop().unwrap()).await;
        announce(stub, i, &prefixes[keep as usize..]).await;
        bases(ctx, round, since, None, i, ctx.per_peer, false).await;
    }
    obs.source_replay_blocked.store(false, Ordering::Release);
}

pub(super) async fn run(ctx: &Arc<Ctx>, stubs: &mut [Stub], round: u32) {
    for i in [2, 3, 7] {
        println!("live_down round={round} peer={i} wall_us={}", wall_us());
        tokio::time::timeout(STALL_WINDOW, recover(ctx, &mut stubs[i as usize], round, i))
            .await
            .unwrap_or_else(|_| fail(format!("round {round} peer {i} recovery exceeded 120s")));
        println!("live_up round={round} peer={i} wall_us={}", wall_us());
    }
}
