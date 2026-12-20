//! One short-lived dynamic source beyond the RS soak's static roster.
//! Its /32 is outside the base /24 bitmaps. A reject-all export policy keeps
//! this socket from having to drain a full table while checking retention.

use super::*;

#[derive(Clone, Copy, Debug)]
enum Phase {
    Admitted,
    Retained,
    Restarting,
    Rejoined,
    Removed,
}

fn reached(body: &str, peer: Ipv4Addr, phase: Phase) -> Result<bool, String> {
    let slots = metric_value(body, "bgp_dynamic_neighbor_slots_used")?;
    let established = optional_metric_value(
        body,
        &format!("bgp_peer_session_established{{interface=\"\",peer=\"{peer}\"}}"),
    )?;
    let routes = || {
        optional_metric_value(
            body,
            &format!("bgp_rib_prefixes{{family=\"ipv4_unicast\",peer=\"{peer}\"}}"),
        )
    };
    if matches!(phase, Phase::Removed) {
        return Ok(slots == 0 && routes()?.unwrap_or(0) == 0 && established.unwrap_or(0) == 0);
    }
    if slots != 1 || established.unwrap_or(0) != u64::from(!matches!(phase, Phase::Retained)) {
        return Ok(false);
    }
    if matches!(phase, Phase::Admitted) {
        return Ok(routes()? == Some(1));
    }
    let active = optional_metric_value(body, &format!("bgp_gr_active_peers{{peer=\"{peer}\"}}"))?;
    let stale = optional_metric_value(body, &format!("bgp_gr_stale_routes{{peer=\"{peer}\"}}"))?;
    if matches!(phase, Phase::Rejoined) {
        return Ok(active == Some(0) && stale == Some(0) && routes()? == Some(1));
    }
    // Before replay the new session's prefix gauge can be zero. The RIB's
    // stale count measures the retained route, not the new session's input.
    Ok(active == Some(1) && stale == Some(1))
}

async fn wait_for(addr: SocketAddr, peer: Ipv4Addr, phase: Phase) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let body = fetch_metrics(addr, deadline.min(Instant::now() + METRICS_DEADLINE))
            .await
            .map_err(|error| format!("{peer} waiting for {phase:?}: {error}"))?;
        if reached(&body, peer, phase)? {
            return Ok(());
        }
        let pause = Duration::from_millis(250);
        if Instant::now() + pause >= deadline {
            let label = format!("peer=\"{peer}\"");
            let samples: Vec<_> = body
                .lines()
                .filter(|line| {
                    line.starts_with("bgp_dynamic_neighbor_slots_used ")
                        || (line.contains(&label)
                            && (line.starts_with("bgp_gr_")
                                || line.starts_with("bgp_rib_prefixes{")
                                || line.starts_with("bgp_peer_session_established{")))
                })
                .collect();
            return Err(format!("{peer} never reached {phase:?}: {samples:?}"));
        }
        tokio::time::sleep(pause).await;
    }
}

async fn connect(daemon: SocketAddr, i: u32, restarting: bool) -> Result<TcpStream, String> {
    let mut open = stub_open(i, stub_asn(i), false);
    open.capabilities.push(rejoin_gr_capability(restarting));
    let open = encode_message(&Message::Open(open)).map_err(|e| e.to_string())?;
    let ka = encode_message(&Message::Keepalive).map_err(|e| e.to_string())?;
    let (stream, _, _) = establish_stream_with_retry(
        daemon,
        stub_addr(i),
        &open,
        &ka,
        Duration::from_secs(15),
        required_families(false),
    )
    .await?;
    Ok(stream)
}

async fn send(stream: &mut TcpStream, message: &Message) -> Result<(), String> {
    let encoded = encode_message(message).map_err(|e| e.to_string())?;
    stream.write_all(&encoded).await.map_err(|e| e.to_string())
}

pub(super) async fn cycle(
    daemon: SocketAddr,
    metrics: SocketAddr,
    i: u32,
    round: u32,
) -> Result<(), String> {
    let peer = stub_addr(i);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32);
    let announcements = announce_msgs(i, &[prefix]);
    let eor = withdraw_msg(&[]);
    // Bound the entire exchange, including writes, below the advertised GR
    // window. A timer expiry must not stand in for a successful replay.
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut first = connect(daemon, i, false).await?;
        send(&mut first, &announcements[0]).await?;
        send(&mut first, &eor).await?;
        wait_for(metrics, peer, Phase::Admitted).await?;
        println!("churn {round} admitted");
        drop(first);
        wait_for(metrics, peer, Phase::Retained).await?;
        println!("churn {round} retained");

        let mut second = connect(daemon, i, true).await?;
        // Check before replay: a fresh session that lost its retained route
        // could otherwise finish with the same one-route table.
        wait_for(metrics, peer, Phase::Restarting).await?;
        println!("churn {round} restarting");
        send(&mut second, &announcements[0]).await?;
        send(&mut second, &eor).await?;
        wait_for(metrics, peer, Phase::Rejoined).await?;
        println!("churn {round} rejoined");

        // 6/2 is reserved for the fleet's end-of-measurement barrier.
        let cease = Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            cease_subcode::PEER_DECONFIGURED,
            bytes::Bytes::new(),
        ));
        send(&mut second, &cease).await?;
        wait_for(metrics, peer, Phase::Removed).await?;
        println!("churn {round} removed");
        Ok(())
    })
    .await
    .map_err(|_| format!("dynamic GR cycle timed out for {peer}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_join_or_a_lost_route_cannot_pass_for_gr_recovery() {
        let peer = stub_addr(12);
        let scrape = |slots, up, routes, active, stale| {
            format!(
                "bgp_dynamic_neighbor_slots_used {slots}\n\
                 bgp_peer_session_established{{interface=\"\",peer=\"{peer}\"}} {up}\n\
                 bgp_rib_prefixes{{family=\"ipv4_unicast\",peer=\"{peer}\"}} {routes}\n\
                 bgp_gr_active_peers{{peer=\"{peer}\"}} {active}\n\
                 bgp_gr_stale_routes{{peer=\"{peer}\"}} {stale}\n"
            )
        };
        let held = scrape(1, 0, 1, 1, 1);
        let returning = scrape(1, 1, 1, 1, 1);
        let fresh = scrape(1, 1, 1, 0, 0);
        assert!(reached(&held, peer, Phase::Retained).unwrap());
        assert!(!reached(&held, peer, Phase::Restarting).unwrap());
        assert!(!reached(&held, peer, Phase::Rejoined).unwrap());
        assert!(reached(&returning, peer, Phase::Restarting).unwrap());
        assert!(reached(&scrape(1, 1, 0, 1, 1), peer, Phase::Restarting).unwrap());
        assert!(!reached(&scrape(1, 1, 1, 1, 0), peer, Phase::Restarting).unwrap());
        assert!(!reached(&scrape(1, 0, 1, 1, 0), peer, Phase::Retained).unwrap());
        assert!(!reached(&fresh, peer, Phase::Restarting).unwrap());
        assert!(!reached(&returning, peer, Phase::Rejoined).unwrap());
        assert!(!reached(&scrape(1, 1, 0, 0, 0), peer, Phase::Rejoined).unwrap());
        assert!(reached(&fresh, peer, Phase::Rejoined).unwrap());
        assert!(!reached(&scrape(1, 0, 0, 0, 0), peer, Phase::Removed).unwrap());
        assert!(reached("bgp_dynamic_neighbor_slots_used 0\n", peer, Phase::Removed).unwrap());
    }
}
