//! Decode every receiving session across ordinary insert, replacement and withdrawal.
use super::*;

const DENIED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 244);
const BASE: u32 = 896;
const EXTRA: u32 = 900;

fn bulk_prefix(row: u32) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::from(0x1400_0000 + (row << 8)),
        24,
    ))
}

async fn bulk(private: bool) -> RunOutput {
    let mut run = Run::start(private);
    for peer in [A, B, C] {
        run.peer_up(peer).await;
    }
    run.peer_up_with_policy(
        DENIED,
        PolicyChain::new(vec![Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Deny,
        }]),
    )
    .await;
    for (start, end) in [(0, BASE), (BASE, BASE + EXTRA)] {
        run.routes(
            A,
            (start..end)
                .map(|i| route(A, bulk_prefix(i), 100, vec![0xfde8_0077]))
                .collect(),
            Vec::new(),
        )
        .await;
        run.settle().await;
    }
    // A better route from B, then its withdrawal, must reach B and A with the correct source exclusion.
    let changed = bulk_prefix(BASE + 1);
    run.routes(
        B,
        vec![route(B, changed, 200, vec![0xfde8_0088])],
        Vec::new(),
    )
    .await;
    run.settle().await;
    run.routes(B, Vec::new(), vec![changed]).await;
    run.settle().await;
    run.routes(A, Vec::new(), (0..BASE + EXTRA).map(bulk_prefix).collect())
        .await;
    run.settle().await;
    run.finish().await
}

#[tokio::test]
async fn grouped_and_private_bulk_growth_match_exact_receiver_wire() {
    let grouped = bulk(false).await;
    let private = bulk(true).await;
    assert!(grouped.shared_envelopes > 0 && private.shared_envelopes == 0);
    assert_eq!(grouped.frames.len(), 4);
    for peer in [A, B, C, DENIED] {
        let observed = trace(&grouped.frames[&peer]);
        let reference = trace(&private.frames[&peer]);
        assert_eq!(
            observed, reference,
            "receiver {peer}: NLRI, exact attributes, event order or EoR"
        );
        assert!(observed.state.is_empty(), "all routes were withdrawn");
        let updates = observed
            .events
            .iter()
            .filter(|((af, _), _)| *af == (1, 1))
            .count();
        assert_eq!(
            updates,
            match peer {
                DENIED => 0,
                A => 1,
                _ => (BASE + EXTRA) as usize,
            }
        );
        assert!(observed.eors.contains_key(&(1, 1)));
        if peer == C {
            let row = BASE + 1;
            let key = (
                (1, 1),
                vec![
                    24,
                    20,
                    u8::try_from(row >> 8).unwrap(),
                    u8::try_from(row & 255).unwrap(),
                ],
            );
            let events = &observed.events[&key];
            assert_eq!(events.len(), 4);
            assert_eq!(events[0], events[2]);
            assert_ne!(events[0], events[1]);
            assert!(events[3].1.is_none());
        }
    }
}
