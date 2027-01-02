//! Interface-only neighbors in a transaction that runs as one generation.
use super::*;
use crate::peer_manager::generation::{GenerationTransaction, ReloadGenerationOutcome};

/// `swp1` takes its policy from `out`, `swp2` has its own hold time, and the
/// edit adds `swp3`.
fn ports(edited: bool) -> Config {
    let (action, hold) = if edited { ("deny", 45) } else { ("permit", 90) };
    let mut body = format!("[policy.definitions.out]\ndefault_action = \"{action}\"\n");
    body += &port_stanza("swp1", "export_policy_chain = [\"out\"]\n");
    body += &port_stanza("swp2", &format!("hold_time = {hold}\n"));
    if edited {
        body += &port_stanza("swp3", "");
    }
    config_with(&body)
}

/// Run the generation for `candidate`, whose config file is published at once.
pub(super) async fn transact(h: &mut Harness, candidate: Config, undo: bool) {
    let (transaction, publication) = GenerationTransaction::new(undo);
    let apply = h.mgr.apply_transaction_generation(candidate, transaction);
    let coordinator = async {
        publication.ready.await.unwrap();
        publication.published.send(Ok(())).unwrap();
    };
    let (outcome, ()) = tokio::join!(Box::pin(apply), coordinator);
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    h.reconcile().await;
}

/// The port whose policy moves keeps its session, the one whose hold time
/// changes gets a new one, and the undo does the same the other way.
#[tokio::test]
async fn a_combined_edit_of_interface_only_neighbors_can_be_undone() {
    let links = [("swp1", 7, true), ("swp2", 8, true), ("swp3", 9, true)];
    let mut h = harness(&[], &links);
    h.reload(ports(false)).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let kept = swp1_key(2);
    let replaced = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let (first, mut last) = (h.session(&kept), h.session(&replaced));
    for edited in [true, false] {
        transact(&mut h, ports(edited), !edited).await;
        let wanted = ports(edited);
        assert_eq!(h.session(&kept), first, "edited: {edited}");
        let running = &h.mgr.peers[&kept];
        let external = running.rfc8212_external;
        let neighbor = wanted.neighbor_record(&kept).unwrap();
        let policies = wanted.effective_policy_for_neighbor(&neighbor, external);
        assert_eq!(running.export_policy, policies.unwrap().export);
        assert_ne!(h.session(&replaced), last, "edited: {edited}");
        last = h.session(&replaced);
        let hold = h.mgr.peers[&replaced].transport_config.peer.hold_time;
        assert_eq!(hold, if edited { 45 } else { 90 });
        assert_eq!(h.mgr.current_config, wanted);
    }
}
