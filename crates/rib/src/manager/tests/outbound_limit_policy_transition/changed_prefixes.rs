//! A batched reload that permits a new prefix, or denies the admitted one.
//! As in the parent module, each check asserts the correct result.

use super::*;

const P1: u8 = 1;
const P2: u8 = 2;
const P3: u8 = 3;

/// The old policy denies P2 and the new one permits it.
async fn added(path: Path, limit: Limit) -> Lab {
    println!("== added prefix, {path:?}, limit {limit:?}");
    let deny = deny_prefixes_chain(&[prefix(P2)]);
    let mut lab = Lab::new(limit, path.per_client_best(), &deny);
    lab.announce("initial", &[(P1, 100), (P2, 100)]);
    lab.report("initial");
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.holds(index),
            BTreeSet::from([prefix(P1)]),
            "FIXTURE: only P1 is permitted"
        );
    }
    lab.reload(path, &deny_prefixes_chain(&[])).await;
    lab.report("reload");
    lab.ticks("ticks");
    lab.report("ticks");
    assert_eq!(
        lab.holds(SIBLING),
        BTreeSet::from([prefix(P1), prefix(P2)]),
        "FIXTURE: the sibling holds both"
    );
    lab
}

async fn never_sends_the_new_prefix(path: Path, limit: Limit) {
    let lab = added(path, limit).await;
    let mut expected = BTreeSet::from([prefix(P1)]);
    if limit == Limit::None {
        expected.insert(prefix(P2));
    }
    assert_eq!(
        lab.announced[LIMITED], expected,
        "RESULT: prefixes announced to the limited member"
    );
}

async fn state_matches(path: Path, limit: Limit) {
    let mut lab = added(path, limit).await;
    let held = lab.holds(LIMITED);
    let (usage, cap, _) = lab.row(LIMITED);
    assert_eq!(
        (
            lab.listed(LIMITED),
            usage,
            cap.is_none_or(|cap| held.len() <= cap as usize)
        ),
        (held.clone(), held.len() as u64, true),
        "RESULT: (listed, usage, within limit) does not match the held routes"
    );
}

async fn withdraws_what_was_sent(path: Path, limit: Limit) {
    let mut lab = added(path, limit).await;
    let gone = prefix(P2);
    let sent = lab.announced[LIMITED].contains(&gone);
    lab.withdraw("withdraw", gone);
    lab.ticks("after withdraw");
    lab.report("after withdraw");
    let received = lab.withdrawn[LIMITED].contains(&gone);
    println!("[verdict] P2 was sent={sent} withdrawal received={received}");
    assert!(
        lab.withdrawn[SIBLING].contains(&gone),
        "FIXTURE: the sibling was sent the withdrawal"
    );
    assert_eq!(sent, received, "RESULT: a sent prefix must be withdrawn");
    assert_eq!(
        lab.holds(LIMITED),
        BTreeSet::from([prefix(P1)]),
        "RESULT: the limited member holds exactly P1"
    );
}

/// The state around P3, once the new policy denied the admitted P1.
struct Removed {
    lab: Lab,
    /// Usage and held prefixes after the reload and its ticks.
    before: (u64, usize),
    /// Whether P3 arrived with its own announcement.
    at_once: bool,
}

async fn removed(path: Path, limit: Limit) -> Removed {
    println!("== removed prefix, {path:?}, limit {limit:?}");
    let permit = deny_prefixes_chain(&[]);
    let mut lab = Lab::new(limit, path.per_client_best(), &permit);
    lab.announce("initial", &[(P1, 100)]);
    lab.report("initial");
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.holds(index),
            BTreeSet::from([prefix(P1)]),
            "FIXTURE: both members hold P1"
        );
    }
    lab.reload(path, &deny_prefixes_chain(&[prefix(P1)])).await;
    lab.report("reload");
    for index in [LIMITED, SIBLING] {
        assert!(
            lab.holds(index).is_empty() && lab.withdrawn[index].contains(&prefix(P1)),
            "FIXTURE: the reload withdrew P1"
        );
    }
    lab.ticks("ticks before P3");
    lab.report("ticks before P3");
    let before = (lab.row(LIMITED).0, lab.holds(LIMITED).len());
    lab.announce("P3", &[(P3, 100)]);
    lab.report("P3");
    let at_once = lab.held[LIMITED].contains_key(&prefix(P3));
    lab.ticks("ticks after P3");
    lab.report("ticks after P3");
    println!(
        "[verdict] (usage, held) before P3={before:?}, P3 at once={at_once}, P3 after ticks={}",
        lab.held[LIMITED].contains_key(&prefix(P3))
    );
    assert_eq!(
        lab.holds(SIBLING),
        BTreeSet::from([prefix(P3)]),
        "FIXTURE: the sibling holds P3"
    );
    Removed {
        lab,
        before,
        at_once,
    }
}

async fn sends_the_next_prefix(path: Path, limit: Limit) {
    let Removed { lab, at_once, .. } = removed(path, limit).await;
    assert_eq!(
        (lab.holds(LIMITED), at_once),
        (BTreeSet::from([prefix(P3)]), true),
        "RESULT: (held after the ticks, P3 arrived at once)"
    );
}

async fn slot_count_matches(path: Path, limit: Limit) {
    let Removed {
        mut lab, before, ..
    } = removed(path, limit).await;
    let peer = lab.peers[LIMITED];
    let after = (lab.row(LIMITED).0, lab.holds(LIMITED).len());
    let listed = lab.listed(LIMITED);
    let held = lab.holds(LIMITED);
    // Report only: what else might free the slot.
    lab.withdraw("report: P1 withdrawn at its source", prefix(P1));
    lab.ticks("report: P1 withdrawn at its source");
    lab.report("report: P1 withdrawn at its source");
    lab.manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    lab.read("report: ROUTE-REFRESH");
    lab.ticks("report: ROUTE-REFRESH");
    lab.report("report: ROUTE-REFRESH");
    let (reply, mut response) = oneshot::channel();
    lab.manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    println!("[report: operator refresh] reply {:?}", response.try_recv());
    lab.read("report: operator refresh");
    lab.ticks("report: operator refresh");
    lab.report("report: operator refresh");
    assert_eq!(
        (before, after, listed),
        ((0, 0), (1, 1), held),
        "RESULT: (usage, held) before P3, (usage, held) after its ticks, listed"
    );
}

macro_rules! cases {
    ($($name:ident: $path:ident, $limit:ident;)*) => {$(
        mod $name {
            use super::{Limit, Path};

            #[tokio::test]
            async fn added_never_sends_the_new_prefix() {
                super::never_sends_the_new_prefix(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn added_state_matches() {
                super::state_matches(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn added_withdraws_what_was_sent() {
                super::withdraws_what_was_sent(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn removed_sends_the_next_prefix() {
                super::sends_the_next_prefix(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn removed_slot_count_matches() {
                super::slot_count_matches(Path::$path, Limit::$limit).await;
            }
        }
    )*};
}

cases! {
    n1_batched: Batched, AtStartup;
    n1_batched_per_client_best: BatchedPerClientBest, AtStartup;
    n1_report_paged_reload: PagedReload, AtStartup;
    control_batched_no_limit: Batched, None;
    control_batched_per_client_best_no_limit: BatchedPerClientBest, None;
    control_paged_reload_no_limit: PagedReload, None;
    control_ordinary_limit: Ordinary, AtStartup;
    control_ordinary_per_client_best_limit: OrdinaryPerClientBest, AtStartup;
}
