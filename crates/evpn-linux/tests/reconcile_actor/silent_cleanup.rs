//! Rows of an earlier run are left on a device that doesn't answer and on one
//! that does. The silent one must not hold up the cleanup of the other.

use super::*;

const WAIT: Duration = Duration::from_secs(30);
const PERIOD: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leftover {
    Flood,
    SingleDst,
    /// Behind a nexthop group; removed by the drift check.
    Nhg,
}
use Leftover::{Flood, Nhg, SingleDst};

const SILENT: u32 = 100;
const HEALTHY: u32 = 200;

fn load(h: &Harness, on: u32, kinds: &[Leftover]) {
    for kind in kinds {
        match kind {
            Flood => h.handle.pre_load_flood_row(vni(on), ipa("10.0.0.9"), true),
            SingleDst => h
                .handle
                .pre_load_fdb(vni(on), extern_learn_row(mac(7), "10.0.0.9")),
            Nhg => h.handle.pre_load_fdb(
                vni(on),
                KernelFdbEntry {
                    dst: None,
                    nh_id: Some(0x4000_0BAE),
                    ..extern_learn_row(mac(8), "10.0.0.9")
                },
            ),
        }
    }
}

fn left(h: &Harness, on: u32, kinds: &[Leftover]) -> Vec<Leftover> {
    let mut left = kinds.to_vec();
    left.retain(|kind| match kind {
        Flood => !h.handle.kernel_flood_dsts(vni(on)).is_empty(),
        SingleDst => h.handle.kernel_has_fdb(vni(on), mac(7)),
        Nhg => h.handle.kernel_has_fdb(vni(on), mac(8)),
    });
    left
}

/// Start with `kinds` left on both devices. `lost` means that the device
/// answers the checks but not the writes.
fn spawn(kinds: &[Leftover], lost: bool) -> Harness {
    let h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        periodic_dump: PERIOD,
        ..ReconcileActorConfig::for_tests()
    });
    for on in [SILENT, HEALTHY] {
        h.handle.set_probe(vni(on), InstanceProbe::Ready);
        load(&h, on, kinds);
    }
    h.handle.set_silent_removals(Some((vni(SILENT), lost)));
    h.intent_tx
        .send(intent(1, two_vni_instances(), RemoteMacTable::new()))
        .unwrap();
    h
}

/// How many waits were over when the healthy device had no leftover anymore.
/// `None`: ten rounds weren't enough.
async fn waits_until_clean(h: &Harness, kinds: &[Leftover]) -> Option<usize> {
    for _ in 0..6_000 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if left(h, HEALTHY, kinds).is_empty() {
            let waits = h.handle.silent_waits();
            return Some(waits.iter().filter(|at| at.elapsed() >= WAIT).count());
        }
    }
    None
}

#[tokio::test(start_paused = true)]
async fn each_cleanup_passes_a_silent_device_after_one_wait() {
    let mut waits = Vec::new();
    for lost in [false, true] {
        for kinds in [&[Flood][..], &[SingleDst], &[Nhg], &[Flood, SingleDst, Nhg]] {
            let h = spawn(kinds, lost);
            waits.push((kinds, lost, waits_until_clean(&h, kinds).await));
            h.shutdown().await;
        }
    }
    let all_after_one = waits.iter().all(|(.., waits)| *waits == Some(1));
    assert!(all_after_one, "{waits:?}");
}

/// All leftovers of a silent device together cost each round one wait, and
/// rows of another program stay.
#[tokio::test(start_paused = true)]
async fn one_round_waits_once_for_all_leftovers_of_a_silent_device() {
    for kinds in [&[Flood, SingleDst][..], &[Flood, SingleDst, Nhg]] {
        let h = spawn(kinds, false);
        let mut foreign = extern_learn_row(mac(9), "10.0.0.8");
        foreign.flags.extern_learn = false;
        for on in [SILENT, HEALTHY] {
            h.handle.pre_load_fdb(vni(on), foreign.clone());
        }
        tokio::time::sleep(PERIOD * 10).await;

        let waits = h.handle.silent_waits();
        assert!(waits.len() >= 8, "{kinds:?}: {} waits", waits.len());
        for pair in waits.windows(2) {
            let between = pair[1] - pair[0];
            assert!(between >= PERIOD, "{kinds:?}: next wait after {between:?}");
        }
        assert_eq!(left(&h, SILENT, kinds), kinds);

        h.handle.set_silent_removals(None);
        tokio::time::sleep(WAIT + PERIOD * 2).await;
        assert_eq!(left(&h, SILENT, kinds), []);
        for on in [SILENT, HEALTHY] {
            assert!(h.handle.kernel_has_fdb(vni(on), mac(9)), "{on}");
        }
        h.shutdown().await;
    }
}
