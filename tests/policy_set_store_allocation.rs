//! Real-config allocation receipt for eager `.rpol` set sharing.
//!
//! Run in release mode; the diagnostic allocator is deliberately separate
//! from the shipped jemalloc build. Its elapsed times are diagnostic evidence
//! for this implementation gate, not a shipped-allocator performance claim:
//!
//! ```console
//! cargo test -p rustbgpd --no-default-features --features bench-internals \
//!   --release --test policy_set_store_allocation -- --ignored --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use rustbgpd::config::{Config, ResolvedNeighbor};
use rustbgpd_policy::sets::PrefixSet;

const SET_ENTRIES: usize = 10_000;
const PEER_SHAPES: [usize; 4] = [1, 10, 100, 1_000];
const DEFAULT_RUNS: usize = 5;

// Counting is per thread, not per process. Resolution runs entirely on the
// measuring thread, but the two ignored receipts run concurrently under
// `cargo test -- --ignored`; with process-wide counters each `begin()` reset
// the other's window and each window counted both threads' allocations. Frees
// of memory allocated on another thread are charged to the freeing thread, so
// live bytes are signed.
thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
    static CALLS: Cell<usize> = const { Cell::new(0) };
    static REQUESTED: Cell<usize> = const { Cell::new(0) };
}

struct TrackingAllocator {
    inner: System,
}

#[expect(
    clippy::cast_possible_wrap,
    reason = "a single allocation never exceeds isize::MAX bytes"
)]
fn signed(size: usize) -> isize {
    size as isize
}

fn window_bytes(now: isize, baseline: isize, what: &str) -> usize {
    now.checked_sub(baseline)
        .and_then(|delta| usize::try_from(delta).ok())
        .unwrap_or_else(|| {
            panic!(
                "{what} bytes {now} fell below the window baseline {baseline}: \
                 the window freed memory allocated before it on this thread"
            )
        })
}

impl TrackingAllocator {
    const fn new() -> Self {
        Self { inner: System }
    }

    // `try_with` (not `with`): the allocator is reachable from TLS
    // destructors on exiting threads, where key access would panic.
    fn add_live(&self, delta: isize) {
        let _ = LIVE.try_with(|live| {
            let current = live.get().wrapping_add(delta);
            live.set(current);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(current)));
        });
    }

    fn count(&self, bytes: usize) {
        if ENABLED.try_with(Cell::get).unwrap_or(false) {
            let _ = CALLS.try_with(|calls| calls.set(calls.get() + 1));
            let _ = REQUESTED.try_with(|requested| requested.set(requested.get() + bytes));
        }
    }

    fn begin(&self) -> isize {
        CALLS.set(0);
        REQUESTED.set(0);
        let baseline = LIVE.get();
        PEAK.set(baseline);
        ENABLED.set(true);
        baseline
    }

    fn end(&self, baseline: isize) -> AllocationReceipt {
        ENABLED.set(false);
        AllocationReceipt {
            baseline_live_bytes: baseline,
            calls: CALLS.get(),
            requested_bytes: REQUESTED.get(),
            peak_live_delta_bytes: window_bytes(PEAK.get(), baseline, "peak live"),
            live_delta_bytes: window_bytes(LIVE.get(), baseline, "live"),
        }
    }
}

// SAFETY: every operation forwards the original pointer/layout contract to the
// same `System` allocator. The wrapper adds only allocation-free thread-local
// bookkeeping after successful operations.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is forwarded unchanged to the wrapped allocator.
        let pointer = unsafe { self.inner.alloc(layout) };
        if !pointer.is_null() {
            self.add_live(signed(layout.size()));
            self.count(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is forwarded unchanged to the wrapped allocator.
        let pointer = unsafe { self.inner.alloc_zeroed(layout) };
        if !pointer.is_null() {
            self.add_live(signed(layout.size()));
            self.count(layout.size());
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the original pointer/layout and requested size are forwarded
        // unchanged to the allocator that created the allocation.
        let resized = unsafe { self.inner.realloc(pointer, layout, new_size) };
        if !resized.is_null() {
            self.add_live(signed(new_size) - signed(layout.size()));
            self.count(new_size);
        }
        resized
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the pointer/layout pair is forwarded unchanged to the
        // allocator that created it.
        unsafe { self.inner.dealloc(pointer, layout) };
        self.add_live(-signed(layout.size()));
    }
}

#[global_allocator]
static TRACKING_ALLOCATOR: TrackingAllocator = TrackingAllocator::new();

#[derive(Clone, Copy)]
struct AllocationReceipt {
    /// Net bytes the measuring thread held when the window opened.
    baseline_live_bytes: isize,
    calls: usize,
    requested_bytes: usize,
    peak_live_delta_bytes: usize,
    live_delta_bytes: usize,
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
}

fn tier_security() -> &'static str {
    r#"
[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-policy-set-store.sock"
principal = "local-admin"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
local-admin = "operator"
"#
}

fn prefix_members(first_octet: u8, count: usize) -> String {
    let mut members = String::new();
    for index in 0..count {
        if index != 0 {
            members.push_str(", ");
        }
        write!(
            members,
            "{first_octet}.{}.{}.0/24",
            (index / 256) % 256,
            index % 256
        )
        .unwrap();
    }
    members
}

fn shared_fixture(peers: usize) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("policies")).expect("policy directory");
    let rpol = format!(
        "prefix-set shared {{ {} }}\n\
         policy shared-import {{ term allow {{ if route.prefix in shared {{ accept }} }} }}\n",
        prefix_members(10, SET_ENTRIES)
    );
    std::fs::write(dir.path().join("policies/shared.rpol"), rpol).expect("shared rpol");

    let mut config = format!(
        r#"
[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = 1179

[global.telemetry]
log_format = "json"

{}

[policy]
rpol_files = ["policies/shared.rpol"]
"#,
        tier_security()
    );
    for peer in 0..peers {
        writeln!(
            config,
            r#"
[[neighbors]]
address = "10.0.{}.{}"
remote_asn = {}
import_policy_chain = ["shared-import"]"#,
            peer / 250,
            peer % 250 + 1,
            64_512 + peer
        )
        .unwrap();
    }
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).expect("config");
    let config =
        Config::load_with_diagnostics(path.to_str().unwrap()).expect("shared fixture loads");
    Fixture { _dir: dir, config }
}

fn unique_fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("policies")).expect("policy directory");
    let rpol = format!(
        "prefix-set first {{ {} }}\n\
         prefix-set second {{ {} }}\n\
         policy first-import {{ term allow {{ if route.prefix in first {{ accept }} }} }}\n\
         policy second-import {{ term allow {{ if route.prefix in second {{ accept }} }} }}\n",
        prefix_members(10, 32),
        prefix_members(11, 32),
    );
    std::fs::write(dir.path().join("policies/unique.rpol"), rpol).expect("unique rpol");
    let config = format!(
        r#"
[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = 1179

[global.telemetry]
log_format = "json"

{}

[policy]
rpol_files = ["policies/unique.rpol"]

[[neighbors]]
address = "10.0.0.1"
remote_asn = 64512
import_policy_chain = ["first-import"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 64513
import_policy_chain = ["second-import"]
"#,
        tier_security()
    );
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).expect("config");
    let config =
        Config::load_with_diagnostics(path.to_str().unwrap()).expect("unique fixture loads");
    Fixture { _dir: dir, config }
}

fn unique_large_fixture(peers: usize) -> (Fixture, usize) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("policies")).expect("policy directory");

    let mut rpol_files = String::new();
    let mut fixture_bytes = 0;
    for peer in 0..peers {
        if peer != 0 {
            rpol_files.push_str(", ");
        }
        write!(rpol_files, "\"policies/member{peer}.rpol\"").unwrap();

        let mut members = String::new();
        for index in 0..SET_ENTRIES {
            if index != 0 {
                members.push_str(", ");
            }
            write!(members, "2001:db8:{peer:x}:{index:x}::/64").unwrap();
        }
        let rpol = format!(
            "prefix-set member{peer} {{ {members} }}\n\
             policy member{peer}-import {{ term allow {{ if route.prefix in member{peer} {{ accept }} }} }}\n"
        );
        fixture_bytes += rpol.len();
        std::fs::write(dir.path().join(format!("policies/member{peer}.rpol")), rpol)
            .expect("unique large rpol");
    }

    let mut config = format!(
        r#"
[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = 1179

[global.telemetry]
log_format = "json"

{}

[policy]
rpol_files = [{rpol_files}]
"#,
        tier_security()
    );
    for peer in 0..peers {
        writeln!(
            config,
            r#"
[[neighbors]]
address = "10.1.{}.{}"
remote_asn = {}
import_policy_chain = ["member{}-import"]"#,
            peer / 250,
            peer % 250 + 1,
            64_512 + peer,
            peer
        )
        .unwrap();
    }
    fixture_bytes += config.len();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).expect("config");
    let config =
        Config::load_with_diagnostics(path.to_str().unwrap()).expect("unique fixture loads");
    (Fixture { _dir: dir, config }, fixture_bytes)
}

const NEIGHBOR_SET_ENTRIES: usize = 1_000;

/// `peers` neighbors whose import and export policy both name one large set.
fn neighbor_set_fixture(peers: usize) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let members: Vec<_> = (0..NEIGHBOR_SET_ENTRIES)
        .map(|index| format!("\"10.0.{}.{}\"", index / 250, index % 250 + 1))
        .collect();
    let mut config = format!(
        r#"
[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = 1179

[global.telemetry]
log_format = "json"

{}

[policy.neighbor_sets.clients]
addresses = [{}]

[policy.definitions.clients-only]
default_action = "deny"
[[policy.definitions.clients-only.statements]]
action = "permit"
match_neighbor_set = "clients"
"#,
        tier_security(),
        members.join(", ")
    );
    for peer in 0..peers {
        writeln!(
            config,
            r#"
[[neighbors]]
address = "10.0.{}.{}"
remote_asn = {}
import_policy_chain = ["clients-only"]
export_policy_chain = ["clients-only"]"#,
            peer / 250,
            peer % 250 + 1,
            64_512 + peer
        )
        .unwrap();
    }
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).expect("config");
    let config =
        Config::load_with_diagnostics(path.to_str().unwrap()).expect("neighbor set fixture loads");
    Fixture { _dir: dir, config }
}

fn named_prefix_set<'a>(neighbor: &'a ResolvedNeighbor, name: &str) -> &'a Arc<PrefixSet> {
    let chain = neighbor.import_policy.as_ref().expect("import chain");
    let compiled = chain.policies[0].rpol.as_ref().expect("rpol member");
    let index = compiled
        .prefix_set_names
        .iter()
        .position(|candidate| candidate.as_deref() == Some(name))
        .expect("named prefix set");
    &compiled.prefix_sets[index]
}

fn canonical_prefix_set_count(resolved: &[ResolvedNeighbor], name: &str) -> usize {
    resolved
        .iter()
        .map(|neighbor| Arc::as_ptr(named_prefix_set(neighbor, name)))
        .collect::<std::collections::HashSet<_>>()
        .len()
}

fn measure_resolution(fixture: &Fixture) -> (AllocationReceipt, Vec<ResolvedNeighbor>) {
    let baseline = TRACKING_ALLOCATOR.begin();
    let resolved = fixture
        .config
        .resolved_neighbors()
        .expect("real neighbor batch resolves");
    let receipt = TRACKING_ALLOCATOR.end(baseline);
    (receipt, resolved)
}

/// A neighbor adds only its own small chains, not another copy of a neighbor
/// set that all of them name. One copy of the addresses alone is 17,000 bytes.
#[test]
fn neighbor_set_bytes_do_not_scale_per_peer() {
    let live = |peers: usize| {
        let fixture = neighbor_set_fixture(peers);
        let baseline = TRACKING_ALLOCATOR.begin();
        let resolved = fixture.config.resolved_neighbors().expect("resolves");
        for neighbor in &resolved {
            for chain in [&neighbor.import_policy, &neighbor.export_policy] {
                let _ = chain.as_ref().expect("both chains").compiled();
            }
        }
        let bytes = TRACKING_ALLOCATOR.end(baseline).live_delta_bytes;
        println!("neighbor_set peers={peers} live_bytes={bytes}");
        bytes
    };
    let (one, many) = (live(1), live(32));
    assert!(one > NEIGHBOR_SET_ENTRIES * size_of::<std::net::IpAddr>());
    let per_peer = (many - one) / 31;
    assert!(per_peer < 8_000, "each neighbor adds {per_peer} bytes");
}

/// Fixed-operation gate for the retained resolved-neighbor batch. With one
/// shared 10,000-entry set, 65 peers may add neighbor shells and chain
/// handles (small per-peer allocations) but must not rebuild any indexed
/// set: the compiled unit interns its sets once at config load, so
/// resolution never allocates a set index at all. Rebuilding even one
/// 10,000-entry index costs at least `SET_ENTRIES` allocations (one
/// bucket vector per member), so the bound discriminates set rebuilds
/// from per-peer shell growth.
///
/// Red proof: routing `.rpol` set-table construction back through the
/// existing 32-neighbor chunk stores creates additional 10,000-entry indexes
/// at peers 33 and 65 and makes this bound red; so does dropping the
/// shared-tables `Arc` reuse for any single peer.
#[test]
fn shared_set_batch_allocations_do_not_scale_per_peer() {
    let one = shared_fixture(1);
    let many = shared_fixture(65);

    let (one_resolve, _) = measure_resolution(&one);
    let (many_resolve, resolved) = measure_resolution(&many);
    assert!(
        many_resolve.calls < one_resolve.calls + SET_ENTRIES / 2,
        "65-peer resolution rebuilt a shared set index: one={} many={}",
        one_resolve.calls,
        many_resolve.calls
    );
    assert_eq!(
        canonical_prefix_set_count(&resolved, "shared"),
        1,
        "all peers must share one canonical copy of the set data"
    );
    assert!(Arc::ptr_eq(
        named_prefix_set(&resolved[0], "shared"),
        named_prefix_set(&resolved[1], "shared"),
    ));
}

/// This receipt is a fixed real config-resolution shape, not a
/// daemon/RSS or shipped-allocator benchmark; it is ignored because it
/// prints a multi-shape CSV for manual reading rather than asserting a
/// single bound.
#[test]
#[ignore = "manual eager policy-set allocation receipt"]
fn shared_large_set_receipt() {
    let runs = std::env::var("POLICY_SET_STORE_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_RUNS);
    let expect_shared = std::env::var_os("POLICY_SET_STORE_ALLOW_UNSHARED").is_none();

    println!(
        "operation,peers,run,elapsed_us,allocation_calls,requested_bytes,live_delta_bytes,shared"
    );
    for peers in PEER_SHAPES {
        let fixture = shared_fixture(peers);
        for run in 1..=runs {
            let started = Instant::now();
            let (allocations, resolved) = measure_resolution(&fixture);
            let elapsed_us = started.elapsed().as_micros();

            assert_eq!(resolved.len(), peers);
            let shared = peers < 2
                || Arc::ptr_eq(
                    named_prefix_set(&resolved[0], "shared"),
                    named_prefix_set(&resolved[1], "shared"),
                );
            if expect_shared {
                assert!(shared, "resolved neighbors must share the common set");
            }
            let expected_copies = if expect_shared { 1 } else { peers };
            assert_eq!(
                canonical_prefix_set_count(&resolved, "shared"),
                expected_copies,
                "the roster must share one canonical copy of the common set"
            );
            println!(
                "resolve,{peers},{run},{elapsed_us},{},{},{},{shared}",
                allocations.calls, allocations.requested_bytes, allocations.live_delta_bytes
            );
            std::hint::black_box(&resolved);
        }
    }

    let unique = unique_fixture()
        .config
        .resolved_neighbors()
        .expect("unique control resolves");
    assert!(
        !Arc::ptr_eq(
            named_prefix_set(&unique[0], "first"),
            named_prefix_set(&unique[1], "second"),
        ),
        "content-distinct sets must never alias"
    );
}

/// Reviewer gate for the opposite fleet shape: every peer references a
/// distinct 10,000-entry set from its own `.rpol` file. Fixture construction
/// and config loading precede the allocator window; `baseline_live_bytes` and
/// source `fixture_bytes` disclose that retained setup cost.
#[test]
#[ignore = "manual unique policy-set peak-memory receipt"]
fn unique_large_set_peak_receipt() {
    println!(
        "peers,fixture_bytes,baseline_live_bytes,elapsed_us,allocation_calls,requested_bytes,peak_live_delta_bytes,live_delta_bytes"
    );
    for peers in [1, 10, 31, 32, 33, 95, 96, 97, 100] {
        let (fixture, fixture_bytes) = unique_large_fixture(peers);
        let started = Instant::now();
        let (allocations, resolved) = measure_resolution(&fixture);
        let elapsed_us = started.elapsed().as_micros();
        assert_eq!(resolved.len(), peers);
        if peers > 1 {
            assert!(!Arc::ptr_eq(
                named_prefix_set(&resolved[0], "member0"),
                named_prefix_set(&resolved[1], "member1"),
            ));
        }
        println!(
            "{peers},{fixture_bytes},{},{elapsed_us},{},{},{},{}",
            allocations.baseline_live_bytes,
            allocations.calls,
            allocations.requested_bytes,
            allocations.peak_live_delta_bytes,
            allocations.live_delta_bytes
        );
        std::hint::black_box(resolved);
    }
}

/// The ignored receipts run concurrently under `-- --ignored`. Force two
/// overlapping windows: both open before either resolves and both close after
/// both resolved. Each window must report exactly what a solo window reports.
#[test]
fn concurrent_windows_count_only_their_own_thread() {
    use std::sync::Barrier;

    fn window(
        fixture: Arc<Fixture>,
        barrier: Option<Arc<Barrier>>,
    ) -> std::thread::JoinHandle<(usize, usize, usize, usize)> {
        std::thread::spawn(move || {
            let wait = || {
                if let Some(barrier) = &barrier {
                    barrier.wait();
                }
            };
            wait();
            let baseline = TRACKING_ALLOCATOR.begin();
            wait();
            let resolved = fixture.config.resolved_neighbors().expect("resolves");
            wait();
            let receipt = TRACKING_ALLOCATOR.end(baseline);
            drop(resolved);
            (
                receipt.calls,
                receipt.requested_bytes,
                receipt.peak_live_delta_bytes,
                receipt.live_delta_bytes,
            )
        })
    }

    let fixture = Arc::new(shared_fixture(4));
    let solo = window(Arc::clone(&fixture), None).join().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let first = window(Arc::clone(&fixture), Some(Arc::clone(&barrier)));
    let second = window(Arc::clone(&fixture), Some(barrier));
    let (first, second) = (first.join().unwrap(), second.join().unwrap());
    assert!(solo.0 > 0, "the window must observe resolution allocations");
    assert_eq!(first, solo, "first concurrent window differs from solo");
    assert_eq!(second, solo, "second concurrent window differs from solo");
}
