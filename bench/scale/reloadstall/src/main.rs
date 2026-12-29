//! LAN-333 reload-stall harness: N real BGP stub clients dial into a
//! running rustbgpd route server over loopback TCP, announce a full
//! table, run steady churn, then drive changed-policy SIGHUP reloads
//! and measure UPDATE-delivery gaps at every receiving client.
//!
//! Shape pinned in docs/perf/reload-stall-2026-07.md.
//!
//! Usage:
//!   reloadstall <n_peers> <total_prefixes> <daemon_port> <daemon_pid> \
//!       <policy_live> <policy_a> <policy_b> <reloads> <control_secs> \
//!       [changed_peers] [reload_cmd] [--flapstorm K [--flap-rounds N] [--rejoin-coverage-only]]
//!       [--convergence-only]
//!
//! Stubs bind distinct 127.1.x.y source addresses (matching the
//! generated [[neighbors]] blocks) and connect to 127.0.0.1:<port>.
//! The last CHURNERS stubs each flap a dedicated 16-prefix block every
//! CHURN_MS milliseconds throughout. On ROUTE_REFRESH a stub re-sends
//! its base slice (plus its churn block if currently announced).
//!
//! IXP-matrix extensions (LAN-334) — the 9/10-positional-arg SIGHUP
//! invocation above is a frozen contract and behaves identically:
//! - `reload_cmd` (11th positional): each reload runs `sh -c <reload_cmd>`
//!   (e.g. `docker exec <c> birdc configure`) instead of SIGHUP-ing
//!   <daemon_pid>; a nonzero exit fails the run like a failed SIGHUP.
//! - `daemon_pid` 0: skip in-harness RSS sampling (an outer sampler owns
//!   it; RSS columns report 0). Requires `reload_cmd` or `--flapstorm`.
//! - `RELOADSTALL_OVERLAP_FILE` (env, reload or flapstorm mode): a
//!   generator-emitted `member<TAB>global prefix index` allocation of overlap
//!   second announcers (LAN-892). Listed stubs additionally announce those
//!   base prefixes; completion targets exclude each observer's own announced
//!   set (slice + extras), which both update-group modes are guaranteed to
//!   deliver. With `--flapstorm` the extras are failover alternates
//!   (`gen-failover-overlap.py`): they carry the stub's ASN twice so the
//!   owning member's path stays best, must be announced by survivors, and
//!   the withdraw phase counts each flapped prefix on the alternate's
//!   announcement (or on a withdrawal at the alternate itself and for
//!   prefixes with no alternate). Each round also prints a
//!   `flapstorm_failover_csv` row: daemon CPU-seconds from `/proc/<pid>/stat`
//!   between the close and the harness's detection of the last survivor's
//!   completion (100 ms poll), the window's wall length, the daemon's
//!   churn-only CPU rate sampled over 2 s just before the close, and, with
//!   `RELOADSTALL_FAILOVER_METRICS_ADDR`, the `distribute_flush` actor-work
//!   sum/count between a metrics scrape just before the CPU read at the
//!   close and one just after the CPU read at completion (the
//!   `scrape_bracketed_flush_*` columns: the CPU window plus both scrapes). Before the first close the run fails
//!   unless every alternate covers the flapped cohort, no alternate is a
//!   churner, each alternate currently holds its owner's path (it lost the
//!   initial tie-break).
//! - `RELOADSTALL_RECEIVED_VIEW_FILE` (env, reload mode with
//!   RELOADSTALL_EVIDENCE_DIR): before the final evidence boundary, dump
//!   each observer's final-generation received view (base prefixes seen
//!   with the marker, BEFORE own-announcement exclusion) so the verifier
//!   can compute the per-client-best vs grouped received-view delta.
//! - `RELOADSTALL_STAGE_CMD` (env, SIGHUP reload mode only): after copying
//!   the selected A/B marker file but before RSS sampling and the trigger
//!   timestamp, run one `sh -c` staging command. The selected generation is
//!   exported as `RELOADSTALL_STAGE_GENERATION=a|b`. A nonzero exit fails
//!   before SIGHUP, so native trigger timing remains unchanged.
//! - `RELOADSTALL_RELOAD_METRICS_ADDR`: loopback `SocketAddr` for the native
//!   daemon's metrics endpoint (default `127.0.0.1:9179`). Native reloads require
//!   one terminal successful SIGHUP outcome
//!   as well as receiver completion before publishing a reload row or advancing
//!   A/B. Rejected, partial, ignored, failed, or missing evidence fails the run.
//! - `--flapstorm K` (anywhere in argv): alternative mode replacing the
//!   reload loop. After convergence + the control window, close the first
//!   K stub sockets simultaneously, timestamp every survivor's receipt of
//!   all K slices' withdrawals, reconnect the K after 10 s, re-announce
//!   their slices, and timestamp survivors' re-announce completion plus each
//!   rejoiner's first EoR and exact table coverage.
//!   `--rejoin-coverage-only` allows targets without EoR to complete on
//!   exact coverage; the default requires both EoR and coverage.
//!   `--flap-rounds N` rounds (default 3, at most 100), per-round
//!   percentiles + `flapstorm_csv` lines.
//! - `--converged-rejoin` with `--flapstorm K`: opt-in rustbgpd GR-helper
//!   cell. Prove retained source routes and fresh survivor coverage while K
//!   peers are down; finish each rejoin's table/EoR before source replay.
//!   `RELOADSTALL_REJOIN_METRICS_ADDR` supplies metrics/readiness (default
//!   `127.0.0.1:9179`). The historical flapstorm CSV is unchanged.
//! - `RELOADSTALL_HEAP_METRICS_ADDR` (env, flapstorm mode): loopback
//!   `SocketAddr` of the daemon's metrics endpoint. After each round's RSS
//!   sample, print `flap N heap allocated_mib=.. active_mib=.. resident_mib=..
//!   mapped_mib=..` from the jemalloc gauges; a gauge the daemon does not
//!   export prints `absent`. A failed scrape fails the run.
//!
//! Soak extensions (route-server flagship soak) — all additive env vars;
//! their defaults retain the one-shot shape; native reloads also require
//! terminal daemon settlement:
//! - `RELOADSTALL_CYCLE_QUIESCE_SECS`: inter-reload quiesce (default 20).
//!   The 24 h soak sets this to its reload interval so the existing
//!   reload loop self-paces for the whole window.
//! - `RELOADSTALL_TRIP_EVERY`: after every K-th reload cycle, run one
//!   max-prefix trip cycle on the designated member (stub 0): announce
//!   `RELOADSTALL_TRIP_PREFIXES` prefixes over the daemon-configured
//!   `max_prefixes` bound, ride the Cease teardown, verify withdraw
//!   propagation at every survivor, reconnect-retry through the
//!   hold-down until the daemon's one timed restart admits the session,
//!   re-announce only the compliant base slice, and verify re-announce
//!   propagation. 0/absent = never. Requires the SIGHUP reload mode with
//!   `changed_peers == n_peers`, no overlap, and `n_peers > CHURNERS`.
//! - `RELOADSTALL_NEIGHBOR_CHURN=1`: after every reload in the IPv4 RS
//!   soak, join, restart and remove one extra dynamic GR source.
//! - `RELOADSTALL_TRIP_PREFIXES`: over-limit block size (default 64);
//!   drawn from base indexes `[total, total + K)` so observers'
//!   completion bitmaps ignore it and member-in treats it as base.
//! - `RELOADSTALL_TRIP_REESTABLISH_SECS`: teardown-to-re-established
//!   deadline (default 300); must exceed the daemon's configured
//!   `max_prefix_restart_seconds`.
//! - `RELOADSTALL_FINAL_QUIESCE_SECS`: post-run session hold (default:
//!   the cycle quiesce), applied only when the LAST reload carries a
//!   trip cycle: the engine keeps every stub session up after
//!   `trip N complete` so an outer runner can drain the trip's
//!   daemon-side evidence (usage/limit/headroom) from live metrics
//!   before teardown. Never applies to the one-shot contract (no trips).
//!
//! iBGP-RR extensions (route-reflector flagship soak) — additive env
//! vars; absent, the frozen eBGP route-server contract is untouched:
//! - `RELOADSTALL_IBGP_RR_ASN`: 1..=65535 switches the stubs to iBGP
//!   reflector mode (two non-clients): every stub OPENs with this shared
//!   local AS (the daemon's ASN), announces with an EMPTY AS_PATH plus
//!   LOCAL_PREF 100 (real-world iBGP origination; the daemon's
//!   validator mandates only ORIGIN+AS_PATH inbound), and the initial
//!   convergence uses the exact per-observer bitmap. Requires the
//!   zero-reload shape: reloads == 0, no flapstorm/reload_cmd/
//!   convergence-only, no overlap or evidence files, no trips.
//! - `RELOADSTALL_IBGP_RR_HOLD_SECS`: after the control window, hold
//!   the fleet under the steady churn for this many seconds (the 24 h
//!   soak window), with per-UPDATE event recording disabled to bound
//!   memory, then run the terminal reflected-delivery verification:
//!   every stub requests its eligible table again. `RELOADSTALL_FLAGSHIP=1`
//!   enables the shared inventory and scripted recoveries on both the
//!   generator and driver, and is mandatory with `RELOADSTALL_IBGP_RR_ASN`.
//!
//! UPDATE-packing extension (small-message input shape) — additive env
//! vars; absent, every stub keeps the frozen `NLRI_PER_MSG` packing:
//! - `RELOADSTALL_NLRI_PER_MSG=k` (1..=900): announce UPDATEs carry at most
//!   `k` IPv4 NLRI, and each UPDATE of a stub carries its own MED so the
//!   daemon cannot re-pack them into fewer outbound UPDATEs. Applies to the
//!   base announce, `ROUTE_REFRESH` re-sends and flapstorm re-announcement.
//!   Churn keeps its one-UPDATE `CHURN_BLOCK` flap.
//! - `RELOADSTALL_NLRI_PER_MSG_STUBS=K`: apply the packing only to the
//!   first `K` stubs (default: every stub). With `--flapstorm K` this makes
//!   exactly the flapped members announce in small UPDATEs.
//!
//! RS control-community extension (`rs_control_tags.rs`): with
//! `RELOADSTALL_RS_CONTROL_TAG_SHARE=F` (0.0..=1.0, default 0) and
//! `RELOADSTALL_RS_CONTROL_TAG_SEED`, a seeded share of the IPv4 base routes
//! carries RFC 7947 control communities. Withheld routes leave each observer's
//! targets. Every native reload prints a `reloadstall_policy_transition` row.
//!
//! Dual-stack extensions (dual-stack policy-reload operating proof) —
//! additive env vars; absent, the frozen IPv4-only contract is untouched:
//! - `RELOADSTALL_DUALSTACK=1`: every stub negotiates IPv4 unicast AND
//!   IPv6 unicast on one session (the daemon's OPEN must carry both MP
//!   capabilities or establishment fails: an un-negotiated family can
//!   never be reported as delivered). `<total_prefixes>` is then the
//!   TOTAL across both families, split evenly by default. Set
//!   `RELOADSTALL_IPV4_PREFIXES` for an exact IPv4 count; IPv6 gets the rest.
//!   Each family uses contiguous quotient/remainder member slices, with IPv4
//!   /24s (body NLRI) and IPv6 /48s (`MP_REACH_NLRI`, `3001:HHHH:LLLL::/48`);
//!   churners flap one 16-prefix block per family. Every observer keeps
//!   an independent per-family unique-prefix bitmap: initial convergence,
//!   reload completion, and stable-marker evidence each require BOTH
//!   families to complete at every observer, so IPv4 packet totals cannot
//!   stand in for IPv6 delivery (or vice versa). Per-family completion,
//!   leading-stall, and gap percentiles are published in an additional
//!   `reloadstall_dualstack_csv` row after the historical row. Requires
//!   the reload mode: no flapstorm, trips, iBGP-RR, overlap, received
//!   view, or convergence-only.
//! - `RELOADSTALL_FILTER_COUNT=K`: filtering policy shape (pairs with the
//!   generator's `GEN_FILTER_COUNT=K`). Generation B rejects the named
//!   base indexes `0..K` of every family (the head of member 0's slice) at
//!   the changed observers; generation A permits everything again.
//!   Completion of a filtering generation requires every bystander prefix
//!   with the marker AND a withdrawal of every named prefix; a named
//!   prefix delivered WITH the marker (`filtered_leaked`), a withdrawal of
//!   any other base prefix at a changed observer (`bystander_withdrawn`),
//!   or any base withdrawal at a stable observer (`stable_withdrawn`)
//!   fails the reload. Duplicate named withdrawals are counted and
//!   published, not failed. Works with or without dual-stack.
//!
//! Remainder-walk extensions (heterogeneous export shape) — additive; the
//! historical rows are unchanged:
//! - `RELOADSTALL_EXPORT_PAIRS=G`: report the cohort/remainder split and check
//!   each changed observer's active-generation base announcements against the
//!   generator's `GEN_EXPORT_PAIRS=G` group (no pair tag for group 0).
//! - `RELOADSTALL_DAEMON_LOG`: the daemon's JSON log; each reload reports its
//!   first `reload_generation_phase` line in `reloadstall_actor_csv`.
//! - Every native SIGHUP run records `bgp_rib_actor_slice_max_microseconds
//!   {stage="actor_poll"}` from each scrape (it resets on every render) in
//!   `reloadstall_actor_scrape_csv`, the reload-window max and SIGHUP outcome
//!   in `reloadstall_actor_csv`, and the run max in `reloadstall_actor_run_csv`.
//!
//! Unrelated-UPDATE wait extension — additive; absent, nothing changes:
//! - `RELOADSTALL_UPDATE_WAIT=1` (reload or flapstorm mode, with a scenario
//!   generated with `GEN_UPDATE_WAIT=1`): from churn start to the end of the
//!   run, an extra source session (stub `n_peers`) announces `198.18.0.0/24`
//!   every 20 ms with MED = sequence, and an extra witness session (stub
//!   `n_peers + 1`) records each receipt. Route-server policy isolates the pair
//!   from the fleet in both directions, and the run fails if either side sees
//!   the other's traffic. The run ends with one `update_wait_summary {json}`
//!   line: max, p99 and p50 wait over the whole run and per phase (`warmup`,
//!   `control`, `flapN_{pre,withdraw,down,rejoin,quiesce}`, `reloadN`,
//!   `reloadN_quiesce`, `tripN`, `final_quiesce`), and fails if a sample never
//!   arrives. See `update_wait.rs` for the definition.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use rustbgpd_wire::capability::{Afi, Capability, GracefulRestartFamily, Safi};
use rustbgpd_wire::constants::{AS_TRANS, HEADER_LEN, MAX_MESSAGE_LEN};
use rustbgpd_wire::header::peek_message_length;
use rustbgpd_wire::message::{decode_message, encode_message, Message};
use rustbgpd_wire::nlri::{NlriEntry, Prefix};
use rustbgpd_wire::notification::cease_subcode;
use rustbgpd_wire::open::OpenMessage;
use rustbgpd_wire::update::{Ipv4UnicastMode, ParsedUpdate, UpdateMessage};
use rustbgpd_wire::{
    AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Ipv6Prefix, MpReachNlri, MpUnreachNlri,
    NotificationCode, NotificationMessage, Origin, PathAttribute, RouteRefreshMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};

mod flagship;
mod fleet;
mod histories;
mod neighbor_churn;
mod pacing_windows;
mod recovery_mass_dirty;
mod rs_control_tags;
mod update_wait;

/// Receivers on every runtime worker reallocate their frame buffers and NLRI
/// vectors in the same instant when the daemon delivers a coalesced
/// post-reload burst. Under glibc malloc that contended on the arena lock, so
/// completion timing depended on the per-process arena-to-thread assignment.
/// jemalloc removes that contention and matches the daemon's allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const CHURNERS: u32 = 8;
const CHURN_BLOCK: u32 = 16;
const CHURN_MS: u64 = 125;
const NLRI_PER_MSG: usize = 900;
/// IPv6 /48 NLRI per MP_REACH UPDATE: 7 bytes each, so 500 keeps the
/// message under the 4096-byte maximum with headroom for attributes.
const NLRI6_PER_MSG: usize = 500;
const HOLD_TIME: u16 = 180;
// Marker admin 65400 — deliberately NOT the route server's ASN (4200000000):
// rs_control_communities defaults on for rs-clients, and RFC 7947 control
// forms are standard communities with admin 0 or a 16-bit RS ASN, or large
// communities whose global admin is RS_ASN. A four-octet RS ASN cannot be a
// standard-community admin, and 65400 is neither 0 nor RS_ASN, so these
// markers pass through. Must match gen-scenario.py's GENERATIONS / stable-out.
const COMMUNITY_GEN_A: u32 = (65_400 << 16) | 1_000;
const COMMUNITY_GEN_B: u32 = (65_400 << 16) | 2_000;
const COMMUNITY_STABLE: u32 = (65_400 << 16) | 9_000;
const STALL_WINDOW: Duration = Duration::from_secs(120);
/// First-output window: how long the base-table convergence and
/// reload-completion watchdogs wait for the FIRST observed
/// announcement of their phase before declaring a stall. Ingesting
/// the base table through IRR-scale per-peer import chains — or
/// re-parsing and recompiling a multi-MB policy on reload —
/// legitimately takes minutes of compute before the first UPDATE
/// reaches any observer; once output starts, the steady-state
/// [`STALL_WINDOW`] no-progress watchdog applies. A harness
/// parameter, not a measurement (completion and stall measurements
/// are timestamp-based and unaffected by watchdog size).
const FIRST_OUTPUT_WINDOW: Duration = Duration::from_secs(600);
/// Stub-establishment window: how long one stub keeps retrying its TCP
/// connect and transport-level pre-OPEN handshake (500 ms cadence) before
/// failing. The daemon may still be absorbing a large config, its accept
/// backlog may briefly overflow under the 64-stub establishment waves, or an
/// IdleHold timer may accept and close the socket before OPEN. BGP protocol
/// failures are never retried. A harness parameter, not a measurement
/// (establishment and flap re-announcement are timed outside it).
const CONNECT_WINDOW: Duration = Duration::from_secs(120);
/// `--flap-rounds N` default; the historical fixed count, so receipts that
/// omit the flag keep their shape.
const DEFAULT_FLAP_ROUNDS: u32 = 3;
/// Upper bound on `--flap-rounds`: each round holds at least 20 s (reconnect
/// hold plus quiesce), so 100 rounds is already a long plateau run.
const MAX_FLAP_ROUNDS: u32 = 100;
/// jemalloc gauges sampled after each flap round when
/// `RELOADSTALL_HEAP_METRICS_ADDR` is set, as (log key, metric name).
const HEAP_GAUGES: [(&str, &str); 4] = [
    ("allocated_mib", "jemalloc_allocated_bytes"),
    ("active_mib", "jemalloc_active_bytes"),
    ("resident_mib", "jemalloc_resident_bytes"),
    ("mapped_mib", "jemalloc_mapped_bytes"),
];
const FLAP_RECONNECT_SECS: u64 = 10;
const REJOIN_GR_SECS: u16 = HOLD_TIME;
const READINESS_DEADLINE: Duration = Duration::from_millis(250);
/// Pre-close churn-only CPU sample per flap round (see `run_flapstorm`).
const BACKGROUND_CPU_WINDOW: Duration = Duration::from_secs(2);
/// Designated max-prefix trip member (soak mode): always stub 0, which is
/// never a churner (churners are the last CHURNERS stubs) and whose slice
/// is the contiguous window `[0, per_peer)` the flapstorm bitmap shape
/// already tracks.
const TRIP_MEMBER: u32 = 0;
/// How long the daemon may take to tear the designated member down after
/// the over-limit announcement (breach detection is per-UPDATE, so this is
/// generous headroom, not a measurement).
const TRIP_TEARDOWN_WINDOW: Duration = Duration::from_secs(60);
/// Cap on one reconnect attempt during the trip hold-down: a daemon that
/// accepts and then silently holds the socket must not wedge the retry
/// loop (the loop itself runs until the configured re-establish deadline).
const TRIP_ATTEMPT_WINDOW: Duration = Duration::from_secs(30);
const FLEET_FINISH_TIMEOUT: Duration = Duration::from_secs(15);
// The runner may be up to one sampling iteration (readyz + scrape, 10 s)
// and one management-load drain (timeout + 2 s) late before it acks.
const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(30);
const PRE_CHURN_EVIDENCE_TIMEOUT: Duration = Duration::from_secs(60);
const METRICS_DEADLINE: Duration = Duration::from_secs(5);
const METRICS_MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy)]
struct NotificationDepth {
    current: u64,
    high: u64,
}

fn metric_value(body: &str, name: &str) -> Result<u64, String> {
    optional_metric_value(body, name)?.ok_or_else(|| format!("missing {name}"))
}

/// `metric_value` that reports an absent sample as `Ok(None)`; malformed,
/// labeled or duplicated samples are still errors.
fn optional_metric_value(body: &str, name: &str) -> Result<Option<u64>, String> {
    let mut found = None;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let Some(metric) = fields.next() else {
            continue;
        };
        if metric.starts_with(name) && metric.as_bytes().get(name.len()) == Some(&b'{') {
            return Err(format!("labeled {name} sample is forbidden"));
        }
        if metric != name {
            continue;
        }
        let value = fields
            .next()
            .ok_or_else(|| format!("missing value for {name}"))?;
        if fields.next().is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!(
                "{name} must be one unlabeled unsigned integer without timestamp"
            ));
        }
        let value = value
            .parse()
            .map_err(|_| format!("{name} is out of range"))?;
        if found.replace(value).is_some() {
            return Err(format!("duplicate {name}"));
        }
    }
    Ok(found)
}

/// `flap N heap ...` line from one metrics body: each jemalloc gauge in
/// whole MiB, or `absent` when the daemon does not export it (a build
/// without the `jemalloc` feature, or a release that predates the gauge).
/// A present but malformed gauge is an error, never a silent zero.
fn heap_line(round: u32, body: &str) -> Result<String, String> {
    let mut line = format!("flap {round} heap");
    for (key, name) in HEAP_GAUGES {
        let value = optional_metric_value(body, name)?
            .map_or_else(|| "absent".to_owned(), |bytes| (bytes >> 20).to_string());
        line.push_str(&format!(" {key}={value}"));
    }
    Ok(line)
}

/// Strip `--flap-rounds N` (anywhere in argv). Absent is `None`; the
/// value must be an integer in `1..=MAX_FLAP_ROUNDS`.
fn take_flap_rounds(args: &mut Vec<String>) -> Result<Option<u32>, String> {
    let Some(pos) = args.iter().position(|arg| arg == "--flap-rounds") else {
        return Ok(None);
    };
    let rounds = args
        .get(pos + 1)
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|rounds| (1..=MAX_FLAP_ROUNDS).contains(rounds))
        .ok_or_else(|| format!("--flap-rounds requires an integer in 1..={MAX_FLAP_ROUNDS}"))?;
    args.drain(pos..=pos + 1);
    if args.iter().any(|arg| arg == "--flap-rounds") {
        return Err("--flap-rounds may be specified only once".into());
    }
    Ok(Some(rounds))
}

async fn fetch_metrics(addr: SocketAddr, deadline: Instant) -> Result<String, String> {
    fetch_http(addr, "/metrics", deadline).await
}

const HTTP_TRACE_PREFIX_BYTES: usize = 512;

#[derive(Default)]
struct HttpFetchTrace {
    record_clocks: bool,
    phase: &'static str,
    connected_at: Option<Instant>,
    request_written_at: Option<Instant>,
    read_completed_at: Option<Instant>,
    response: Vec<u8>,
}

fn diagnostic_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().min(HTTP_TRACE_PREFIX_BYTES) * 2);
    for &byte in bytes.iter().take(HTTP_TRACE_PREFIX_BYTES) {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}

async fn fetch_http(addr: SocketAddr, path: &str, deadline: Instant) -> Result<String, String> {
    fetch_http_traced(addr, path, deadline, None).await
}

async fn fetch_http_traced(
    addr: SocketAddr,
    path: &str,
    deadline: Instant,
    trace: Option<&mut HttpFetchTrace>,
) -> Result<String, String> {
    // Keep the response outside the timed future: read_to_end updates this
    // borrowed buffer before returning Pending, so cancellation retains bytes
    // already read even when the server has not closed the connection.
    let mut observation = HttpFetchTrace {
        record_clocks: trace.as_ref().is_some_and(|trace| trace.record_clocks),
        phase: "connect",
        ..HttpFetchTrace::default()
    };
    let work = async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        observation.connected_at = observation.record_clocks.then(Instant::now);
        observation.phase = "request_write";
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .map_err(|e| e.to_string())?;
        observation.request_written_at = observation.record_clocks.then(Instant::now);
        observation.phase = "response_read_to_eof";
        stream
            .take((METRICS_MAX_BYTES + 1) as u64)
            .read_to_end(&mut observation.response)
            .await
            .map_err(|e| e.to_string())?;
        observation.read_completed_at = observation.record_clocks.then(Instant::now);
        observation.phase = "response_validation";
        if observation.response.len() > METRICS_MAX_BYTES {
            return Err(format!("{path} response exceeds 32 MiB"));
        }
        let text = std::str::from_utf8(&observation.response)
            .map_err(|_| format!("{path} response is not UTF-8"))?;
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or("malformed HTTP response")?;
        let mut lines = head.lines();
        let status = lines.next().ok_or("missing HTTP status")?;
        if status.split_ascii_whitespace().nth(1) != Some("200") {
            return Err(format!("{path} HTTP status is not 200: {status}"));
        }
        let mut length = None;
        for line in lines {
            let (key, value) = line.split_once(':').ok_or("malformed HTTP header")?;
            if key.eq_ignore_ascii_case("transfer-encoding") {
                return Err(format!("chunked {path} response is forbidden"));
            }
            if key.eq_ignore_ascii_case("content-length")
                && length
                    .replace(
                        value
                            .trim()
                            .parse::<usize>()
                            .map_err(|_| "invalid Content-Length")?,
                    )
                    .is_some()
            {
                return Err("duplicate Content-Length".into());
            }
        }
        if length != Some(body.len()) {
            return Err(format!("truncated or overlong {path} body"));
        }
        Ok(body.to_owned())
    };
    let result = tokio::time::timeout_at(deadline.into(), work).await;
    if let Some(trace) = trace {
        *trace = observation;
    }
    result.map_err(|_| {
        if path == "/metrics" {
            "metrics checkpoint exceeded 5 seconds".to_owned()
        } else {
            format!("{path} checkpoint exceeded deadline")
        }
    })?
}

async fn watch_readiness(
    addr: SocketAddr,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> Result<u64, String> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut samples = 0;
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(samples),
            _ = tick.tick() => {
                let started = Instant::now();
                fetch_http(addr, "/readyz", started + READINESS_DEADLINE).await?;
                if started.elapsed() > READINESS_DEADLINE {
                    return Err("late readiness success".into());
                }
                samples += 1;
            }
        }
    }
}

async fn fetch_notification_depth(
    addr: SocketAddr,
    deadline: Instant,
) -> Result<NotificationDepth, String> {
    let body = fetch_metrics(addr, deadline).await?;
    let current = metric_value(&body, "bgp_session_notification_outstanding")?;
    let high = metric_value(&body, "bgp_session_notification_outstanding_high_watermark")?;
    if current > high {
        return Err("current exceeds high-water mark".into());
    }
    Ok(NotificationDepth { current, high })
}

const RELOAD_OUTCOMES: [&str; 5] = [
    "complete",
    "known_partial",
    "rejected_no_effect",
    "coalesced",
    "task_failed",
];

/// One reload counter sample, in `RELOAD_OUTCOMES` order. The coalesced entry
/// is the signal counter `bgp_sighup_signals_coalesced_total`; the others are
/// terminal outcome rows of `bgp_sighup_reload_outcomes_total`.
fn reload_metric_name(outcome: &str) -> String {
    if outcome == "coalesced" {
        "bgp_sighup_signals_coalesced_total".to_owned()
    } else {
        format!("bgp_sighup_reload_outcomes_total{{outcome=\"{outcome}\"}}")
    }
}

fn reload_outcomes(body: &str) -> Result<[u64; 5], String> {
    let mut outcomes = [0; 5];
    for (index, outcome) in RELOAD_OUTCOMES.iter().enumerate() {
        outcomes[index] = metric_value(body, &reload_metric_name(outcome))?;
    }
    Ok(outcomes)
}

fn reload_applied(before: [u64; 5], after: [u64; 5]) -> Result<bool, String> {
    for (index, outcome) in RELOAD_OUTCOMES.iter().enumerate() {
        let delta = after[index]
            .checked_sub(before[index])
            .ok_or_else(|| format!("SIGHUP counter decreased: {outcome}"))?;
        if index != 0 && delta != 0 {
            return Err(if *outcome == "coalesced" {
                format!("daemon SIGHUP signals coalesced (+{delta})")
            } else {
                format!("daemon SIGHUP outcome {outcome} (+{delta})")
            });
        }
        if index == 0 && delta > 1 {
            return Err("multiple SIGHUP completions for one trigger".into());
        }
    }
    Ok(after[0] > before[0])
}

/// Longest single RIB actor poll since the previous `/metrics` render. Every
/// render resets it, so the harness must record it on each scrape it makes.
const ACTOR_POLL_SLICE_MAX: &str = "bgp_rib_actor_slice_max_microseconds{stage=\"actor_poll\"}";

/// One settlement scrape: the SIGHUP outcome counters plus the actor-poll
/// window max (`None` when the daemon predates the gauge; malformed or
/// duplicated samples are errors).
fn settlement_sample(body: &str) -> Result<([u64; 5], Option<u64>), String> {
    Ok((
        reload_outcomes(body)?,
        optional_metric_value(body, ACTOR_POLL_SLICE_MAX)?,
    ))
}

/// The outcome counter that moved since `before`: a non-`complete` outcome
/// wins (it is what fails the reload), else `complete`, else `pending`.
/// A rolled-back reload reports `rejected_no_effect`.
fn reload_outcome_label(before: [u64; 5], after: [u64; 5]) -> &'static str {
    (1..RELOAD_OUTCOMES.len())
        .chain([0])
        .find(|&index| after[index] > before[index])
        .map_or("pending", |index| RELOAD_OUTCOMES[index])
}

async fn fetch_settlement_sample(addr: SocketAddr) -> Result<([u64; 5], Option<u64>), String> {
    fetch_metrics(addr, Instant::now() + METRICS_DEADLINE)
        .await
        .and_then(|body| settlement_sample(&body))
        .map_err(|error| format!("daemon settlement evidence: {error}"))
}

/// Cumulative `bgp_rib_policy_transition_total` by outcome; `None` when the
/// scrape fails or the daemon does not export the family.
async fn policy_transitions(addr: SocketAddr) -> Option<pacing_windows::Counters> {
    let body = fetch_metrics(addr, Instant::now() + METRICS_DEADLINE)
        .await
        .ok()?;
    pacing_windows::read_counters(&body, "bgp_rib_policy_transition_total").ok()
}

/// A settlement scrape before the trigger: no reload window exists yet.
async fn fetch_pre_trigger_sample(addr: SocketAddr, reload: u32) -> ([u64; 5], Option<u64>) {
    fetch_settlement_sample(addr).await.unwrap_or_else(|error| {
        eprintln!("FAIL: reload {reload} {error}");
        std::process::exit(1)
    })
}

/// Actor-turn evidence for one native reload (`reloadstall_actor_csv`).
/// Two brackets precede the window and are reported but never counted:
/// `pre_stage` (the outcome baseline, before the stage command) and
/// `pre_trigger` (just before the SIGHUP; it covers staging and resets the
/// gauge, so the window starts at the trigger). Later scrapes are the window.
struct ActorWindow {
    reload: u32,
    trigger: Instant,
    scrapes: u32,
    pre_us: Option<u64>,
    stage_us: Option<u64>,
    max_us: Option<u64>,
    /// Outcome counters at the `pre_stage` baseline and at the latest scrape.
    before: [u64; 5],
    last: [u64; 5],
    /// `RELOADSTALL_DAEMON_LOG` and its length at the `pre_trigger` bracket.
    daemon_log: Option<(PathBuf, u64)>,
    reported: bool,
}

impl ActorWindow {
    fn new(
        reload: u32,
        before: [u64; 5],
        pre_us: Option<u64>,
        stage_us: Option<u64>,
        daemon_log: Option<(PathBuf, u64)>,
    ) -> Self {
        println!("{}", actor_scrape_row(reload, 0, "pre_stage", 0, pre_us));
        println!(
            "{}",
            actor_scrape_row(reload, 0, "pre_trigger", 0, stage_us)
        );
        Self {
            reload,
            trigger: Instant::now(),
            scrapes: 0,
            pre_us,
            stage_us,
            max_us: None,
            before,
            last: before,
            daemon_log,
            reported: false,
        }
    }

    fn record(&mut self, (outcomes, value): ([u64; 5], Option<u64>)) {
        self.scrapes += 1;
        self.max_us = self.max_us.max(value);
        self.last = outcomes;
        let since_ms = self.trigger.elapsed().as_millis();
        println!(
            "{}",
            actor_scrape_row(self.reload, self.scrapes, "reload", since_ms, value)
        );
    }

    /// This reload's `reloadstall_actor_csv` row, the first time only, plus a
    /// daemon-log read error (the row then reports the phase as absent).
    /// `attempts` bounds the wait for a lagging phase line: a failed reload
    /// (a rejected policy parse never writes one) reads the log once.
    async fn take_row(&mut self, attempts: u32) -> (Option<String>, Option<String>) {
        if self.reported {
            return (None, None);
        }
        self.reported = true;
        let (phase, error) = match &self.daemon_log {
            Some((path, offset)) => match read_phase_fields(path, *offset, attempts).await {
                Ok(phase) => (phase, None),
                Err(error) => (PhaseFields::default(), Some(error)),
            },
            None => (PhaseFields::default(), None),
        };
        let outcome = reload_outcome_label(self.before, self.last);
        (Some(actor_row(self, outcome, &phase)), error)
    }
}

/// Rows a reload prints before any failure exit after its trigger: its actor
/// row (unless already printed) and the run max so far, so a failing sweep
/// point never loses its turn max. A daemon-log error is already a failure,
/// and the log is read once, without waiting for a phase line.
async fn actor_failure_rows(window: &mut ActorWindow, run_max_us: Option<u64>) -> Vec<String> {
    let (row, _) = window.take_row(1).await;
    row.into_iter()
        .chain([format!(
            "reloadstall_actor_run_csv,{},{}",
            window.reload,
            or_absent(run_max_us.max(window.max_us))
        )])
        .collect()
}

/// A post-trigger failure's output in print order: the actor and run rows
/// (none without a window: a command reload or no metrics address), then the
/// marker. The soak runner stops the harness on `FAIL: reload`, so the rows
/// must already be written when the marker appears.
async fn failure_report(
    window: Option<&mut ActorWindow>,
    run_max_us: Option<u64>,
    marker: Option<String>,
) -> (Vec<String>, Option<String>) {
    let rows = match window {
        Some(window) => actor_failure_rows(window, run_max_us).await,
        None => Vec::new(),
    };
    (rows, marker)
}

/// Print [`failure_report`] (rows on stdout, flushed, then the marker on
/// stderr) and exit 1.
async fn exit_after_actor_rows(
    window: Option<&mut ActorWindow>,
    run_max_us: Option<u64>,
    marker: Option<String>,
) -> ! {
    use std::io::Write;
    let (rows, marker) = failure_report(window, run_max_us, marker).await;
    for row in rows {
        println!("{row}");
    }
    let _ = std::io::stdout().flush();
    if let Some(marker) = marker {
        eprintln!("{marker}");
    }
    std::process::exit(1)
}

fn actor_scrape_row(
    reload: u32,
    seq: u32,
    window: &str,
    since_ms: u128,
    value: Option<u64>,
) -> String {
    format!(
        "reloadstall_actor_scrape_csv,{reload},{seq},{window},{since_ms},{}",
        or_absent(value)
    )
}

fn or_absent<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "absent".to_owned(), |value| value.to_string())
}

/// Fields of the first `reload_generation_phase` line in a daemon log tail
/// (the forward apply; a later line is a generation compensation re-apply).
#[derive(Debug, Default, PartialEq)]
struct PhaseFields {
    lines: usize,
    outcome: Option<String>,
    cohort_targets: Option<u64>,
    remainder_targets: Option<u64>,
    authoritative_remainder_apply_us: Option<u64>,
    total_us: Option<u64>,
}

fn phase_fields(log_tail: &str) -> PhaseFields {
    let mut lines = log_tail
        .lines()
        .filter(|line| line.contains("\"target\":\"reload_generation_phase\""));
    let Some(first) = lines.next() else {
        return PhaseFields::default();
    };
    let number = |key| json_raw_field(first, key).and_then(|value| value.parse().ok());
    PhaseFields {
        lines: 1 + lines.count(),
        outcome: json_raw_field(first, "outcome")
            .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
            .map(str::to_owned),
        cohort_targets: number("cohort_targets"),
        remainder_targets: number("remainder_targets"),
        authoritative_remainder_apply_us: number("authoritative_remainder_apply_us"),
        total_us: number("total_us"),
    }
}

/// Raw scalar after `"key":` in a one-line JSON object (no nesting or
/// escaped quotes in the value; enough for tracing's flat numeric fields).
fn json_raw_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let start = line.find(&format!("\"{key}\":"))? + key.len() + 3;
    let rest = &line[start..];
    let end = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.find('"')? + 2
    } else {
        rest.find([',', '}'])?
    };
    Some(&rest[..end])
}

/// `RELOADSTALL_DAEMON_LOG`: the daemon's JSON log, read from `offset` (its
/// length at the pre-trigger bracket, after staging). The phase line is
/// written before the SIGHUP outcome counter moves; a buffered writer may
/// still lag, so retry briefly.
async fn read_phase_fields(path: &Path, offset: u64, attempts: u32) -> Result<PhaseFields, String> {
    use std::io::{Read, Seek, SeekFrom};
    for attempt in 1..=attempts {
        let mut tail = Vec::new();
        std::fs::File::open(path)
            .and_then(|mut file| {
                file.seek(SeekFrom::Start(offset))?;
                file.read_to_end(&mut tail)
            })
            .map_err(|error| format!("RELOADSTALL_DAEMON_LOG {}: {error}", path.display()))?;
        let fields = phase_fields(&String::from_utf8_lossy(&tail));
        if fields.lines > 0 || attempt == attempts {
            return Ok(fields);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(PhaseFields::default())
}

fn daemon_log_len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or_else(
        |error| {
            eprintln!("FAIL: RELOADSTALL_DAEMON_LOG {}: {error}", path.display());
            std::process::exit(1)
        },
        |metadata| metadata.len(),
    )
}

fn actor_row(window: &ActorWindow, outcome: &str, phase: &PhaseFields) -> String {
    format!(
        "reloadstall_actor_csv,{},{outcome},{},{},{},{},{},{},{},{},{},{}",
        window.reload,
        window.scrapes,
        or_absent(window.pre_us),
        or_absent(window.stage_us),
        or_absent(window.max_us),
        phase.lines,
        or_absent(phase.outcome.as_deref()),
        or_absent(phase.cohort_targets),
        or_absent(phase.remainder_targets),
        or_absent(phase.authoritative_remainder_apply_us),
        or_absent(phase.total_us),
    )
}

/// Initial cohort and remainder for `RELOADSTALL_EXPORT_PAIRS=G` contiguous
/// quotient/remainder groups. Later clean transitions count in the remainder.
fn export_split(changed: u32, pairs: u32) -> (u32, u32) {
    let cohort = changed.div_ceil(pairs);
    let cohort = if cohort >= 2 { cohort } else { 0 };
    (cohort, changed - cohort)
}

fn observer_export_pairs(changed: u32, pairs: u32) -> Vec<u32> {
    (0..pairs)
        .flat_map(|pair| {
            let (_, count) = member_slice(changed, pairs, pair);
            std::iter::repeat_n(pair, count as usize)
        })
        .collect()
}

async fn notification_checkpoint(
    addr: SocketAddr,
    checkpoint: (&str, u32, usize, usize, u32, u64),
    prior_high: &mut u64,
) {
    let (stage, round, sessions, completions, target, parse_errors) = checkpoint;
    let started = Instant::now();
    let deadline = started + METRICS_DEADLINE;
    loop {
        let depth = fetch_notification_depth(addr, deadline)
            .await
            .unwrap_or_else(|e| {
                eprintln!("FAIL: session notification metrics: {e}");
                std::process::exit(1)
            });
        if depth.high == 0 || depth.high < *prior_high {
            eprintln!("FAIL: session notification high-water is zero or decreased");
            std::process::exit(1);
        }
        *prior_high = depth.high;
        if depth.current == 0 {
            println!(
                "session_notification_receipt,stage={stage},round={round},sessions={sessions},completions={completions},target={target},current=0,high_watermark={},parse_errors={parse_errors},drain_wait_us={}",
                depth.high,
                started.elapsed().as_micros()
            );
            return;
        }
        if Instant::now() >= deadline {
            eprintln!("FAIL: session notification dequeue did not drain within 5 seconds");
            std::process::exit(1);
        }
        tokio::time::sleep(
            Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now())),
        )
        .await;
    }
}

/// iBGP-RR mode (`RELOADSTALL_IBGP_RR_ASN`): 0 = off, the frozen eBGP
/// route-server contract. Set exactly once in `main` before the runtime
/// starts; read by every OPEN and announcement built afterwards
/// (including trip/flap reconnects, which re-run `establish_stub`).
static IBGP_RR_ASN: AtomicU32 = AtomicU32::new(0);

fn ibgp_rr_asn() -> u32 {
    IBGP_RR_ASN.load(Ordering::Relaxed)
}

/// `RELOADSTALL_NLRI_PER_MSG` packing and the stub count it applies to;
/// `NLRI_PER_MSG` / every stub when absent.
static SMALL_NLRI_PER_MSG: AtomicU32 = AtomicU32::new(NLRI_PER_MSG as u32);
static SMALL_NLRI_STUBS: AtomicU32 = AtomicU32::new(u32::MAX);

/// Announce packing for stub `i`, and whether it uses per-UPDATE MEDs.
fn nlri_packing(i: u32) -> (usize, bool) {
    let per_msg = SMALL_NLRI_PER_MSG.load(Ordering::Relaxed) as usize;
    if per_msg != NLRI_PER_MSG && i < SMALL_NLRI_STUBS.load(Ordering::Relaxed) {
        (per_msg, true)
    } else {
        (NLRI_PER_MSG, false)
    }
}

/// Validated `RELOADSTALL_IBGP_RR_ASN`: 0/absent = eBGP (`None`);
/// 1..=65535 = the shared iBGP local AS (must fit the stub OPEN's u16
/// `my_as`, mirroring the generator's u16 daemon-ASN requirement).
fn ibgp_rr_mode(value: u64) -> Result<Option<u16>, String> {
    match value {
        0 => Ok(None),
        1..=65535 => Ok(Some(u16::try_from(value).unwrap())),
        other => Err(format!(
            "RELOADSTALL_IBGP_RR_ASN must be in 1..=65535 (u16 OPEN my_as), got {other}"
        )),
    }
}

/// Dual-stack mode (`RELOADSTALL_DUALSTACK=1`): off = the frozen IPv4-only
/// contract. Set exactly once in `main` before the runtime starts.
static DUALSTACK: AtomicBool = AtomicBool::new(false);

fn dualstack() -> bool {
    DUALSTACK.load(Ordering::Relaxed)
}

/// Event family bits: which unicast families an UPDATE carried (announce
/// or withdraw). An UPDATE carrying neither (End-of-RIB) has no bit set.
const FAMILY_V4: u8 = 1;
const FAMILY_V6: u8 = 2;

/// What the shared per-observer bitmap is armed to track (flapstorm mode).
const FLAP_OFF: u32 = 0;
const FLAP_TRACK_WITHDRAWS: u32 = 1;
const FLAP_TRACK_ANNOUNCES: u32 = 2;
/// Flapstorm withdraw phase with overlap alternates: per armed prefix, the
/// observer counts either the alternate's announcement or a withdrawal
/// (see [`GenerationProgress::announce_expected`]).
const FLAP_TRACK_FAILOVER: u32 = 3;

/// One received-UPDATE observation.
#[derive(Clone, Copy)]
struct Event {
    t_us: u64,
    /// announced NLRI in the base table space (20.0.0.0 onward, one first-octet per 65536 prefixes)
    base_ann: u32,
    /// everything else delivered in this UPDATE (churn announces + withdraws)
    #[allow(
        dead_code,
        reason = "recorded for the observation/context model but not read by the percentile analysis; kept so the recorded data shape matches what produced the receipt"
    )]
    other: u32,
    /// `FAMILY_V4` / `FAMILY_V6` bits carried by this UPDATE.
    families: u8,
}

struct Obs {
    live: Mutex<flagship::Table>,
    backlog: AtomicU32,
    events: Mutex<Vec<Event>>,
    /// cumulative base-space announced NLRI
    base_ann_total: AtomicU64,
    established: AtomicBool,
    /// communities seen on the most recently sampled fully-parsed UPDATE
    last_comms: Mutex<Vec<u32>>,
    /// Most recent announced UPDATE carrying the content-stable export marker.
    stable_marker_seen_at_us: AtomicU64,
    /// Community marker required for the active reload generation.
    expected_community: AtomicU32,
    /// Unique base prefixes observed with `expected_community`.
    generation: Mutex<GenerationProgress>,
    refresh4: RefreshAccounting,
    /// Flapstorm arming: FLAP_OFF, or feed withdrawn/announced base
    /// prefixes into `generation` (which the reload path leaves idle in
    /// flapstorm mode — `expected_community` stays 0).
    flap_mode: AtomicU32,
    /// IPv6 unicast counterpart of `generation` (dual-stack only; idle and
    /// never consulted otherwise). Armed together with `generation` by the
    /// same `expected_community` / `flap_mode` flags, tracked independently.
    generation6: Mutex<GenerationProgress>,
    /// IPv6 counterpart of `stable_marker_seen_at_us`.
    stable_marker6_seen_at_us: AtomicU64,
    refresh6: RefreshAccounting,
    /// Cumulative base-space withdrawals received, per family: the
    /// bystander accounting for observers without an armed generation
    /// (stable observers) is a before/after delta of these.
    base_withdrawn: AtomicU64,
    base_withdrawn6: AtomicU64,
    /// Failover shape: bitmap over this stub's overlap extras
    /// (`Ctx::extras[i]` positions) whose owner path the daemon currently
    /// advertises to it: set on announcement, cleared on withdrawal.
    /// Recorded whenever the session is up, independent of any armed bitmap.
    extras_seen: Mutex<Vec<u64>>,
    /// Armed only on a flap reconnect; completion always requires exact coverage.
    rejoin: Mutex<Option<RejoinProgress>>,
    /// Closed for the GR rejoin cohort until every joiner's current table/EoR
    /// passes the explicit replay boundary. Initial/default responders stay open.
    source_replay_blocked: AtomicBool,
    /// Experimental pacing is acknowledged before the reload is triggered.
    reader_pacing: watch::Sender<ReaderPacing>,
    reader_pacing_applied: AtomicU32,
    /// Round whose first current-generation UPDATE activated its stop.
    reader_pause_started: AtomicU32,
    #[cfg(test)]
    reader_observed: tokio::sync::Notify,
}

#[derive(Clone, Copy)]
struct ReaderPacing {
    round: u32,
    pause: Duration,
    delay: Duration,
    bytes: usize,
}

impl Default for ReaderPacing {
    fn default() -> Self {
        Self {
            round: 0,
            pause: Duration::ZERO,
            delay: Duration::ZERO,
            bytes: 1 << 16,
        }
    }
}

async fn arm_reader_pacing(ctx: &Ctx, count: usize, pacing: ReaderPacing) {
    for observer in ctx.obs.iter().take(count) {
        observer.reader_pacing.send_replace(pacing);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while ctx
            .obs
            .iter()
            .take(count)
            .any(|observer| observer.reader_pacing_applied.load(Ordering::Acquire) != pacing.round)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader pacing acknowledgement timed out");
}

impl Obs {
    fn new() -> Self {
        Self {
            live: Mutex::default(),
            backlog: AtomicU32::new(0),
            events: Mutex::new(Vec::with_capacity(1 << 14)),
            base_ann_total: AtomicU64::new(0),
            established: AtomicBool::new(false),
            last_comms: Mutex::new(Vec::new()),
            stable_marker_seen_at_us: AtomicU64::new(0),
            expected_community: AtomicU32::new(0),
            generation: Mutex::new(GenerationProgress::default()),
            refresh4: RefreshAccounting::default(),
            flap_mode: AtomicU32::new(FLAP_OFF),
            generation6: Mutex::new(GenerationProgress::default()),
            stable_marker6_seen_at_us: AtomicU64::new(0),
            refresh6: RefreshAccounting::default(),
            base_withdrawn: AtomicU64::new(0),
            base_withdrawn6: AtomicU64::new(0),
            extras_seen: Mutex::new(Vec::new()),
            rejoin: Mutex::new(None),
            source_replay_blocked: AtomicBool::new(false),
            reader_pacing: watch::channel(ReaderPacing::default()).0,
            reader_pacing_applied: AtomicU32::new(0),
            reader_pause_started: AtomicU32::new(0),
            #[cfg(test)]
            reader_observed: tokio::sync::Notify::new(),
        }
    }
}

/// Counts are cumulative for one observer and family across reconnects. The
/// pending latch also stays in the observer; completion follows the final write.
#[derive(Default)]
struct RefreshAccounting {
    pending: AtomicBool,
    received: AtomicU64,
    suppressed: AtomicU64,
    completed: AtomicU64,
    sent_nlri: AtomicU64,
    /// Every replay message written, the ones with no rows, and their encoded bytes.
    sent_messages: AtomicU64,
    sent_markers: AtomicU64,
    sent_bytes: AtomicU64,
}

struct RejoinProgress {
    open_sent_us: u64,
    require_eor: bool,
    table: GenerationProgress,
    eor_us: Option<u64>,
    complete_us: Option<u64>,
}

impl RejoinProgress {
    fn new(ctx: &Ctx, i: u32, open_sent_us: u64) -> Self {
        let total = ctx.totals[0];
        let (own_start, own_len) = member_slice(total, ctx.n_peers, i);
        let mut table = GenerationProgress::default();
        table.reset(total, u64::from(total - own_len), own_start, own_len);
        table.exclude_extra(&ctx.extras[i as usize]);
        if !ctx.ixp_denied.is_empty() {
            table.exclude_extra(ctx.denied_to(i));
        }
        Self {
            open_sent_us,
            require_eor: ctx.rejoin_require_eor,
            table,
            eor_us: None,
            complete_us: None,
        }
    }

    fn observe(
        &mut self,
        announced: &[Ipv4Prefix],
        withdrawn: &[Ipv4Prefix],
        eor: bool,
        total: u32,
        at_us: u64,
    ) {
        for prefix in withdrawn {
            if let Some(index) = base_prefix_index(*prefix, total) {
                if self.table.is_excluded(index) {
                    continue;
                }
                let bit = 1u64 << (index % 64);
                let slot = &mut self.table.seen[index / 64];
                if *slot & bit != 0 {
                    *slot &= !bit;
                    self.table.unique -= 1;
                    self.table.completed_at_us = None;
                }
            }
        }
        for prefix in announced {
            if let Some(index) = base_prefix_index(*prefix, total) {
                self.table.observe(index, at_us);
            }
        }
        if eor && self.eor_us.is_none() {
            self.eor_us = Some(at_us);
        }
        if self.complete_us.is_none() {
            if let Some(table) = self.table.completed_at_us {
                self.complete_us = if self.require_eor {
                    self.eor_us.map(|eor| eor.max(table))
                } else {
                    Some(table)
                };
            }
        }
    }
}

/// A live stub session: its outbound channel plus the reader/writer task
/// handles, so flapstorm can hard-close the socket by aborting both tasks
/// (dropping both split halves closes the fd).
struct Stub {
    tx: mpsc::Sender<Outbound>,
    reader: tokio::task::JoinHandle<Result<(), String>>,
    writer: tokio::task::JoinHandle<Result<(), String>>,
    refreshes: Arc<Mutex<tokio::task::JoinSet<()>>>,
}

struct Outbound {
    message: Message,
    replay: Option<ReplayWrite>,
}

struct ReplayWrite {
    ipv6: bool,
    nlri: u32,
    last: bool,
}

impl From<Message> for Outbound {
    fn from(message: Message) -> Self {
        Self {
            message,
            replay: None,
        }
    }
}

/// Finish only after measurement/evidence has completed. Every peer receives
/// Cease before any reader is joined, so slow drain cannot strand another
/// peer's live writer. A single deadline bounds the entire fleet.
async fn finish_fleet(
    stubs: Vec<Stub>,
    churn_tasks: Vec<tokio::task::JoinHandle<()>>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut errors = Vec::new();
    for task in &churn_tasks {
        task.abort();
    }
    for task in churn_tasks {
        if let Err(error) = task.await {
            if !error.is_cancelled() {
                errors.push(format!("churn task: {error}"));
            }
        }
    }
    for (i, stub) in stubs.iter().enumerate() {
        let cease = Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            bytes::Bytes::new(),
        ));
        match tokio::time::timeout_at(deadline, stub.tx.send(cease.into())).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => errors.push(format!("stub {i} writer channel closed")),
            Err(_) => {
                errors.push(format!("fleet finish timed out sending Cease to stub {i}"));
                break;
            }
        }
    }
    let mut tasks = Vec::new();
    let mut refreshes = Vec::new();
    for (i, stub) in stubs.into_iter().enumerate() {
        tasks.push((i, "reader", stub.reader));
        tasks.push((i, "writer", stub.writer));
        refreshes.push(stub.refreshes);
    }
    while let Some((i, kind, mut task)) = tasks.pop() {
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => errors.push(format!("stub {i} {kind}: {error}")),
            Ok(Err(error)) => errors.push(format!("stub {i} {kind} task: {error}")),
            Err(_) => {
                errors.push(format!("fleet finish timed out draining stub {i} {kind}"));
                task.abort();
                for (_, _, remaining) in &tasks {
                    remaining.abort();
                }
                let _ = task.await;
                for (_, _, remaining) in tasks.drain(..) {
                    let _ = remaining.await;
                }
                break;
            }
        }
    }
    // Readers can no longer spawn responses. Take ownership before awaiting;
    // channel closure/abort ends every remaining refresh sender.
    for refreshes in refreshes {
        let mut refreshes = std::mem::take(&mut *refreshes.lock().unwrap());
        refreshes.abort_all();
        while let Some(result) = refreshes.join_next().await {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    errors.push(format!("refresh task: {error}"));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

async fn finish_or_exit(stubs: Vec<Stub>, churn_tasks: Vec<tokio::task::JoinHandle<()>>) {
    // Sessions now close one by one, and the rest see each source leave.
    flagship::CLOSING.store(true, Ordering::Release);
    if let Err(error) = finish_fleet(stubs, churn_tasks, FLEET_FINISH_TIMEOUT).await {
        eprintln!("FAIL: final BGP fleet cleanup failed: {error}");
        std::process::exit(1);
    }
}

#[derive(Default)]
struct GenerationProgress {
    export_pair: Option<u32>,
    /// A latched integrity error: a wrong export-pair tag, or a route RS
    /// control communities withhold from this observer. Checked during the
    /// reload, before the next reset, and after the final teardown.
    pair_error: Option<String>,
    /// Sorted base indices RS control communities withhold from this
    /// observer (`RELOADSTALL_RS_CONTROL_TAG_SHARE`); empty otherwise.
    withheld: Vec<usize>,
    /// Withheld routes delivered since the last reset.
    withheld_delivered: u64,
    seen: Vec<u64>,
    /// Every base prefix observed with the active generation marker BEFORE
    /// own-announcement exclusion — the LAN-892 received view. With overlap,
    /// per-client-best delivers runner-up paths for prefixes the observer
    /// itself announces; those are excluded from completion but must still be
    /// evidenced for the received-view delta.
    received: Vec<u64>,
    unique: u64,
    target: u64,
    excluded_start: usize,
    excluded_end: usize,
    /// Sorted extra own-announced indices (overlap second-announcer role),
    /// excluded from completion alongside the contiguous own slice.
    excluded_extra: Vec<usize>,
    completed_at_us: Option<u64>,
    first_marker_base_at_us: Option<u64>,
    /// Filtering shape: sorted base indices the active generation must
    /// WITHDRAW at this observer (never counted toward `unique`). Empty in
    /// every permit-set-preserving generation and in flap/convergence arms.
    filtered: Vec<usize>,
    /// Bitmap over `filtered` positions of the withdrawals seen so far.
    filtered_seen: Vec<u64>,
    filtered_withdrawn: u64,
    /// Failover arm only: bitmap over base indices whose completion is the
    /// alternate's announcement; every other armed index completes on a
    /// withdrawal. Empty outside `FLAP_TRACK_FAILOVER`.
    announce_expected: Vec<u64>,
    /// Named prefixes delivered WITH the generation marker: the filter did
    /// not apply. Fails the reload.
    filtered_leaked: u64,
    /// Withdrawals of base prefixes outside the named set while armed:
    /// bystander damage. Fails the reload.
    bystander_withdrawn: u64,
    /// Repeated withdrawals of an already-withdrawn named prefix: wasteful,
    /// published, not failed.
    duplicate_withdrawn: u64,
}

/// A pair error latched after reload `r`'s last progress check: the trackers
/// stay armed through the cycle quiesce, until the next reset or exit.
fn latched_pair_error(observers: &[Obs], r: u32) -> Option<String> {
    observers.iter().enumerate().find_map(|(i, obs)| {
        [("ipv4", &obs.generation), ("ipv6", &obs.generation6)]
            .into_iter()
            .find_map(|(family, generation)| {
                let error = generation.lock().unwrap().pair_error.clone()?;
                Some(format!("FAIL: reload {r} observer {i} {family}: {error}"))
            })
    })
}

/// The final cycle's check, once the fleet is down and nothing can latch.
fn exit_on_latched_pair_error(observers: &[Obs], reloads: u32) {
    if let Some(error) = latched_pair_error(observers, reloads) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

impl GenerationProgress {
    fn reset(&mut self, total_prefixes: u32, target: u64, excluded_start: u32, excluded_len: u32) {
        self.export_pair = None;
        self.pair_error = None;
        self.withheld.clear();
        self.withheld_delivered = 0;
        self.seen.clear();
        self.seen
            .resize(usize::try_from(total_prefixes).unwrap().div_ceil(64), 0);
        self.received.clear();
        self.received.resize(self.seen.len(), 0);
        self.unique = 0;
        self.target = target;
        self.excluded_start = usize::try_from(excluded_start).unwrap();
        self.excluded_end = usize::try_from(excluded_start + excluded_len).unwrap();
        self.excluded_extra.clear();
        self.completed_at_us = None;
        self.first_marker_base_at_us = None;
        self.filtered.clear();
        self.filtered_seen.clear();
        self.filtered_withdrawn = 0;
        self.announce_expected.clear();
        self.filtered_leaked = 0;
        self.bystander_withdrawn = 0;
        self.duplicate_withdrawn = 0;
    }

    fn is_excluded(&self, prefix_index: usize) -> bool {
        (self.excluded_start..self.excluded_end).contains(&prefix_index)
            || self.excluded_extra.binary_search(&prefix_index).is_ok()
    }

    /// Filtering shape: the named base indices this generation must
    /// withdraw here. Own-announced indices are dropped (the daemon never
    /// advertised them to their announcer) and the marker target shrinks to
    /// the bystanders. Call after `reset` and `exclude_extra`.
    fn set_filtered(&mut self, filtered: &[u32]) {
        self.filtered = filtered
            .iter()
            .map(|&idx| idx as usize)
            .filter(|&idx| !self.is_excluded(idx))
            .collect();
        self.filtered.sort_unstable();
        self.filtered.dedup();
        self.filtered_seen = vec![0; self.filtered.len().div_ceil(64)];
        self.target = self.target.saturating_sub(self.filtered.len() as u64);
    }

    /// Completion needs every bystander with the marker AND every named
    /// prefix withdrawn; the first instant both hold is the completion.
    fn maybe_complete(&mut self, t_us: u64) {
        if self.unique >= self.target
            && self.filtered_withdrawn >= self.filtered.len() as u64
            && self.completed_at_us.is_none()
        {
            self.completed_at_us = Some(t_us);
        }
    }

    /// A base-space withdrawal while armed: a named prefix advances the
    /// filtering completion (once); anything else is bystander damage.
    fn observe_withdrawn(&mut self, prefix_index: usize, t_us: u64) {
        if self.is_excluded(prefix_index) {
            return;
        }
        let Ok(position) = self.filtered.binary_search(&prefix_index) else {
            self.bystander_withdrawn += 1;
            return;
        };
        let slot = &mut self.filtered_seen[position / 64];
        let bit = 1u64 << (position % 64);
        if *slot & bit != 0 {
            self.duplicate_withdrawn += 1;
            return;
        }
        *slot |= bit;
        self.filtered_withdrawn += 1;
        self.maybe_complete(t_us);
    }

    /// Exclude prefixes the observer never depends on receiving (overlap
    /// extras it announces itself, or routes RS control communities withhold
    /// from it) from completion, shrinking the target to match. Call after
    /// `reset`; each list must be disjoint from the own slice and from any
    /// list added before it.
    fn exclude_extra(&mut self, extra: &[u32]) {
        self.excluded_extra
            .extend(extra.iter().map(|&idx| idx as usize));
        self.excluded_extra.sort_unstable();
        self.target = self.target.saturating_sub(extra.len() as u64);
    }

    /// Routes RS control communities withhold from this observer: excluded
    /// from completion, and any delivery latches `pair_error`. Call after
    /// `reset`.
    fn withhold(&mut self, withheld: &[u32]) {
        self.exclude_extra(withheld);
        self.withheld = withheld.iter().map(|&idx| idx as usize).collect();
    }

    /// Failover arm: count `prefix_index` only when the event direction is
    /// the one this observer expects for it (an alternate's announcement,
    /// or a withdrawal when the prefix has no alternate or the alternate is
    /// this observer's own route).
    fn observe_failover(&mut self, prefix_index: usize, withdrawn: bool, t_us: u64) {
        let expects_announce = self
            .announce_expected
            .get(prefix_index / 64)
            .is_some_and(|word| word & (1u64 << (prefix_index % 64)) != 0);
        if expects_announce != withdrawn {
            self.observe(prefix_index, t_us);
        }
    }

    fn observe_generation_rows(
        &mut self,
        expected_community: u32,
        communities: &[u32],
        mut base_indices: impl Iterator<Item = usize>,
        t_us: u64,
    ) {
        if expected_community == 0 || !communities.contains(&expected_community) {
            return;
        }
        if let Some(pair) = self.export_pair {
            let pair_tags = communities
                .iter()
                .copied()
                .filter(|c| c >> 16 == 65_401)
                .map(|c| c & 0xffff);
            let expected = (pair != 0).then_some(pair);
            let mut tags = pair_tags.clone();
            if tags.next() != expected || tags.any(|tag| Some(tag) != expected) {
                if let Some(index) = base_indices.next() {
                    self.pair_error.get_or_insert_with(|| format!(
                        "base index {index} expected export pair {pair}, received 65401:* values {:?}", pair_tags.collect::<Vec<_>>()
                    ));
                }
                return;
            }
        }
        for index in base_indices {
            self.observe(index, t_us);
        }
    }

    fn observe(&mut self, prefix_index: usize, t_us: u64) {
        if let Some(slot) = self.received.get_mut(prefix_index / 64) {
            *slot |= 1u64 << (prefix_index % 64);
        }
        if self.withheld.binary_search(&prefix_index).is_ok() {
            self.withheld_delivered += 1;
            self.pair_error.get_or_insert_with(|| {
                format!("base index {prefix_index} delivered despite RS control communities withholding it")
            });
            return;
        }
        if self.is_excluded(prefix_index) {
            return;
        }
        if self.filtered.binary_search(&prefix_index).is_ok() {
            // A named prefix carrying the marker means the filter did not
            // apply; it never advances completion.
            self.filtered_leaked += 1;
            return;
        }
        let word = prefix_index / 64;
        let bit = 1u64 << (prefix_index % 64);
        let Some(slot) = self.seen.get_mut(word) else {
            return;
        };
        if *slot & bit != 0 {
            return;
        }
        if self.first_marker_base_at_us.is_none() {
            self.first_marker_base_at_us = Some(t_us);
        }
        *slot |= bit;
        self.unique += 1;
        self.maybe_complete(t_us);
    }
}

struct Ctx {
    t0: Instant,
    converged_rejoin: bool,
    rejoin_require_eor: bool,
    n_peers: u32,
    // Uniform IPv4-only modes retain their historical per-member size.
    per_peer: u32,
    totals: [u32; 2],
    // Armed for the control window and a dual-stack reload; timestamps follow successful socket writes.
    churn_writes: Mutex<Option<Vec<(u64, u8)>>>,
    daemon: SocketAddr,
    obs: Vec<Obs>,
    /// Per-stub extra announced base indices beyond the contiguous own slice
    /// (`RELOADSTALL_OVERLAP_FILE`, the LAN-892 overlap dimension). Empty
    /// vectors when overlap is off — the historical disjoint shape.
    extras: Vec<Vec<u32>>,
    /// Daemon UPDATEs the stub failed to decode — a daemon defect that
    /// invalidates the run (see the reader and the exit check in `main`).
    parse_errors: AtomicU64,
    /// Total churner flap messages sent (one announce or withdraw each) —
    /// the soak churn-cycle accounting. Unread outside the iBGP-RR soak.
    churn_cycles: AtomicU64,
    /// Reader per-UPDATE event recording. Disabled for the iBGP-RR hold
    /// window: gap stats are not consumed there, and 24 h of events at
    /// churn cadence across 1000 observers would exhaust host memory.
    record_events: AtomicBool,
    /// `RELOADSTALL_UPDATE_WAIT=1`: the whole-run unrelated-UPDATE wait probe.
    wait_probe: Option<update_wait::WaitProbe>,
    pacing: Option<pacing_windows::Fleet>,
    ixp_denied: Vec<u32>,
}

impl Ctx {
    // The last member originates every denied key; its own slice is already excluded.
    fn denied_to(&self, peer: u32) -> &[u32] {
        if peer == self.n_peers - 1 {
            &[]
        } else {
            &self.ixp_denied
        }
    }
}

/// Contiguous disjoint slices: the first remainder members receive one extra.
fn member_slice(total: u32, peers: u32, member: u32) -> (u32, u32) {
    let quotient = total / peers;
    let remainder = total % peers;
    (
        member * quotient + member.min(remainder),
        quotient + u32::from(member < remainder),
    )
}

fn family_totals(
    total: u32,
    peers: u32,
    dual: bool,
    ipv4: Option<u32>,
) -> Result<[u32; 2], &'static str> {
    if !dual {
        if ipv4.is_some() {
            return Err("RELOADSTALL_IPV4_PREFIXES requires RELOADSTALL_DUALSTACK");
        }
        if !total.is_multiple_of(peers) {
            return Err("total must divide evenly");
        }
        return Ok([total, 0]);
    }
    if ipv4.is_none() && !total.is_multiple_of(2) {
        return Err(
            "equal dual-stack total must be even; set RELOADSTALL_IPV4_PREFIXES for an exact mix",
        );
    }
    let v4 = ipv4.unwrap_or(total / 2);
    let v6 = total
        .checked_sub(v4)
        .ok_or("IPv4 count exceeds total prefixes")?;
    if v4 < peers || v6 < peers {
        return Err("both families must contain at least one base prefix per member");
    }
    Ok([v4, v6])
}

/// Classify only the dedicated churn blocks, never base-table or refresh traffic.
fn churn_family(message: &Message, churner: u32) -> u8 {
    let Message::Update(update) = message else {
        return 0;
    };
    let Ok(parsed) = update.parse(true, false, &[]) else {
        return 0;
    };
    let nlri = split_unicast_families(&parsed);
    let v4 = [&nlri.v4_ann, &nlri.v4_wd].iter().any(|prefixes| {
        prefixes
            .iter()
            .copied()
            .eq((0..CHURN_BLOCK).map(|j| churn_prefix(churner, j)))
    });
    let v6 = [&nlri.v6_ann, &nlri.v6_wd].iter().any(|prefixes| {
        prefixes
            .iter()
            .copied()
            .eq((0..CHURN_BLOCK).map(|j| churn_prefix6(churner, j)))
    });
    (u8::from(v4) * FAMILY_V4) | (u8::from(v6) * FAMILY_V6)
}

fn churn_window(
    writes: &[(u64, u8)],
    family: u8,
    start: u64,
    end: u64,
) -> (usize, Option<u64>, Option<u64>) {
    let times: Vec<u64> = writes
        .iter()
        .filter(|&&(t, f)| start <= t && t <= end && f & family != 0)
        .map(|&(t, _)| t)
        .collect();
    (
        times.len(),
        times.iter().min().copied(),
        times.iter().max().copied(),
    )
}

fn now_us(ctx: &Ctx) -> u64 {
    u64::try_from(ctx.t0.elapsed().as_micros()).unwrap()
}

fn wall_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
}

fn stub_addr(i: u32) -> Ipv4Addr {
    Ipv4Addr::new(
        127,
        1,
        u8::try_from(i / 200).unwrap(),
        u8::try_from(i % 200 + 1).unwrap(),
    )
}

fn stub_asn(i: u32) -> u32 {
    64512 + i
}

/// Base-table /24 for global route index (same scheme as rrharness).
fn base_prefix(idx: u32) -> Ipv4Prefix {
    let a = 20 + u8::try_from(idx >> 16).expect("prefix space exhausted");
    let b = u8::try_from((idx >> 8) & 0xff).unwrap();
    let c = u8::try_from(idx & 0xff).unwrap();
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, 0), 24)
}

fn base_prefix_index(prefix: Ipv4Prefix, total_prefixes: u32) -> Option<usize> {
    if prefix.len != 24 {
        return None;
    }
    let [a, b, c, d] = prefix.addr.octets();
    // Lower bound only: the base space starts at 20.0.0.0 and grows one
    // first-octet per 65536 prefixes; the `index < total_prefixes` gate below
    // is the real upper bound (churn 172.16+.x maps to index >= 9.9M and is
    // rejected there). A hardcoded 20..30 octet cap here silently dropped
    // every prefix past index 655359 and wedged the 1M-route shape (LAN-449).
    if d != 0 || a < 20 {
        return None;
    }
    let index = (u32::from(a - 20) << 16) | (u32::from(b) << 8) | u32::from(c);
    (index < total_prefixes).then(|| usize::try_from(index).unwrap())
}

/// COMMUNITIES values as received, whichever Partial flavour the sender used.
/// Peers that set the RFC 4271 Partial bit on transitive attributes decode to
/// `CommunitiesPartial`; matching the bare variant alone read an empty slice
/// and stalled generation tracking against them.
fn observed_communities(attributes: &[PathAttribute]) -> &[u32] {
    attributes
        .iter()
        .find_map(PathAttribute::communities)
        .unwrap_or(&[])
}

fn observe_generation(
    progress: &mut GenerationProgress,
    expected_community: u32,
    communities: &[u32],
    announced: impl IntoIterator<Item = Ipv4Prefix>,
    total_prefixes: u32,
    t_us: u64,
) {
    progress.observe_generation_rows(
        expected_community,
        communities,
        announced
            .into_iter()
            .filter_map(|prefix| base_prefix_index(prefix, total_prefixes)),
        t_us,
    );
}

fn churn_prefix(churner: u32, j: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(
        Ipv4Addr::new(
            172,
            16 + u8::try_from(churner).unwrap(),
            u8::try_from(j).unwrap(),
            0,
        ),
        24,
    )
}

/// IPv6 base-table /48 for global route index: `3001:HHHH:LLLL::/48`
/// (hi = idx >> 16, lo = idx & 0xffff), the dual-stack mirror of
/// [`base_prefix`]'s one-first-octet-per-65536 scheme.
fn base_prefix6(idx: u32) -> Ipv6Prefix {
    let hi = u16::try_from(idx >> 16).expect("prefix space exhausted");
    let lo = u16::try_from(idx & 0xffff).unwrap();
    Ipv6Prefix::new(Ipv6Addr::new(0x3001, hi, lo, 0, 0, 0, 0, 0), 48)
}

fn base_prefix6_index(prefix: Ipv6Prefix, total_prefixes: u32) -> Option<usize> {
    if prefix.len != 48 {
        return None;
    }
    let s = prefix.addr.segments();
    if s[0] != 0x3001 || s[3..] != [0, 0, 0, 0, 0] {
        return None;
    }
    let index = (u32::from(s[1]) << 16) | u32::from(s[2]);
    (index < total_prefixes).then(|| usize::try_from(index).unwrap())
}

/// IPv6 churn block: `3002:<churner>:<j>::/48`, outside the base space.
fn churn_prefix6(churner: u32, j: u32) -> Ipv6Prefix {
    Ipv6Prefix::new(
        Ipv6Addr::new(
            0x3002,
            u16::try_from(churner).unwrap(),
            u16::try_from(j).unwrap(),
            0,
            0,
            0,
            0,
            0,
        ),
        48,
    )
}

/// Synthetic IPv6 next hop for stub `i`: the ULA mirror of the IPv4
/// `10.9.x.y` next hop. Never resolved by anyone.
fn stub_next_hop6(i: u32) -> Ipv6Addr {
    Ipv6Addr::new(
        0xfd09,
        0,
        0,
        0,
        0,
        0,
        u16::try_from(i / 200).unwrap(),
        u16::try_from(i % 200 + 1).unwrap(),
    )
}

/// The IPv6 announcement attributes: [`base_attrs`] minus the IPv4-only
/// NEXT_HOP, plus the MP_REACH carrying the IPv6 next hop and NLRI.
fn announce6_msgs(i: u32, prefixes: &[Ipv6Prefix]) -> Vec<Message> {
    let common: Vec<PathAttribute> = base_attrs(i)
        .into_iter()
        .filter(|attribute| !matches!(attribute, PathAttribute::NextHop(_)))
        .collect();
    prefixes
        .chunks(NLRI6_PER_MSG)
        .map(|chunk| {
            let mut attrs = common.clone();
            attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                Afi::Ipv6,
                IpAddr::V6(stub_next_hop6(i)),
                chunk
                    .iter()
                    .map(|p| NlriEntry {
                        path_id: 0,
                        prefix: Prefix::V6(*p),
                    })
                    .collect(),
            ))));
            Message::Update(UpdateMessage::build(
                &[],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
        })
        .collect()
}

fn withdraw6_msg(prefixes: &[Ipv6Prefix]) -> Message {
    let attrs = [PathAttribute::MpUnreachNlri(Box::new(
        MpUnreachNlri::unicast(
            Afi::Ipv6,
            prefixes
                .iter()
                .map(|p| NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(*p),
                })
                .collect(),
        ),
    ))];
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// The unicast NLRI of one decoded UPDATE split by family: body NLRI and
/// MP_REACH/MP_UNREACH IPv4 unicast (RFC 8950 form) both count as IPv4;
/// MP IPv6 unicast counts as IPv6. Other families are ignored.
#[derive(Default)]
struct UnicastNlri {
    v4_ann: Vec<Ipv4Prefix>,
    v4_wd: Vec<Ipv4Prefix>,
    v6_ann: Vec<Ipv6Prefix>,
    v6_wd: Vec<Ipv6Prefix>,
}

impl UnicastNlri {
    fn families(&self) -> u8 {
        let v4 = !self.v4_ann.is_empty() || !self.v4_wd.is_empty();
        let v6 = !self.v6_ann.is_empty() || !self.v6_wd.is_empty();
        (u8::from(v4) * FAMILY_V4) | (u8::from(v6) * FAMILY_V6)
    }
}

fn split_unicast_families(parsed: &ParsedUpdate) -> UnicastNlri {
    let mut nlri = UnicastNlri {
        v4_ann: parsed.announced.iter().map(|entry| entry.prefix).collect(),
        v4_wd: parsed.withdrawn.iter().map(|entry| entry.prefix).collect(),
        ..UnicastNlri::default()
    };
    for attribute in &parsed.attributes {
        match attribute {
            PathAttribute::MpReachNlri(mp) if mp.safi == Safi::Unicast => {
                for entry in &mp.announced {
                    match entry.prefix {
                        Prefix::V4(prefix) => nlri.v4_ann.push(prefix),
                        Prefix::V6(prefix) => nlri.v6_ann.push(prefix),
                    }
                }
            }
            PathAttribute::MpUnreachNlri(mp) if mp.safi == Safi::Unicast => {
                for entry in &mp.withdrawn {
                    match entry.prefix {
                        Prefix::V4(prefix) => nlri.v4_wd.push(prefix),
                        Prefix::V6(prefix) => nlri.v6_wd.push(prefix),
                    }
                }
            }
            _ => {}
        }
    }
    nlri
}

/// The per-family "one outstanding ROUTE-REFRESH reply" latch.
fn refresh_accounting(observer: &Obs, ipv6: bool) -> &RefreshAccounting {
    if ipv6 {
        &observer.refresh6
    } else {
        &observer.refresh4
    }
}

fn admit_refresh(observer: &Obs, ipv6: bool) -> bool {
    let accounting = refresh_accounting(observer, ipv6);
    accounting.received.fetch_add(1, Ordering::Relaxed);
    if observer.source_replay_blocked.load(Ordering::Acquire) {
        accounting.suppressed.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if accounting.pending.swap(true, Ordering::AcqRel) {
        accounting.suppressed.fetch_add(1, Ordering::Relaxed);
        false
    } else {
        true
    }
}

fn print_refresh_accounting(ctx: &Ctx) {
    for (peer, observer) in ctx.obs.iter().enumerate() {
        for (family, counts) in [("ipv4", &observer.refresh4), ("ipv6", &observer.refresh6)] {
            let received = counts.received.load(Ordering::Relaxed);
            if received == 0 {
                continue;
            }
            println!(
                "route_refresh_accounting,peer={peer},family={family},received={received},suppressed={},completed={},sent_nlri={}",
                counts.suppressed.load(Ordering::Relaxed),
                counts.completed.load(Ordering::Relaxed),
                counts.sent_nlri.load(Ordering::Relaxed),
            );
        }
    }
}

async fn enqueue_replay(
    tx: &mpsc::Sender<Outbound>,
    observer: &Obs,
    ipv6: bool,
    messages: Vec<(Message, u32)>,
) {
    if messages.is_empty() {
        refresh_accounting(observer, ipv6)
            .completed
            .fetch_add(1, Ordering::Relaxed);
    }
    let last = messages.len().saturating_sub(1);
    for (index, (message, nlri)) in messages.into_iter().enumerate() {
        if tx
            .send(Outbound {
                message,
                replay: Some(ReplayWrite {
                    ipv6,
                    nlri,
                    last: index == last,
                }),
            })
            .await
            .is_err()
        {
            break;
        }
    }
    refresh_accounting(observer, ipv6)
        .pending
        .store(false, Ordering::Release);
}

fn observe_generation6(
    progress: &mut GenerationProgress,
    expected_community: u32,
    communities: &[u32],
    announced: &[Ipv6Prefix],
    total_prefixes: u32,
    t_us: u64,
) {
    progress.observe_generation_rows(
        expected_community,
        communities,
        announced
            .iter()
            .filter_map(|&prefix| base_prefix6_index(prefix, total_prefixes)),
        t_us,
    );
}

/// IPv6 slice of the base table owned by stub `i` (dual-stack; no overlap
/// dimension, so this is everything the stub announces in that family).
fn own_slice6(ctx: &Ctx, i: u32) -> Vec<Ipv6Prefix> {
    let (lo, len) = member_slice(ctx.totals[1], ctx.n_peers, i);
    (lo..lo + len).map(base_prefix6).collect()
}

fn base_attrs(i: u32) -> Vec<PathAttribute> {
    base_attrs_for(i, ibgp_rr_asn())
}

/// [`base_attrs`] for an explicit mode (`ibgp_asn` 0 = eBGP), so tests can
/// build iBGP attributes without flipping the process-wide mode static
/// under concurrently running tests.
fn base_attrs_for(i: u32, ibgp_asn: u32) -> Vec<PathAttribute> {
    // Non-loopback synthetic next-hop: the daemon rejects 127/8
    // NEXT_HOP with UPDATE error subcode 8. Route-server mode passes
    // it through untouched; RR mode reflects it unchanged (no next-hop
    // resolution requirement — ORR interior cost is opt-in only);
    // observers never resolve it.
    let next_hop = PathAttribute::NextHop(Ipv4Addr::new(
        10,
        9,
        u8::try_from(i / 200).unwrap(),
        u8::try_from(i % 200 + 1).unwrap(),
    ));
    if ibgp_asn != 0 {
        // iBGP origination: EMPTY AS_PATH (locally-originated inside the
        // shared AS) plus LOCAL_PREF, mandatory-by-convention on iBGP
        // UPDATEs (the daemon's inbound validator mandates only
        // ORIGIN+AS_PATH, but real iBGP speakers always attach it).
        return vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            next_hop,
            PathAttribute::LocalPref(100),
        ];
    }
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![stub_asn(i)])],
        }),
        next_hop,
    ]
}

/// Overlap alternates lose the initial best-path tie-break (flapstorm
/// failover shape): their extra announcements carry the stub's ASN twice,
/// so the owning member's single-hop path stays best until it goes away.
/// Set once in `main`; off reproduces the LAN-892 reload overlap exactly.
static ALTERNATE_PREPEND: AtomicBool = AtomicBool::new(false);

fn announce_msgs(i: u32, prefixes: &[Ipv4Prefix]) -> Vec<Message> {
    announce_msgs_with(i, &base_attrs(i), prefixes)
}

/// Every announcement stub `i` makes: its own slice, then its overlap extras
/// (prepended when [`ALTERNATE_PREPEND`] is set).
fn announced_msgs(ctx: &Ctx, i: u32) -> Vec<Message> {
    if let Some(tags) = rs_control_tags::TAGS.get() {
        return tags
            .announcements(ctx, i)
            .into_iter()
            .map(|(message, _)| message)
            .collect();
    }
    if !ALTERNATE_PREPEND.load(Ordering::Relaxed) {
        return announce_msgs(i, &announced_prefixes(ctx, i));
    }
    let mut messages = announce_msgs(i, &own_slice(ctx, i));
    let mut attrs = base_attrs(i);
    for attribute in &mut attrs {
        if let PathAttribute::AsPath(path) = attribute {
            path.segments = vec![AsPathSegment::AsSequence(vec![stub_asn(i), stub_asn(i)])];
        }
    }
    let extras: Vec<Ipv4Prefix> = ctx.extras[i as usize]
        .iter()
        .copied()
        .map(base_prefix)
        .collect();
    messages.extend(announce_msgs_with(i, &attrs, &extras));
    messages
}

/// Attach the generator's chunk sizes so the writer can count successful
/// replay writes without decoding the UPDATE it just encoded.
fn replay_messages(ctx: &Ctx, i: u32, ipv6: bool) -> Vec<(Message, u32)> {
    if let (false, Some(tags)) = (ipv6, rs_control_tags::TAGS.get()) {
        return tags.announcements(ctx, i);
    }
    if ipv6 && flagship::enabled() {
        return if i == flagship::V6_SOURCE {
            announce6_msgs(i, &[base_prefix6(0)])
                .into_iter()
                .map(|msg| (msg, 1))
                .collect()
        } else {
            Vec::new()
        };
    }
    let (messages, sizes): (Vec<_>, Vec<_>) = if ipv6 {
        let prefixes = own_slice6(ctx, i);
        (
            announce6_msgs(i, &prefixes),
            prefixes
                .chunks(NLRI6_PER_MSG)
                .map(|chunk| chunk.len())
                .collect(),
        )
    } else {
        let mut sizes = Vec::new();
        let per_msg = nlri_packing(i).0;
        if ALTERNATE_PREPEND.load(Ordering::Relaxed) {
            sizes.extend(own_slice(ctx, i).chunks(per_msg).map(|chunk| chunk.len()));
            sizes.extend(
                ctx.extras[i as usize]
                    .chunks(per_msg)
                    .map(|chunk| chunk.len()),
            );
        } else {
            sizes.extend(
                announced_prefixes(ctx, i)
                    .chunks(per_msg)
                    .map(|chunk| chunk.len()),
            );
        }
        (announced_msgs(ctx, i), sizes)
    };
    assert_eq!(messages.len(), sizes.len(), "replay packing changed");
    messages
        .into_iter()
        .zip(sizes)
        .map(|(message, count)| (message, count as u32))
        .collect()
}

/// Stub `i`'s announce UPDATEs carrying `attrs`, packed per [`nlri_packing`].
fn announce_msgs_with(i: u32, attrs: &[PathAttribute], prefixes: &[Ipv4Prefix]) -> Vec<Message> {
    let (per_msg, distinct_med) = nlri_packing(i);
    announce_msgs_packed(attrs, prefixes, per_msg, distinct_med)
}

/// One announce UPDATE per `per_msg` prefixes; `distinct_med` gives each
/// UPDATE its own MED (its index) so attributes differ between UPDATEs.
fn announce_msgs_packed(
    base: &[PathAttribute],
    prefixes: &[Ipv4Prefix],
    per_msg: usize,
    distinct_med: bool,
) -> Vec<Message> {
    prefixes
        .chunks(per_msg)
        .enumerate()
        .map(|(index, chunk)| {
            let mut attrs = base.to_vec();
            if distinct_med {
                attrs.push(PathAttribute::Med(u32::try_from(index).unwrap()));
            }
            let entries: Vec<Ipv4NlriEntry> = chunk
                .iter()
                .map(|p| Ipv4NlriEntry {
                    path_id: 0,
                    prefix: *p,
                })
                .collect();
            Message::Update(UpdateMessage::build(
                &entries,
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
        })
        .collect()
}

fn withdraw_msg(prefixes: &[Ipv4Prefix]) -> Message {
    let entries: Vec<Ipv4NlriEntry> = prefixes
        .iter()
        .map(|p| Ipv4NlriEntry {
            path_id: 0,
            prefix: *p,
        })
        .collect();
    Message::Update(UpdateMessage::build(
        &[],
        &entries,
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// Slice of the base table owned by stub `i`.
fn own_slice(ctx: &Ctx, i: u32) -> Vec<Ipv4Prefix> {
    let (lo, len) = if let Some(fleet) = &ctx.pacing {
        fleet.slice(i)
    } else {
        member_slice(ctx.totals[0], ctx.n_peers, i)
    };
    (lo..lo + len).map(base_prefix).collect()
}

/// Everything stub `i` announces: its own slice plus its overlap
/// second-announcer prefixes (LAN-892; empty extras reproduce the
/// historical disjoint announcements exactly).
fn announced_prefixes(ctx: &Ctx, i: u32) -> Vec<Ipv4Prefix> {
    let mut prefixes = own_slice(ctx, i);
    prefixes.extend(ctx.extras[i as usize].iter().copied().map(base_prefix));
    prefixes
}

/// Parse the generator's overlap allocation (`member<TAB>global prefix index`
/// per line): the extra base prefixes each stub announces beyond its own
/// slice. Rejects out-of-range members and prefixes, own-slice entries
/// (already announced), and duplicates.
fn parse_overlap_file(
    text: &str,
    n_peers: u32,
    total: u32,
    per_peer: u32,
) -> Result<Vec<Vec<u32>>, String> {
    let mut extras = vec![Vec::new(); n_peers as usize];
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let (member, idx) = line
            .split_once('\t')
            .ok_or(format!("overlap line {number}: missing tab separator"))?;
        let member: u32 = member
            .parse()
            .map_err(|_| format!("overlap line {number}: invalid member index"))?;
        let idx: u32 = idx
            .parse()
            .map_err(|_| format!("overlap line {number}: invalid prefix index"))?;
        if member >= n_peers {
            return Err(format!(
                "overlap line {number}: member {member} out of range"
            ));
        }
        if idx >= total {
            return Err(format!(
                "overlap line {number}: prefix index {idx} out of range"
            ));
        }
        if idx / per_peer == member {
            return Err(format!(
                "overlap line {number}: prefix {idx} is in member {member}'s own slice"
            ));
        }
        let list: &mut Vec<u32> = &mut extras[member as usize];
        if list.contains(&idx) {
            return Err(format!(
                "overlap line {number}: duplicate ({member}, {idx})"
            ));
        }
        list.push(idx);
    }
    for list in &mut extras {
        list.sort_unstable();
    }
    Ok(extras)
}

/// Dump every observer's LAN-892 received view (final-generation base
/// prefixes seen, before own-announcement exclusion) as
/// `observer<TAB>missing_count<TAB>comma-joined missing indices`.
fn write_received_view(ctx: &Ctx, path: &Path) -> std::io::Result<()> {
    let total = usize::try_from(ctx.n_peers * ctx.per_peer).unwrap();
    let mut out = format!(
        "received_view_v1\ttotal={}\tpeers={}\n",
        ctx.n_peers * ctx.per_peer,
        ctx.n_peers
    );
    for (i, observer) in ctx.obs.iter().enumerate() {
        let generation = observer.generation.lock().unwrap();
        let missing: Vec<String> = (0..total)
            .filter(|&idx| {
                generation
                    .received
                    .get(idx / 64)
                    .is_none_or(|slot| slot & (1u64 << (idx % 64)) == 0)
            })
            .map(|idx| idx.to_string())
            .collect();
        out.push_str(&format!("{i}\t{}\t{}\n", missing.len(), missing.join(",")));
    }
    std::fs::write(path, out)
}

enum StubOpenError {
    Retryable(String),
    Fatal(String),
}

/// Multiprotocol capabilities the daemon's OPEN must carry for a session
/// to count: both unicast families in dual-stack mode, else none checked
/// (the frozen IPv4-only contract never inspected the peer OPEN).
fn required_families(dualstack: bool) -> &'static [(Afi, Safi)] {
    if dualstack {
        &[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
    } else {
        &[]
    }
}

/// The first configured family the peer OPEN failed to negotiate, if any.
fn missing_family(open: &OpenMessage, required: &[(Afi, Safi)]) -> Option<(Afi, Safi)> {
    required.iter().copied().find(|&(afi, safi)| {
        !open
            .capabilities
            .contains(&Capability::MultiProtocol { afi, safi })
    })
}

/// Socket options a stub applies before connecting.
#[derive(Clone, Copy, Default)]
struct StubSocket {
    flagship_peer: Option<u32>,
    receive_buffer: Option<usize>,
    require_extended: bool,
    /// Clamps the stub's own send segments (`TCP_MAXSEG`).
    segment_size: Option<u32>,
}

async fn open_stub_stream(
    daemon: SocketAddr,
    local: Ipv4Addr,
    open: &[u8],
    keepalive: &[u8],
    required: &[(Afi, Safi)],
    options: StubSocket,
) -> Result<(TcpStream, Instant), StubOpenError> {
    let sock = TcpSocket::new_v4().map_err(|e| StubOpenError::Fatal(format!("socket: {e}")))?;
    if let Some(bytes) = options.receive_buffer {
        socket2::SockRef::from(&sock)
            .set_recv_buffer_size(bytes)
            .map_err(|e| StubOpenError::Fatal(format!("receive buffer: {e}")))?;
    }
    if let Some(mss) = options.segment_size {
        socket2::SockRef::from(&sock)
            .set_tcp_mss(mss)
            .map_err(|e| StubOpenError::Fatal(format!("segment size: {e}")))?;
    }
    if std::env::var("RELOADSTALL_GTSM").as_deref() == Ok("1") {
        socket2::SockRef::from(&sock)
            .set_ttl_v4(255)
            .map_err(|e| StubOpenError::Fatal(format!("GTSM TTL: {e}")))?;
    }
    sock.bind(SocketAddr::new(local.into(), 0))
        .map_err(|e| StubOpenError::Fatal(format!("bind {local}: {e}")))?;
    let mut stream = sock
        .connect(daemon)
        .await
        .map_err(|e| StubOpenError::Retryable(format!("connect from {local}: {e}")))?;
    stream.set_nodelay(true).ok();
    stream
        .write_all(open)
        .await
        .map_err(|e| StubOpenError::Retryable(format!("open write: {e}")))?;
    let open_sent = Instant::now();

    // Read the daemon's OPEN. A transport close before OPEN is retryable:
    // peers may accept a socket while an IdleHold timer still owns their FSM.
    // Protocol failures remain fatal so retries cannot hide bad wire behavior.
    let mut buf = BytesMut::with_capacity(4096);
    loop {
        match peek_message_length(&buf, MAX_MESSAGE_LEN) {
            Ok(Some(total)) if buf.len() >= usize::from(total) => {
                let mut b = buf.split_to(usize::from(total)).freeze();
                match decode_message(&mut b, MAX_MESSAGE_LEN) {
                    Ok(Message::Open(peer_open)) => {
                        if options
                            .flagship_peer
                            .is_some_and(|i| !flagship::negotiated(i, &peer_open))
                        {
                            return Err(StubOpenError::Fatal(format!(
                                "flagship capability mismatch: {peer_open:?}"
                            )));
                        }
                        // An un-negotiated family is fatal, not retryable:
                        // its delivery could never be observed, so the run
                        // must not pretend the session counts.
                        if options.require_extended
                            && !peer_open
                                .capabilities
                                .contains(&Capability::ExtendedMessage)
                        {
                            return Err(StubOpenError::Fatal(
                                "extended interop source missing peer capability".into(),
                            ));
                        }
                        if let Some((afi, safi)) = missing_family(&peer_open, required) {
                            return Err(StubOpenError::Fatal(format!(
                                "peer OPEN did not negotiate {afi:?}/{safi:?} (empty family)"
                            )));
                        }
                        break;
                    }
                    Ok(Message::Notification(n)) => {
                        return Err(StubOpenError::Fatal(format!(
                            "NOTIFICATION during open: {:?}/{}",
                            n.code, n.subcode
                        )));
                    }
                    Ok(_) => continue, // tolerate keepalives etc.
                    Err(e) => {
                        return Err(StubOpenError::Fatal(format!("decode during open: {e}")));
                    }
                }
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                return Err(StubOpenError::Fatal(format!(
                    "invalid frame during open: {error}"
                )));
            }
        }
        // Do not consume a coalesced first table or EOR after the OPEN.
        let mut tmp = [0u8; 4096];
        let size = if options.flagship_peer.is_some() {
            peek_message_length(&buf, MAX_MESSAGE_LEN)
                .unwrap()
                .map_or(HEADER_LEN, usize::from)
                - buf.len()
        } else {
            tmp.len()
        };
        let n = stream
            .read(&mut tmp[..size])
            .await
            .map_err(|e| StubOpenError::Retryable(format!("read: {e}")))?;
        if n == 0 {
            return Err(StubOpenError::Retryable("closed before OPEN".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    stream
        .write_all(keepalive)
        .await
        .map_err(|e| StubOpenError::Retryable(format!("ka write: {e}")))?;
    Ok((stream, open_sent))
}

async fn establish_stream_with_retry(
    daemon: SocketAddr,
    local: Ipv4Addr,
    open: &[u8],
    keepalive: &[u8],
    window: Duration,
    required: &[(Afi, Safi)],
) -> Result<(TcpStream, Instant, u32), String> {
    establish_stream_with_retry_and_receive_buffer(
        daemon,
        local,
        open,
        keepalive,
        window,
        required,
        StubSocket::default(),
    )
    .await
}

async fn establish_stream_with_retry_and_receive_buffer(
    daemon: SocketAddr,
    local: Ipv4Addr,
    open: &[u8],
    keepalive: &[u8],
    window: Duration,
    required: &[(Afi, Safi)],
    options: StubSocket,
) -> Result<(TcpStream, Instant, u32), String> {
    let deadline = Instant::now() + window;
    let mut retries = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "establishment from {local} timed out after {}s",
                window.as_secs()
            ));
        }
        match tokio::time::timeout(
            remaining,
            open_stub_stream(daemon, local, open, keepalive, required, options),
        )
        .await
        {
            Ok(Ok((stream, open_sent))) => return Ok((stream, open_sent, retries)),
            Ok(Err(StubOpenError::Fatal(error))) => return Err(error),
            Ok(Err(StubOpenError::Retryable(error))) => {
                retries += 1;
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(format!("{error} (retried for {}s)", window.as_secs()));
                }
                tokio::time::sleep(remaining.min(Duration::from_millis(500))).await;
            }
            Err(_) => {
                return Err(format!(
                    "establishment from {local} timed out after {}s",
                    window.as_secs()
                ));
            }
        }
    }
}

fn stub_open(i: u32, open_asn: u32, dualstack: bool) -> OpenMessage {
    OpenMessage {
        version: 4,
        // RFC 6793: the legacy two-octet field carries AS_TRANS when the
        // speaker's real ASN does not fit; capability 65 retains that ASN.
        my_as: u16::try_from(open_asn).unwrap_or(AS_TRANS),
        hold_time: HOLD_TIME,
        bgp_identifier: Ipv4Addr::new(
            240,
            1,
            u8::try_from(i / 200).unwrap(),
            u8::try_from(i % 200 + 1).unwrap(),
        ),
        capabilities: {
            let mut capabilities = vec![Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            }];
            if dualstack {
                capabilities.push(Capability::MultiProtocol {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                });
            }
            capabilities.push(Capability::FourOctetAs { asn: open_asn });
            capabilities.push(Capability::RouteRefresh);
            capabilities
        },
    }
}

async fn establish_stub(ctx: Arc<Ctx>, i: u32, rejoin: bool) -> Result<(Stub, u32), String> {
    let local = stub_addr(i);

    // iBGP-RR mode: every stub OPENs with the shared local AS (the
    // daemon's own ASN); otherwise the per-stub eBGP ASN.
    let open_asn = match ibgp_rr_asn() {
        0 => stub_asn(i),
        shared => shared,
    };
    let live = flagship::enabled();
    let mut open = stub_open(i, open_asn, dualstack() || live);
    if live {
        flagship::open(&mut open, i, rejoin);
    }
    let extended = ctx.pacing.as_ref().is_some_and(|f| f.extended_source(i));
    if extended {
        open.capabilities.push(Capability::ExtendedMessage);
    }
    if ctx.converged_rejoin {
        open.capabilities.push(rejoin_gr_capability(rejoin));
    }
    let bytes = encode_message(&Message::Open(open)).map_err(|e| format!("open encode: {e}"))?;
    let ka = encode_message(&Message::Keepalive).unwrap();
    let (stream, open_sent, retries) = establish_stream_with_retry_and_receive_buffer(
        ctx.daemon,
        local,
        &bytes,
        &ka,
        CONNECT_WINDOW,
        required_families(dualstack() || live),
        StubSocket {
            flagship_peer: live.then_some(i),
            // Loopback's 64 KiB segments let the kernel take a whole table. A
            // small window and segment on the two slow readers push their
            // backlog into the daemon's own writer.
            receive_buffer: (live && matches!(i, 1 | 8)).then_some(16 * 1024),
            segment_size: (live && matches!(i, 1 | 8)).then_some(1400),
            require_extended: extended,
        },
    )
    .await?;
    if live {
        *ctx.obs[i as usize].live.lock().unwrap() = flagship::Table::new(&ctx, i, rejoin);
    } else if rejoin {
        let sent_us = u64::try_from(open_sent.duration_since(ctx.t0).as_micros()).unwrap();
        *ctx.obs[i as usize].rejoin.lock().unwrap() = Some(RejoinProgress::new(&ctx, i, sent_us));
    }
    ctx.obs[i as usize]
        .established
        .store(true, Ordering::Relaxed);

    let track_rejoin = !live && (rejoin || ctx.converged_rejoin);
    Ok((start_stub(ctx, i, stream, track_rejoin), retries))
}

fn rejoin_gr_capability(restart_state: bool) -> Capability {
    Capability::GracefulRestart {
        restart_state,
        notification: false,
        restart_time: REJOIN_GR_SECS,
        families: vec![GracefulRestartFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
        }],
    }
}

fn start_stub(ctx: Arc<Ctx>, i: u32, stream: TcpStream, track_rejoin: bool) -> Stub {
    let limit = if ctx.pacing.as_ref().is_some_and(|f| f.extended_source(i)) {
        rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
    } else {
        MAX_MESSAGE_LEN
    };
    let (tx, mut tx_rx) = mpsc::channel::<Outbound>(256);
    let (mut reader, mut writer) = stream.into_split();
    let refreshes = Arc::new(Mutex::new(tokio::task::JoinSet::new()));

    // Writer task: outbound messages + periodic keepalive. A final Cease
    // drains queued messages, half-closes TCP, and stops keepalives while
    // the reader continues consuming the daemon's pending output to EOF.
    let writer_ctx = Arc::clone(&ctx);
    let writer_handle = tokio::spawn(async move {
        let result = async {
            let mut ka_tick = tokio::time::interval(Duration::from_secs(u64::from(HOLD_TIME) / 3));
            ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ka_tick.tick().await;
            loop {
                tokio::select! {
                    Some(outbound) = tx_rx.recv() => {
                        let msg = outbound.message;
                        let bytes = rustbgpd_wire::encode_message_with_limit(&msg, limit).map_err(|e| format!("encode: {e}"))?;
                        writer.write_all(&bytes).await.map_err(|e| format!("write: {e}"))?;
                        if let Some(replay) = outbound.replay {
                            let counts = refresh_accounting(&writer_ctx.obs[i as usize], replay.ipv6);
                            counts.sent_nlri.fetch_add(u64::from(replay.nlri), Ordering::Relaxed);
                            counts.sent_messages.fetch_add(1, Ordering::Relaxed);
                            counts.sent_markers.fetch_add(u64::from(replay.nlri == 0), Ordering::Relaxed);
                            counts.sent_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            if replay.last {
                                counts.completed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if matches!(msg, Message::Notification(_)) {
                            writer.shutdown().await.map_err(|e| format!("shutdown: {e}"))?;
                            return Ok(());
                        }
                        if let Some(churner) = churner_index(writer_ctx.n_peers, i) {
                            let written_at = now_us(&writer_ctx);
                            if flagship::enabled() || writer_ctx.churn_writes.lock().unwrap().is_some() {
                                let family = churn_family(&msg, churner);
                                if family != 0 {
                                    if flagship::enabled() {
                                        writer_ctx.churn_cycles.fetch_add(1, Ordering::Relaxed);
                                    }
                                    if let Some(writes) = writer_ctx.churn_writes.lock().unwrap().as_mut() {
                                        writes.push((written_at, family));
                                    }
                                }
                            }
                        }
                    }
                    _ = ka_tick.tick() => {
                        let bytes = encode_message(&Message::Keepalive).unwrap();
                        writer.write_all(&bytes).await.map_err(|e| format!("keepalive write: {e}"))?;
                    }
                }
            }
        }.await;
        writer_ctx.obs[i as usize]
            .established
            .store(false, Ordering::Relaxed);
        result
    });

    // Reader task: frame, decode, record UPDATE arrivals, answer
    // ROUTE_REFRESH by re-sending the base slice.
    let tx_for_reader = tx.clone();
    let rctx = Arc::clone(&ctx);
    let reader_refreshes = Arc::clone(&refreshes);
    let mut reader_control = ctx.obs[i as usize].reader_pacing.subscribe();
    let reader_handle = tokio::spawn(async move {
        let mut frame = BytesMut::with_capacity(1 << 16);
        let mut tmp = vec![0u8; 1 << 16];
        let mut pacing = *reader_control.borrow_and_update();
        let mut next_read = tokio::time::Instant::now();
        let mut pause_pending = !pacing.pause.is_zero();
        rctx.obs[i as usize]
            .reader_pacing_applied
            .store(pacing.round, Ordering::Release);
        loop {
            let read = tokio::select! {
                biased;
                changed = reader_control.changed() => {
                    changed.expect("observer owns the reader control sender");
                    pacing = *reader_control.borrow_and_update();
                    next_read = tokio::time::Instant::now();
                    pause_pending = !pacing.pause.is_zero();
                    rctx.obs[i as usize].reader_pacing_applied.store(pacing.round, Ordering::Release);
                    continue;
                }
                result = async {
                    if !pacing.delay.is_zero() {
                        tokio::time::sleep_until(next_read).await;
                        if flagship::enabled() {
                            // The first bytes may be just BoRR. Re-sample without
                            // consuming them until a stopped reader has a backlog.
                            loop {
                                let bytes = reader.peek(&mut tmp).await?;
                                if bytes == 0 {
                                    return Ok(0);
                                }
                                if pacing.bytes != 0 || bytes > 128 {
                                    rctx.obs[i as usize].backlog.fetch_max(bytes as u32, Ordering::Release);
                                    if pacing.bytes == 0 {
                                        std::future::pending::<()>().await;
                                    }
                                    break;
                                }
                                tokio::time::sleep(pacing.delay).await;
                            }
                        }
                    }
                    reader.read(&mut tmp[..pacing.bytes]).await
                } => result,
            };
            next_read = tokio::time::Instant::now() + pacing.delay;
            let n = match read {
                Ok(0) => {
                    rctx.obs[i as usize]
                        .established
                        .store(false, Ordering::Relaxed);
                    return if frame.is_empty() {
                        Ok(())
                    } else {
                        Err("EOF in daemon frame".into())
                    };
                }
                Err(error) => {
                    rctx.obs[i as usize]
                        .established
                        .store(false, Ordering::Relaxed);
                    return Err(format!("read: {error}"));
                }
                Ok(n) => n,
            };
            frame.extend_from_slice(&tmp[..n]);
            loop {
                if frame.len() < HEADER_LEN {
                    break;
                }
                let total = match peek_message_length(&frame, limit) {
                    Ok(Some(len)) => usize::from(len),
                    Ok(None) => break,
                    Err(error) => {
                        eprintln!("stub {i} invalid daemon frame: {error}");
                        rctx.parse_errors.fetch_add(1, Ordering::Relaxed);
                        rctx.obs[i as usize]
                            .established
                            .store(false, Ordering::Relaxed);
                        return Err(error.to_string());
                    }
                };
                if frame.len() < total {
                    break;
                }
                let mut mb = frame.split_to(total).freeze();
                let msg = match decode_message(&mut mb, limit) {
                    Ok(m) => m,
                    Err(error) => {
                        eprintln!("stub {i} failed to decode daemon message: {error}");
                        rctx.parse_errors.fetch_add(1, Ordering::Relaxed);
                        rctx.obs[i as usize]
                            .established
                            .store(false, Ordering::Relaxed);
                        return Err(error.to_string());
                    }
                };
                match msg {
                    Message::Update(u) => {
                        let ipv4_eor = u.withdrawn_routes.is_empty()
                            && u.path_attributes.is_empty()
                            && u.nlri.is_empty();
                        // Parse the wire UPDATE once: NLRI, withdrawals, and
                        // attributes all come from the same decode (the earlier
                        // code decoded the NLRI twice, then re-parsed the whole
                        // UPDATE). A decode failure is a daemon defect, so count
                        // it and fail the run rather than silently skipping the
                        // UPDATE — a silent skip looks exactly like the daemon
                        // under-delivery this harness measures.
                        let parsed = match u.parse(true, flagship::add_path(i), &[]) {
                            Ok(p) => p,
                            Err(e) => {
                                eprintln!("stub {i} decode error on daemon UPDATE: {e}");
                                rctx.parse_errors.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        if flagship::enabled() {
                            rctx.obs[i as usize]
                                .live
                                .lock()
                                .unwrap()
                                .apply(&rctx, i, &parsed, ipv4_eor);
                            if ibgp_rr_asn() != 0 && !rctx.record_events.load(Ordering::Relaxed) {
                                continue;
                            }
                        }
                        let [total_prefixes, total_prefixes6] = rctx.totals;
                        let mut nlri = split_unicast_families(&parsed);
                        if let Some(probe) = &rctx.wait_probe {
                            // Members receive the markers; exclude them from fleet inventory.
                            if probe.strip_member_markers(&mut nlri) && nlri.families() == 0 {
                                continue;
                            }
                        }
                        if let Some(fleet) = &rctx.pacing {
                            fleet.record_interop_frame(&nlri, total);
                            if let Err(error) =
                                fleet.observe(i, &nlri, &parsed.attributes, ipv4_eor, now_us(&rctx))
                            {
                                eprintln!("FAIL: pacing receiver {i}: {error}");
                                std::process::exit(1);
                            }
                            continue;
                        }
                        let mut base = 0u32;
                        let mut other =
                            u32::try_from(nlri.v4_wd.len() + nlri.v6_wd.len()).unwrap_or(0);
                        for prefix in &nlri.v4_ann {
                            // Same predicate as generation tracking: a second,
                            // divergent octet-range check here is what capped
                            // base_ann_total at 655360 and hung convergence.
                            if let Some(index) = base_prefix_index(*prefix, total_prefixes) {
                                // Check every frame, even outside the generation/rejoin bitmaps.
                                if rctx
                                    .ixp_denied
                                    .first()
                                    .is_some_and(|&first| index >= first as usize)
                                {
                                    eprintln!(
                                        "FAIL: observer {i} received denied base index {index}"
                                    );
                                    std::process::exit(1);
                                }
                                base += 1;
                            } else {
                                other += 1;
                            }
                        }
                        for prefix in &nlri.v6_ann {
                            if base_prefix6_index(*prefix, total_prefixes6).is_some() {
                                base += 1;
                            } else {
                                other += 1;
                            }
                        }
                        let ob = &rctx.obs[i as usize];
                        let mut t_us = now_us(&rctx);
                        if track_rejoin {
                            if let Some(rejoin) = ob.rejoin.lock().unwrap().as_mut() {
                                rejoin.observe(
                                    &nlri.v4_ann,
                                    &nlri.v4_wd,
                                    ipv4_eor,
                                    total_prefixes,
                                    t_us,
                                );
                            }
                        }
                        if !nlri.v4_ann.is_empty() || !nlri.v6_ann.is_empty() {
                            // Borrow the communities out of the single parse;
                            // clone once only to store the last-seen sample.
                            let communities = observed_communities(&parsed.attributes);
                            let expected = ob.expected_community.load(Ordering::Acquire);
                            if pause_pending
                                && base > 0
                                && expected != 0
                                && communities.contains(&expected)
                            {
                                // Compilation can take minutes. Stop only once
                                // this round's output arrives, before recording
                                // or reading more of it; no tracker lock is held.
                                pause_pending = false;
                                ob.reader_pause_started
                                    .store(pacing.round, Ordering::Release);
                                #[cfg(test)]
                                ob.reader_observed.notify_one();
                                tokio::time::sleep(pacing.pause).await;
                                t_us = now_us(&rctx);
                            }
                            *ob.last_comms.lock().unwrap() = communities.to_vec();
                            if communities.contains(&COMMUNITY_STABLE) {
                                if !nlri.v4_ann.is_empty() {
                                    ob.stable_marker_seen_at_us.store(t_us, Ordering::Release);
                                }
                                if !nlri.v6_ann.is_empty() {
                                    ob.stable_marker6_seen_at_us.store(t_us, Ordering::Release);
                                }
                            }

                            if base > 0 && expected != 0 {
                                {
                                    let mut generation = ob.generation.lock().unwrap();
                                    if ob.expected_community.load(Ordering::Acquire) == expected {
                                        observe_generation(
                                            &mut generation,
                                            expected,
                                            communities,
                                            nlri.v4_ann.iter().copied(),
                                            total_prefixes,
                                            t_us,
                                        );
                                    }
                                }
                                if dualstack() && !nlri.v6_ann.is_empty() {
                                    let mut generation6 = ob.generation6.lock().unwrap();
                                    if ob.expected_community.load(Ordering::Acquire) == expected {
                                        observe_generation6(
                                            &mut generation6,
                                            expected,
                                            communities,
                                            &nlri.v6_ann,
                                            total_prefixes6,
                                            t_us,
                                        );
                                    }
                                }
                            }
                        }
                        // Base-space withdrawals: cumulative per family for the
                        // stable-observer bystander delta, plus the armed
                        // generation's named/bystander/duplicate split.
                        if !nlri.v4_wd.is_empty() || !nlri.v6_wd.is_empty() {
                            let withdrawn4: Vec<usize> = nlri
                                .v4_wd
                                .iter()
                                .filter_map(|p| base_prefix_index(*p, total_prefixes))
                                .collect();
                            let withdrawn6: Vec<usize> = nlri
                                .v6_wd
                                .iter()
                                .filter_map(|p| base_prefix6_index(*p, total_prefixes6))
                                .collect();
                            ob.base_withdrawn
                                .fetch_add(withdrawn4.len() as u64, Ordering::Relaxed);
                            ob.base_withdrawn6
                                .fetch_add(withdrawn6.len() as u64, Ordering::Relaxed);
                            let expected = ob.expected_community.load(Ordering::Acquire);
                            if expected != 0 {
                                if !withdrawn4.is_empty() {
                                    let mut generation = ob.generation.lock().unwrap();
                                    if ob.expected_community.load(Ordering::Acquire) == expected {
                                        for index in withdrawn4 {
                                            generation.observe_withdrawn(index, t_us);
                                        }
                                    }
                                }
                                if dualstack() && !withdrawn6.is_empty() {
                                    let mut generation6 = ob.generation6.lock().unwrap();
                                    if ob.expected_community.load(Ordering::Acquire) == expected {
                                        for index in withdrawn6 {
                                            generation6.observe_withdrawn(index, t_us);
                                        }
                                    }
                                }
                            }
                        }
                        // Feed the armed direction into the shared bitmap, including withdrawals.
                        let flap_mode = ob.flap_mode.load(Ordering::Acquire);
                        if flap_mode == FLAP_TRACK_FAILOVER {
                            let mut generation = ob.generation.lock().unwrap();
                            if ob.flap_mode.load(Ordering::Acquire) == FLAP_TRACK_FAILOVER {
                                for (tracked, withdrawn) in
                                    [(&nlri.v4_wd, true), (&nlri.v4_ann, false)]
                                {
                                    for prefix in tracked {
                                        if let Some(index) =
                                            base_prefix_index(*prefix, total_prefixes)
                                        {
                                            generation.observe_failover(index, withdrawn, t_us);
                                        }
                                    }
                                }
                            }
                        } else if flap_mode != FLAP_OFF {
                            let (tracked, tracked6) = if flap_mode == FLAP_TRACK_WITHDRAWS {
                                (&nlri.v4_wd, &nlri.v6_wd)
                            } else {
                                (&nlri.v4_ann, &nlri.v6_ann)
                            };
                            let mut generation = ob.generation.lock().unwrap();
                            if ob.flap_mode.load(Ordering::Acquire) == flap_mode {
                                for prefix in tracked {
                                    if let Some(index) = base_prefix_index(*prefix, total_prefixes)
                                    {
                                        generation.observe(index, t_us);
                                    }
                                }
                                drop(generation);
                                if dualstack() {
                                    let mut generation6 = ob.generation6.lock().unwrap();
                                    for prefix in tracked6 {
                                        if let Some(index) =
                                            base_prefix6_index(*prefix, total_prefixes6)
                                        {
                                            generation6.observe(index, t_us);
                                        }
                                    }
                                }
                            }
                        }
                        let extras = &rctx.extras[i as usize];
                        if !extras.is_empty() && (!nlri.v4_ann.is_empty() || !nlri.v4_wd.is_empty())
                        {
                            let mut seen = ob.extras_seen.lock().unwrap();
                            seen.resize(extras.len().div_ceil(64), 0);
                            for (prefixes, held) in [(&nlri.v4_wd, false), (&nlri.v4_ann, true)] {
                                for prefix in prefixes {
                                    if let Some(position) =
                                        base_prefix_index(*prefix, total_prefixes).and_then(
                                            |index| extras.binary_search(&(index as u32)).ok(),
                                        )
                                    {
                                        let bit = 1u64 << (position % 64);
                                        if held {
                                            seen[position / 64] |= bit;
                                        } else {
                                            seen[position / 64] &= !bit;
                                        }
                                    }
                                }
                            }
                        }
                        ob.base_ann_total
                            .fetch_add(u64::from(base), Ordering::Relaxed);
                        #[cfg(test)]
                        ob.reader_observed.notify_one();
                        if rctx.record_events.load(Ordering::Relaxed) {
                            ob.events.lock().unwrap().push(Event {
                                t_us,
                                base_ann: base,
                                other,
                                families: nlri.families(),
                            });
                        }
                    }
                    Message::RouteRefresh(refresh) => {
                        if flagship::enabled()
                            && refresh.subtype() != rustbgpd_wire::RouteRefreshSubtype::Normal
                        {
                            rctx.obs[i as usize]
                                .live
                                .lock()
                                .unwrap()
                                .marker(&rctx, i, &refresh);
                            continue;
                        }
                        // Answer off-thread so the reader never blocks on a full
                        // writer channel while the daemon floods us. Bound it to
                        // one outstanding response per peer and family: a refresh
                        // storm must not spawn overlapping full-slice floods that
                        // duplicate announcements and skew the measurement.
                        let ipv6 = (dualstack() || flagship::enabled())
                            && refresh.afi_raw == Afi::Ipv6 as u16;
                        if !admit_refresh(&rctx.obs[i as usize], ipv6) {
                            continue;
                        }
                        let tx = tx_for_reader.clone();
                        let rc = Arc::clone(&rctx);
                        let mut refresh_tasks = reader_refreshes.lock().unwrap();
                        while let Some(result) = refresh_tasks.try_join_next() {
                            if let Err(error) = result {
                                rctx.obs[i as usize]
                                    .established
                                    .store(false, Ordering::Relaxed);
                                return Err(format!("refresh task: {error}"));
                            }
                        }
                        refresh_tasks.spawn(async move {
                            let changed_row =
                                rc.pacing.as_ref().and_then(|f| f.changed_row_messages(i));
                            let mut messages =
                                changed_row.unwrap_or_else(|| replay_messages(&rc, i, ipv6));
                            if rc.pacing.is_some() {
                                // A FIFO end marker lets the controller wait for the RIB to
                                // apply the replay, including identical route announcements.
                                messages.push((withdraw_msg(&[]), 0));
                            }
                            enqueue_replay(&tx, &rc.obs[i as usize], ipv6, messages).await;
                        });
                    }
                    _ => {}
                }
            }
        }
    });

    Stub {
        tx,
        reader: reader_handle,
        writer: writer_handle,
        refreshes,
    }
}

/// Percentile over a sorted slice.
fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

/// Max inter-UPDATE gap (ms) for one observer over [s_us, e_us].
/// Includes the leading gap from s_us to the first event; includes the
/// trailing gap to e_us when `trailing` is set (control windows and the
/// full-fleet reload window, whose stable observers have no completion event).
fn max_gap_ms(ctx: &Ctx, i: usize, s_us: u64, e_us: u64, trailing: bool) -> f64 {
    max_gap_ms_family(ctx, i, s_us, e_us, trailing, None)
}

/// [`max_gap_ms`] restricted to UPDATEs carrying `family` (`FAMILY_V4` /
/// `FAMILY_V6`); `None` counts every UPDATE, the historical instrument.
fn max_gap_ms_family(
    ctx: &Ctx,
    i: usize,
    s_us: u64,
    e_us: u64,
    trailing: bool,
    family: Option<u8>,
) -> f64 {
    let ev = ctx.obs[i].events.lock().unwrap();
    let mut last = s_us;
    let mut max_gap = 0u64;
    for e in ev.iter() {
        if e.t_us < s_us {
            continue;
        }
        if e.t_us > e_us {
            break;
        }
        if family.is_some_and(|bit| e.families & bit == 0) {
            continue;
        }
        max_gap = max_gap.max(e.t_us - last);
        last = e.t_us;
    }
    if trailing {
        max_gap = max_gap.max(e_us.saturating_sub(last));
    }
    max_gap as f64 / 1000.0
}

/// First event time at which every expected unique base prefix was observed
/// with the active policy-generation community marker.
fn completion_us(ctx: &Ctx, i: usize) -> Option<u64> {
    let ipv4 = family_completion_us(ctx, i, false);
    if !dualstack() {
        return ipv4;
    }
    // Dual-stack: the observer completes when its LAST family completes;
    // one family can never stand in for the other.
    Some(ipv4?.max(family_completion_us(ctx, i, true)?))
}

fn family_completion_us(ctx: &Ctx, i: usize, ipv6: bool) -> Option<u64> {
    if ipv6 {
        ctx.obs[i].generation6.lock().unwrap().completed_at_us
    } else {
        ctx.obs[i].generation.lock().unwrap().completed_at_us
    }
}

/// Per-cycle events drain (end of every reload cycle, after its CSV row).
/// A cycle's gap stats consume only its own `[t_hup, reload_end]` window,
/// so events from completed cycles are dead weight — without this the
/// per-observer Vec grows for the entire soak window (the iBGP-RR hold
/// bounds the same growth by disabling recording instead, since nothing
/// consumes gap stats there). `clear()` keeps capacity, so memory stays
/// bounded by the busiest single cycle.
fn drain_cycle_events(obs: &[Obs]) {
    for observer in obs {
        observer.events.lock().unwrap().clear();
    }
}

fn stable_marker_is_fresh(seen_at_us: u64, since_us: u64) -> bool {
    seen_at_us != 0 && seen_at_us >= since_us
}

/// Stable observers with fresh stable-marker evidence in every negotiated
/// family (IPv4 only historically; both families in dual-stack mode).
fn stable_marker_peers_since(ctx: &Ctx, changed_peers: u32, since_us: u64) -> usize {
    ctx.obs
        .iter()
        .skip(changed_peers as usize)
        .filter(|observer| {
            stable_marker_is_fresh(
                observer.stable_marker_seen_at_us.load(Ordering::Acquire),
                since_us,
            ) && (!dualstack()
                || stable_marker_is_fresh(
                    observer.stable_marker6_seen_at_us.load(Ordering::Acquire),
                    since_us,
                ))
        })
        .count()
}

fn stable_marker_peers_since_family(
    ctx: &Ctx,
    changed_peers: u32,
    since_us: u64,
    ipv6: bool,
) -> usize {
    ctx.obs
        .iter()
        .skip(changed_peers as usize)
        .filter(|observer| {
            let seen = if ipv6 {
                &observer.stable_marker6_seen_at_us
            } else {
                &observer.stable_marker_seen_at_us
            };
            stable_marker_is_fresh(seen.load(Ordering::Acquire), since_us)
        })
        .count()
}

fn rss_mib(pid: i32) -> u64 {
    if pid <= 0 {
        // daemon_pid 0: an outer sampler owns RSS; report 0 everywhere.
        return 0;
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse::<u64>()
                .unwrap_or(0)
                / 1024;
        }
    }
    0
}

#[derive(Clone, Copy)]
struct Stats {
    p50: f64,
    p95: f64,
    max: f64,
    n: usize,
}

fn stats_line(label: &str, mut vals: Vec<f64>) -> Stats {
    vals.sort_by(f64::total_cmp);
    let stats = Stats {
        p50: pct(&vals, 0.5),
        p95: pct(&vals, 0.95),
        max: pct(&vals, 1.0),
        n: vals.len(),
    };
    println!(
        "{label}: p50={:.2} p95={:.2} max={:.2} (n={})",
        stats.p50, stats.p95, stats.max, stats.n
    );
    stats
}

/// Progress watchdog for one flapstorm phase: every survivor (observers
/// `first..n_peers`) must complete its armed bitmap; fail loudly when no
/// survivor makes unique-prefix progress for STALL_WINDOW (same discipline
/// as the reload loop — no absolute deadline).
async fn wait_flap_completion(ctx: &Ctx, first: usize, round: u32, phase: &str) {
    let mut last_unique = 0u64;
    let mut last_progress = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if (first..ctx.obs.len()).all(|i| completion_us(ctx, i).is_some()) {
            return;
        }
        let sum: u64 = (first..ctx.obs.len())
            .map(|i| ctx.obs[i].generation.lock().unwrap().unique)
            .sum();
        if sum > last_unique {
            last_unique = sum;
            last_progress = Instant::now();
        } else if last_progress.elapsed() > STALL_WINDOW {
            let done = (first..ctx.obs.len())
                .filter(|&i| completion_us(ctx, i).is_some())
                .count();
            eprintln!(
                "flap {round} {phase} STALLED: no progress for {}s; \
                 survivors complete {done}/{}",
                STALL_WINDOW.as_secs(),
                ctx.obs.len() - first
            );
            for i in (first..ctx.obs.len())
                .filter(|&i| completion_us(ctx, i).is_none())
                .take(10)
            {
                let g = ctx.obs[i].generation.lock().unwrap();
                eprintln!(
                    "flap {round} {phase} observer {i} incomplete: unique={}/{}",
                    g.unique, g.target
                );
            }
            std::process::exit(1);
        }
    }
}

async fn wait_rejoin_completion(ctx: &Ctx, first: u32, end: u32, round: u32) -> Vec<f64> {
    let mut last_unique = 0;
    let mut last_progress = Instant::now();
    loop {
        let mut values = Vec::with_capacity((end - first) as usize);
        let mut unique = 0;
        for (i, obs) in (first..).zip(&ctx.obs[first as usize..end as usize]) {
            let guard = obs.rejoin.lock().unwrap();
            let rejoin = guard.as_ref().expect("rejoin armed before reader");
            unique += rejoin.table.unique;
            if let Some(complete) = rejoin.complete_us {
                let seconds = complete.saturating_sub(rejoin.open_sent_us) as f64 / 1e6;
                if seconds <= 0.0 {
                    eprintln!("FAIL: flap {round} peer {i} rejoin_complete_s is zero");
                    std::process::exit(1);
                }
                values.push(seconds);
            }
        }
        if values.len() == (end - first) as usize {
            return values;
        }
        if unique > last_unique {
            last_unique = unique;
            last_progress = Instant::now();
        } else if last_progress.elapsed() > STALL_WINDOW {
            eprintln!(
                "FAIL: flap {round} rejoin stalled: {}/{} complete",
                values.len(),
                end - first
            );
            std::process::exit(1);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn report_rejoin_completion(ctx: &Ctx, k: u32, round: u32) -> Stats {
    let values = wait_rejoin_completion(ctx, 0, k, round).await;
    for (i, seconds) in values.iter().enumerate() {
        let rejoin = ctx.obs[i].rejoin.lock().unwrap();
        let progress = rejoin.as_ref().unwrap();
        let (eor, eor_before_full_table) = progress.eor_us.map_or_else(
            || ("absent", "absent".to_owned()),
            |eor| ("present", (eor < progress.complete_us.unwrap()).to_string()),
        );
        println!(
            "flap {round} peer {i} rejoin_complete_s={seconds:.6} eor_before_full_table={eor_before_full_table} eor={eor}"
        );
    }
    stats_line(&format!("flap {round} rejoin_complete_s"), values)
}

/// Arm every survivor's shared bitmap to track `mode` over the flapped
/// window (base indices `[0, flap_prefixes)`; everything else excluded).
fn arm_survivors(ctx: &Ctx, k: u32, flap_prefixes: u32, total: u32, mode: u32) {
    for observer in ctx.obs.iter().skip(k as usize) {
        observer.flap_mode.store(FLAP_OFF, Ordering::Release);
        observer.generation.lock().unwrap().reset(
            total,
            u64::from(flap_prefixes),
            flap_prefixes,
            total - flap_prefixes,
        );
        observer.flap_mode.store(mode, Ordering::Release);
    }
}

/// Arm every survivor for a failover withdraw phase: over the flapped
/// window, a prefix whose overlap alternate is another member completes on
/// that alternate's announcement; one with no alternate, or whose alternate
/// is this observer, completes on a withdrawal (the observer's own route
/// is now best, so the daemon withdraws the departed member's).
fn arm_survivors_failover(
    ctx: &Ctx,
    k: u32,
    flap_prefixes: u32,
    total: u32,
    alternates: &[Option<u32>],
) {
    // Reset every survivor disarmed, then install its direction map.
    arm_survivors(ctx, k, flap_prefixes, total, FLAP_OFF);
    for (i, observer) in ctx.obs.iter().enumerate().skip(k as usize) {
        let mut generation = observer.generation.lock().unwrap();
        let mut expected = vec![0u64; (flap_prefixes as usize).div_ceil(64)];
        for (index, alternate) in alternates.iter().enumerate() {
            if alternate.is_some_and(|member| member as usize != i) {
                expected[index / 64] |= 1u64 << (index % 64);
            }
        }
        generation.announce_expected = expected;
        drop(generation);
        observer
            .flap_mode
            .store(FLAP_TRACK_FAILOVER, Ordering::Release);
    }
}

/// The overlap alternate of each flapped base index (`[0, flap_prefixes)`),
/// or `None` for a prefix with no second announcer. Alternates must be
/// survivors: a flapping alternate would leave the window's outcome to the
/// close order.
fn flap_alternates(ctx: &Ctx, k: u32, flap_prefixes: u32) -> Vec<Option<u32>> {
    let mut alternates = vec![None; flap_prefixes as usize];
    for (member, extras) in ctx.extras.iter().enumerate() {
        for &index in extras.iter().filter(|&&index| index < flap_prefixes) {
            let member = u32::try_from(member).unwrap();
            assert!(
                member >= k,
                "overlap alternate {member} for flapped prefix {index} is itself flapped"
            );
            assert!(
                alternates[index as usize].replace(member).is_none(),
                "flapped prefix {index} has more than one overlap alternate"
            );
        }
    }
    alternates
}

/// Fail closed unless the loaded overlap allocation is the failover shape
/// this flapstorm measures: every alternate covers a prefix of the flapped
/// cohort, no alternate is a churner, and every alternate lost the initial
/// best-path tie-break. The last is observed, not assumed: a route server
/// never sends a member a path while its own is best, so each alternate
/// member must currently hold the owner's path for every one of its
/// alternate prefixes (announced and not since withdrawn). Owners may see
/// transient withdrawals of their own prefixes when an alternate's
/// announcement arrives first; those do not affect the steady state.
fn validate_failover_allocation(ctx: &Ctx, k: u32, flap_prefixes: u32) -> Result<(), String> {
    let churners = ctx.n_peers - CHURNERS..ctx.n_peers;
    for (member, extras) in ctx.extras.iter().enumerate() {
        let member = u32::try_from(member).unwrap();
        if extras.is_empty() {
            continue;
        }
        if churners.contains(&member) {
            return Err(format!("overlap alternate {member} is a churner"));
        }
        if let Some(index) = extras.iter().find(|&&index| index >= flap_prefixes) {
            return Err(format!(
                "overlap alternate {member} covers prefix {index} outside the \
                 --flapstorm {k} cohort (indices below {flap_prefixes})"
            ));
        }
        let seen = ctx.obs[member as usize].extras_seen.lock().unwrap();
        if let Some(index) = extras.iter().enumerate().find_map(|(position, &index)| {
            seen.get(position / 64)
                .is_none_or(|word| word & (1u64 << (position % 64)) == 0)
                .then_some(index)
        }) {
            return Err(format!(
                "overlap alternate {member} does not hold the owner's path for prefix \
                 {index}: the alternate did not lose the initial tie-break"
            ));
        }
    }
    Ok(())
}

/// Daemon CPU-seconds per wall second over `window` of steady churn, the
/// background rate a down-pass CPU window also contains.
async fn background_cpu_rate(pid: i32, window: Duration) -> Option<f64> {
    let before = process_cpu_seconds(pid)?;
    let started = Instant::now();
    tokio::time::sleep(window).await;
    let after = process_cpu_seconds(pid)?;
    Some((after - before) / started.elapsed().as_secs_f64())
}

/// Cumulative user+system CPU seconds of `pid` from `/proc/<pid>/stat`
/// (all threads). `None` when the daemon PID is not ours to read.
fn process_cpu_seconds(pid: i32) -> Option<f64> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the parenthesized comm: state is field 3, utime 14, stime 15.
    let rest = &stat[stat.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions; a nonpositive result is rejected.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (ticks > 0).then(|| (utime + stime) as f64 / ticks as f64)
}

/// `bgp_rib_actor_work_duration_seconds{work_unit="distribute_flush"}`
/// (sum seconds, count) from one daemon scrape.
async fn distribute_flush_totals(addr: SocketAddr) -> Result<(f64, u64), String> {
    let body = fetch_metrics(addr, Instant::now() + Duration::from_secs(10)).await?;
    let find = |name: &str| {
        body.lines()
            .find_map(|line| {
                line.strip_prefix(name)?
                    .strip_prefix("{work_unit=\"distribute_flush\"} ")
                    .map(str::trim)
            })
            .ok_or_else(|| format!("missing {name}{{work_unit=\"distribute_flush\"}}"))
    };
    let sum = find("bgp_rib_actor_work_duration_seconds_sum")?
        .parse::<f64>()
        .map_err(|e| e.to_string())?;
    let count = find("bgp_rib_actor_work_duration_seconds_count")?
        .parse::<u64>()
        .map_err(|e| e.to_string())?;
    Ok((sum, count))
}

/// Disarm every survivor's shared bitmap (flapstorm rounds and trip cycles).
fn disarm_survivors(ctx: &Ctx, first: usize) {
    for observer in ctx.obs.iter().skip(first) {
        observer.flap_mode.store(FLAP_OFF, Ordering::Release);
    }
}

fn gr_state_matches(body: &str, k: u32, per_peer: u32, retained: bool) -> Result<bool, String> {
    let mut matches = true;
    for i in 0..k {
        let peer = stub_addr(i);
        let active = metric_value(body, &format!("bgp_gr_active_peers{{peer=\"{peer}\"}}"))?;
        let stale = metric_value(body, &format!("bgp_gr_stale_routes{{peer=\"{peer}\"}}"))?;
        matches &= active == u64::from(retained)
            && stale == if retained { u64::from(per_peer) } else { 0 };
    }
    Ok(matches)
}

fn converged_integrity(
    ctx: &Ctx,
    k: u32,
    withdrawn: &[u64],
    disconnected: bool,
) -> Result<(), String> {
    for (i, observer) in ctx.obs.iter().enumerate() {
        if observer.established.load(Ordering::Relaxed) != (!disconnected || i >= k as usize) {
            return Err(format!("unexpected session state for peer {i}"));
        }
        if i >= k as usize && observer.base_withdrawn.load(Ordering::Relaxed) != withdrawn[i] {
            return Err(format!("survivor {i} lost base prefixes"));
        }
    }
    if ctx.parse_errors.load(Ordering::Relaxed) != 0 {
        return Err("daemon UPDATE decode error".into());
    }
    Ok(())
}

fn current_rejoin_tables_complete(ctx: &Ctx, first: u32, end: u32) -> bool {
    (first..end).all(|i| {
        ctx.obs[i as usize]
            .rejoin
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|p| {
                p.eor_us.is_some() && p.table.unique == p.table.target && p.complete_us.is_some()
            })
    })
}

async fn replay_rejoined_sources(ctx: &Ctx, stubs: &[Stub], k: u32) -> Result<(), String> {
    if !current_rejoin_tables_complete(ctx, 0, k) {
        return Err("joiner lacks exact current table/EoR before source replay".into());
    }
    // Automatic refresh replies share this boundary with explicit replay:
    // completing one peer alone must not replenish another joiner's input.
    for observer in ctx.obs.iter().take(k as usize) {
        observer
            .source_replay_blocked
            .store(false, Ordering::Release);
    }
    for i in 0..k {
        for message in announced_msgs(ctx, i)
            .into_iter()
            .chain([withdraw_msg(&[])])
        {
            stubs[i as usize]
                .tx
                .send(message.into())
                .await
                .map_err(|_| format!("source {i} replay send failed"))?;
        }
    }
    Ok(())
}

/// Two survivors have disjoint source exclusions, so their fresh snapshots
/// jointly prove coverage of the whole current table, including retained keys.
async fn verify_converged_table(
    ctx: &Ctx,
    stubs: &[Stub],
    k: u32,
    round: u32,
    phase: &str,
) -> Result<(), String> {
    for i in k..k + 2 {
        *ctx.obs[i as usize].rejoin.lock().unwrap() =
            Some(RejoinProgress::new(ctx, i, now_us(ctx)));
        stubs[i as usize]
            .tx
            .send(Message::RouteRefresh(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast)).into())
            .await
            .map_err(|_| format!("survivor {i} refresh send failed"))?;
    }
    wait_rejoin_completion(ctx, k, k + 2, round).await;
    if !current_rejoin_tables_complete(ctx, k, k + 2) {
        return Err("fresh survivor table/EoR proof incomplete".into());
    }
    println!(
        "converged_table_checkpoint,round={round},phase={phase},observers={k}:{},unique={},eor=present",
        k + 1,
        ctx.totals[0] - ctx.per_peer
    );
    for i in k..k + 2 {
        *ctx.obs[i as usize].rejoin.lock().unwrap() = None;
    }
    Ok(())
}

/// Harness-only GR helper cell: complete every initial snapshot before any
/// source replay can contribute to the measured reconnect coverage.
async fn run_converged_rejoin(
    ctx: &Arc<Ctx>,
    stubs: &mut [Stub],
    k: u32,
    rounds: u32,
    pid: i32,
    addr: SocketAddr,
) -> Result<(), String> {
    println!(
        "converged_rejoin_csv_header,round,peers_total,peers_flapped,prefixes,rejoin_p50_s,rejoin_max_s,survivor_maxgap_ms,readiness_samples,rss_mib,sessions_up,parse_errors"
    );
    for round in 1..=rounds {
        let withdrawn: Vec<u64> = ctx
            .obs
            .iter()
            .map(|o| o.base_withdrawn.load(Ordering::Relaxed))
            .collect();
        converged_integrity(ctx, k, &withdrawn, false)?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let readiness = tokio::spawn(watch_readiness(addr, stopped));
        // Abort both halves together, then join the old tasks before a new
        // session can publish established=true in their shared observer.
        for stub in stubs.iter().take(k as usize) {
            stub.reader.abort();
            stub.writer.abort();
        }
        for (i, stub) in stubs.iter_mut().enumerate().take(k as usize) {
            let _ = (&mut stub.reader).await;
            let _ = (&mut stub.writer).await;
            ctx.obs[i].established.store(false, Ordering::Relaxed);
            ctx.obs[i]
                .source_replay_blocked
                .store(true, Ordering::Release);
        }
        tokio::time::sleep(Duration::from_secs(FLAP_RECONNECT_SECS)).await;
        let retained = fetch_metrics(addr, Instant::now() + METRICS_DEADLINE).await?;
        if !gr_state_matches(&retained, k, ctx.per_peer, true)? {
            return Err("disconnected peers do not retain every source prefix in active GR".into());
        }
        verify_converged_table(ctx, stubs, k, round, "disconnected").await?;
        converged_integrity(ctx, k, &withdrawn, true)?;
        let retained = fetch_metrics(addr, Instant::now() + METRICS_DEADLINE).await?;
        if !gr_state_matches(&retained, k, ctx.per_peer, true)? {
            return Err("GR retention expired before reconnect".into());
        }
        let rejoin_started = now_us(ctx);
        let mut retries = 0;
        for i in 0..k {
            let (stub, attempts) = establish_stub(Arc::clone(ctx), i, true).await?;
            retries += attempts;
            stubs[i as usize] = stub;
        }
        println!("converged_rejoin {round} reconnect transport_retries={retries}");
        let rejoin = report_rejoin_completion(ctx, k, round).await;
        let rejoin_finished = now_us(ctx);
        converged_integrity(ctx, k, &withdrawn, false)?;
        // Only now refresh retained input state and send its EoR. These writes
        // are deliberately outside the OPEN-to-full-table measurement.
        replay_rejoined_sources(ctx, stubs, k).await?;
        let deadline = Instant::now() + STALL_WINDOW;
        loop {
            let body = fetch_metrics(addr, deadline.min(Instant::now() + METRICS_DEADLINE)).await?;
            if gr_state_matches(&body, k, ctx.per_peer, false)? {
                break;
            }
            if Instant::now() >= deadline {
                return Err("source replay/EoR did not settle GR".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        verify_converged_table(ctx, stubs, k, round, "settled").await?;
        converged_integrity(ctx, k, &withdrawn, false)?;
        if !current_rejoin_tables_complete(ctx, 0, k) {
            return Err("joiner lost exact table coverage after GR settlement".into());
        }
        let _ = stop.send(());
        let samples = readiness
            .await
            .map_err(|e| format!("readiness task: {e}"))??;
        if samples == 0 {
            return Err("no readiness samples".into());
        }
        let gap = stats_line(
            &format!("converged_rejoin {round} survivor_maxgap_ms"),
            (k as usize..ctx.obs.len())
                .map(|i| max_gap_ms(ctx, i, rejoin_started, rejoin_finished, true))
                .collect(),
        );
        println!(
            "{}",
            converged_rejoin_csv_row(ctx, round, k, &rejoin, gap.max, samples, rss_mib(pid))
        );
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    Ok(())
}

/// One `converged_rejoin_csv` row. `sessions_up` and `parse_errors` are read
/// live at row time so the columns can show a failure.
fn converged_rejoin_csv_row(
    ctx: &Ctx,
    round: u32,
    k: u32,
    rejoin: &Stats,
    gap_max: f64,
    samples: u64,
    rss: u64,
) -> String {
    let up = ctx
        .obs
        .iter()
        .filter(|o| o.established.load(Ordering::Relaxed))
        .count();
    let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
    format!(
        "converged_rejoin_csv,{round},{},{k},{},{:.6},{:.6},{gap_max:.6},{samples},{rss},{up},{parse_errors}",
        ctx.n_peers, ctx.totals[0], rejoin.p50, rejoin.max,
    )
}

/// `--flapstorm K` mode: the alternative to the reload loop (see the crate
/// doc). The flapped cohort is the first K stubs — never the churners,
/// which are the last CHURNERS.
#[allow(
    clippy::too_many_arguments,
    reason = "the flapstorm knobs are parsed and validated in main, then passed through"
)]
async fn run_flapstorm(
    ctx: &Arc<Ctx>,
    stubs: &mut [Stub],
    k: u32,
    rounds: u32,
    pid: i32,
    metrics_addr: Option<SocketAddr>,
    heap_metrics_addr: Option<SocketAddr>,
    prior_high: &mut u64,
) {
    let n_peers = ctx.n_peers;
    let total = n_peers * ctx.per_peer;
    let flap_prefixes = k * ctx.per_peer;
    let survivors = k as usize..n_peers as usize;
    // Failover shape (RELOADSTALL_OVERLAP_FILE with --flapstorm): part of the
    // flapped window moves to survivor alternates instead of withdrawing.
    if ctx.extras.iter().any(|extras| !extras.is_empty()) {
        if let Err(error) = validate_failover_allocation(ctx, k, flap_prefixes) {
            eprintln!("FAIL: failover allocation: {error}");
            std::process::exit(1);
        }
    }
    let alternates = flap_alternates(ctx, k, flap_prefixes);
    let alternate_count = alternates.iter().filter(|a| a.is_some()).count();
    let alternate_sources = alternates
        .iter()
        .flatten()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let failover_metrics_addr =
        std::env::var("RELOADSTALL_FAILOVER_METRICS_ADDR")
            .ok()
            .map(|value| {
                value.parse::<SocketAddr>().unwrap_or_else(|_| {
                    eprintln!("RELOADSTALL_FAILOVER_METRICS_ADDR must be a SocketAddr");
                    std::process::exit(2);
                })
            });
    println!(
        "flapstorm_failover_csv_header,round,peers_total,peers_flapped,flap_prefixes,\
         alternate_prefixes,alternate_sources,daemon_cpu_s,\
         scrape_bracketed_flush_sum_s,scrape_bracketed_flush_count,withdraw_p50_s,\
         withdraw_max_s,window_s,background_cpu_s_per_s"
    );
    println!(
        "flapstorm_csv_header,round,peers_total,peers_flapped,prefixes,flap_prefixes,\
         withdraw_p50_s,withdraw_p95_s,withdraw_max_s,\
         reannounce_p50_s,reannounce_p95_s,reannounce_max_s,\
         rss_mib,sessions_up,parse_errors"
    );
    for round in 1..=rounds {
        update_wait::set_phase(ctx, format!("flap{round}_pre"));
        if let Some(addr) = metrics_addr {
            let up = ctx
                .obs
                .iter()
                .filter(|o| o.established.load(Ordering::Relaxed))
                .count();
            let errors = ctx.parse_errors.load(Ordering::Relaxed);
            if up != 700 || errors != 0 {
                eprintln!(
                    "FAIL: round-start receipt integrity: sessions={up}, parse_errors={errors}"
                );
                std::process::exit(1);
            }
            notification_checkpoint(addr, ("round_start", round, up, 0, 0, errors), prior_high)
                .await;
        }
        // The CPU window below also contains steady churn and up to one
        // completion-poll interval after the last survivor completes; this
        // pre-close sample of the churn-only rate lets a receipt bound that.
        let background = background_cpu_rate(pid, BACKGROUND_CPU_WINDOW).await;
        // Arm before closing so no withdrawal (or alternate) is missed.
        if alternate_count > 0 {
            arm_survivors_failover(ctx, k, flap_prefixes, total, &alternates);
        } else {
            arm_survivors(ctx, k, flap_prefixes, total, FLAP_TRACK_WITHDRAWS);
        }
        // Down-pass boundaries, mirrored: scrape then read CPU before the
        // close; read CPU then scrape after completion. The scrape's own
        // rendering stays outside the CPU window, and the scrape-bracketed
        // `distribute_flush` interval contains the CPU window plus the two
        // scrapes (a pass finishing inside a scrape counts in flush only).
        let flush_before = match failover_metrics_addr {
            Some(addr) => Some(distribute_flush_totals(addr).await.unwrap_or_else(|error| {
                eprintln!("FAIL: flap {round} pre-close metrics scrape: {error}");
                std::process::exit(1);
            })),
            None => None,
        };
        let cpu_before = process_cpu_seconds(pid);
        let cpu_window = Instant::now();
        update_wait::set_phase(ctx, format!("flap{round}_withdraw"));
        println!("flap {round} close wall_us={}", wall_us());
        let t_close = now_us(ctx);
        // Simultaneous close: abort both split-half tasks per flapped stub.
        for stub in stubs.iter().take(k as usize) {
            stub.reader.abort();
            stub.writer.abort();
        }
        for observer in ctx.obs.iter().take(k as usize) {
            observer.established.store(false, Ordering::Relaxed);
        }
        wait_flap_completion(ctx, k as usize, round, "withdraw").await;
        update_wait::set_phase(ctx, format!("flap{round}_down"));
        let cpu_after = process_cpu_seconds(pid);
        let window_s = cpu_window.elapsed().as_secs_f64();
        let flush_after = match failover_metrics_addr {
            Some(addr) => Some(distribute_flush_totals(addr).await.unwrap_or_else(|error| {
                eprintln!("FAIL: flap {round} post-withdraw metrics scrape: {error}");
                std::process::exit(1);
            })),
            None => None,
        };
        if let Some(addr) = metrics_addr {
            let up = ctx
                .obs
                .iter()
                .filter(|o| o.established.load(Ordering::Relaxed))
                .count();
            let completed = survivors
                .clone()
                .filter(|&i| completion_us(ctx, i).is_some())
                .count();
            let errors = ctx.parse_errors.load(Ordering::Relaxed);
            if up != 650 || completed != 650 || errors != 0 {
                eprintln!(
                    "FAIL: withdraw receipt integrity: sessions={up}, completions={completed}, parse_errors={errors}"
                );
                std::process::exit(1);
            }
            notification_checkpoint(
                addr,
                (
                    "withdraw_drained",
                    round,
                    up,
                    completed,
                    flap_prefixes,
                    errors,
                ),
                prior_high,
            )
            .await;
        }
        let withdraw_s: Vec<f64> = survivors
            .clone()
            .filter_map(|i| completion_us(ctx, i))
            .map(|tc| tc.saturating_sub(t_close) as f64 / 1e6)
            .collect();
        let withdraw = stats_line(&format!("flap {round} withdraw_s"), withdraw_s);
        let cpu_s = cpu_before
            .zip(cpu_after)
            .map_or(f64::NAN, |(before, after)| after - before);
        let (flush_sum_s, flush_count) = flush_before.zip(flush_after).map_or(
            (f64::NAN, 0),
            |((sum_before, count_before), (sum_after, count_after))| {
                (
                    sum_after - sum_before,
                    count_after.saturating_sub(count_before),
                )
            },
        );
        println!(
            "flapstorm_failover_csv,{round},{n_peers},{k},{flap_prefixes},{alternate_count},\
             {alternate_sources},{cpu_s:.3},{flush_sum_s:.6},{flush_count},{:.6},{:.6},\
             {window_s:.6},{:.3}",
            withdraw.p50,
            withdraw.max,
            background.unwrap_or(f64::NAN)
        );

        // Hold the sessions down until FLAP_RECONNECT_SECS past the close.
        let since_close_ms = now_us(ctx).saturating_sub(t_close) / 1000;
        let hold_ms = (FLAP_RECONNECT_SECS * 1000).saturating_sub(since_close_ms);
        tokio::time::sleep(Duration::from_millis(hold_ms)).await;

        // Re-arm before any flapped session returns, so no announce is missed.
        arm_survivors(ctx, k, flap_prefixes, total, FLAP_TRACK_ANNOUNCES);
        update_wait::set_phase(ctx, format!("flap{round}_rejoin"));
        let mut reconnect_retries = 0u32;
        let mut recovered_peers = 0u32;
        for i in 0..k {
            match establish_stub(Arc::clone(ctx), i, true).await {
                Ok((stub, retries)) => {
                    reconnect_retries += retries;
                    recovered_peers += u32::from(retries > 0);
                    stubs[i as usize] = stub;
                }
                Err(e) => {
                    eprintln!("flap {round} reconnect stub {i} failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        println!(
            "flap {round} reconnect transport_retries={reconnect_retries} recovered_peers={recovered_peers}"
        );
        let t_reann = now_us(ctx);
        println!("flap {round} reannounce wall_us={}", wall_us());
        for i in 0..k {
            for m in announced_msgs(ctx, i) {
                if stubs[i as usize].tx.send(m.into()).await.is_err() {
                    eprintln!("flap {round} re-announce send failed for stub {i}");
                    std::process::exit(1);
                }
            }
        }
        wait_flap_completion(ctx, k as usize, round, "reannounce").await;
        report_rejoin_completion(ctx, k, round).await;
        update_wait::set_phase(ctx, format!("flap{round}_quiesce"));
        let reann_s: Vec<f64> = survivors
            .clone()
            .filter_map(|i| completion_us(ctx, i))
            .map(|tc| tc.saturating_sub(t_reann) as f64 / 1e6)
            .collect();
        let reannounce = stats_line(&format!("flap {round} reannounce_s"), reann_s);
        // First re-announce arrival per survivor: distinguishes a steady
        // drain (first ≪ completion: fan-out throughput) from an
        // idle-then-burst gate (first ≈ completion: a daemon-side timer).
        let first_s: Vec<f64> = survivors
            .clone()
            .filter_map(|i| {
                let events = ctx.obs[i].events.lock().unwrap();
                events
                    .iter()
                    .find(|e| e.t_us >= t_reann && e.base_ann > 0)
                    .map(|e| e.t_us.saturating_sub(t_reann) as f64 / 1e6)
            })
            .collect();
        stats_line(&format!("flap {round} first_reann_s"), first_s);
        disarm_survivors(ctx, k as usize);
        let rss = rss_mib(pid);
        let up = ctx
            .obs
            .iter()
            .filter(|o| o.established.load(Ordering::Relaxed))
            .count();
        let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
        println!("flap {round} sessions_up {up}/{n_peers} rss_mib={rss}");
        if let Some(addr) = heap_metrics_addr {
            let heap = fetch_metrics(addr, Instant::now() + METRICS_DEADLINE)
                .await
                .and_then(|body| heap_line(round, &body))
                .unwrap_or_else(|error| {
                    eprintln!("FAIL: flap {round} heap metrics scrape: {error}");
                    std::process::exit(1);
                });
            println!("{heap}");
        }
        if up != n_peers as usize || parse_errors != 0 {
            eprintln!(
                "FAIL: flap {round} integrity check failed: \
                 sessions_up={up}/{n_peers}, parse_errors={parse_errors}"
            );
            std::process::exit(1);
        }
        if let Some(addr) = metrics_addr {
            let completed = survivors
                .clone()
                .filter(|&i| completion_us(ctx, i).is_some())
                .count();
            if completed != 650 {
                eprintln!("FAIL: reannounce receipt completions={completed}/650");
                std::process::exit(1);
            }
            notification_checkpoint(
                addr,
                (
                    "reannounce_drained",
                    round,
                    up,
                    completed,
                    flap_prefixes,
                    parse_errors,
                ),
                prior_high,
            )
            .await;
        }
        println!(
            "flapstorm_csv,{round},{n_peers},{k},{total},{flap_prefixes},\
             {:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{rss},{up},{parse_errors}",
            withdraw.p50,
            withdraw.p95,
            withdraw.max,
            reannounce.p50,
            reannounce.p95,
            reannounce.max,
        );
        // Quiesce between rounds.
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Strictly-parsed u64 env knob: absent = default, garbage = usage error.
fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Err(_) => default,
        Ok(value) => value.parse().unwrap_or_else(|_| {
            eprintln!("{name} must be a non-negative integer, got {value:?}");
            std::process::exit(2);
        }),
    }
}

fn quiet_probe_gap(
    mode: Option<&str>,
    gap: Option<&str>,
) -> Result<Option<Duration>, &'static str> {
    match mode {
        None | Some("0") if gap.is_none() => Ok(None),
        None | Some("0") => Err("RELOADSTALL_QUIET_GAP_MS requires RELOADSTALL_QUIET_PROBE=1"),
        Some("1") => gap
            .unwrap_or("75")
            .parse::<u64>()
            .ok()
            .filter(|ms| (50..=100).contains(ms))
            .map(|ms| Some(Duration::from_millis(ms)))
            .ok_or("RELOADSTALL_QUIET_GAP_MS must be an integer from 50 to 100"),
        _ => Err("RELOADSTALL_QUIET_PROBE must be 0 or 1"),
    }
}

/// Reload slots that carry a trailing max-prefix trip cycle (soak mode).
fn is_trip_slot(reload: u32, trip_every: u32) -> bool {
    trip_every != 0 && reload.is_multiple_of(trip_every)
}

/// Post-run session hold (seconds) before teardown. When the LAST reload
/// carries a trip cycle, the outer runner still has to observe the settled
/// post-recovery state (usage/limit/headroom) from the daemon's live
/// metrics after `trip N complete`; exiting immediately drops every stub
/// session and that peer-scoped state can never settle. Zero whenever the
/// last cycle cannot leave evidence pending — including the frozen
/// one-shot contract (`trip_every == 0`).
fn final_quiesce_secs(reloads: u32, trip_every: u32, hold_secs: u64) -> u64 {
    if is_trip_slot(reloads, trip_every) {
        hold_secs
    } else {
        0
    }
}

/// Over-limit trip block: base indexes `[total, total + count)`. Outside
/// every observer's completion bitmap (`base_prefix_index` rejects
/// `>= total`) and outside the churn space, but shaped exactly like base
/// routes for the daemon's import path and session accounting.
fn trip_block(total: u32, count: u32) -> Vec<Ipv4Prefix> {
    (total..total + count).map(base_prefix).collect()
}

/// One max-prefix trip cycle on the designated member (soak mode). The
/// flap bitmap machinery is reused with the K=1 window shape: survivors
/// track the designated member's slice `[0, per_peer)` through the
/// daemon-driven teardown (withdraws) and the post-restart re-announce.
/// Fail-closed at every phase, mirroring the flapstorm discipline.
async fn run_trip_cycle(
    ctx: &Arc<Ctx>,
    stubs: &mut [Stub],
    trip: u32,
    pid: i32,
    trip_prefix_count: u32,
    reestablish_window: Duration,
) {
    let n_peers = ctx.n_peers;
    let total = n_peers * ctx.per_peer;
    let survivors = TRIP_MEMBER as usize + 1;
    // Stale reload-generation markers must not feed the trip bitmaps.
    for observer in &ctx.obs {
        observer.expected_community.store(0, Ordering::Release);
    }
    flagship::gone(Some(TRIP_MEMBER));
    // Arm withdraw tracking before the breach so no withdrawal is missed.
    arm_survivors(ctx, 1, ctx.per_peer, total, FLAP_TRACK_WITHDRAWS);
    println!(
        "trip {trip} announce_over wall_us={} member={TRIP_MEMBER} prefixes={trip_prefix_count}",
        wall_us()
    );
    let t_over = now_us(ctx);
    for msg in announce_msgs(TRIP_MEMBER, &trip_block(total, trip_prefix_count)) {
        if stubs[TRIP_MEMBER as usize]
            .tx
            .send(msg.into())
            .await
            .is_err()
        {
            eprintln!("FAIL: trip {trip} over-limit announce send failed");
            std::process::exit(1);
        }
    }
    let teardown_deadline = Instant::now() + TRIP_TEARDOWN_WINDOW;
    while ctx.obs[TRIP_MEMBER as usize]
        .established
        .load(Ordering::Relaxed)
    {
        if Instant::now() >= teardown_deadline {
            eprintln!(
                "FAIL: trip {trip} daemon did not tear down the designated member within {}s",
                TRIP_TEARDOWN_WINDOW.as_secs()
            );
            std::process::exit(1);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Abort the dead session's split-half tasks so a lingering writer
    // keepalive cannot stomp the NEW session's established flag later
    // (same discipline as the flapstorm close).
    stubs[TRIP_MEMBER as usize].reader.abort();
    stubs[TRIP_MEMBER as usize].writer.abort();
    let t_down = now_us(ctx);
    let teardown_s = t_down.saturating_sub(t_over) as f64 / 1e6;
    println!(
        "trip {trip} torn_down wall_us={} after_s={teardown_s:.3}",
        wall_us()
    );
    wait_flap_completion(ctx, survivors, trip, "trip-withdraw").await;
    let withdraw_s = (survivors..ctx.obs.len())
        .filter_map(|i| completion_us(ctx, i))
        .max()
        .map_or(f64::NAN, |tc| tc.saturating_sub(t_down) as f64 / 1e6);
    flagship::gone(None);
    // Re-arm announce tracking before any reconnect can succeed so no
    // re-announce is missed.
    arm_survivors(ctx, 1, ctx.per_peer, total, FLAP_TRACK_ANNOUNCES);
    let reconnect_deadline = Instant::now() + reestablish_window;
    let (stub, retries) = loop {
        match tokio::time::timeout(
            TRIP_ATTEMPT_WINDOW,
            establish_stub(Arc::clone(ctx), TRIP_MEMBER, false),
        )
        .await
        {
            Ok(Ok(stub)) => break stub,
            Ok(Err(error)) => {
                if Instant::now() >= reconnect_deadline {
                    eprintln!(
                        "FAIL: trip {trip} designated member not re-established within {}s: {error}",
                        reestablish_window.as_secs()
                    );
                    std::process::exit(1);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(_) => {
                if Instant::now() >= reconnect_deadline {
                    eprintln!(
                        "FAIL: trip {trip} designated member not re-established within {}s: attempt timed out",
                        reestablish_window.as_secs()
                    );
                    std::process::exit(1);
                }
            }
        }
    };
    stubs[TRIP_MEMBER as usize] = stub;
    println!(
        "trip {trip} reconnect transport_retries={retries} recovered_peers={}",
        u32::from(retries > 0)
    );
    let t_up = now_us(ctx);
    let holddown_s = t_up.saturating_sub(t_down) as f64 / 1e6;
    println!(
        "trip {trip} reestablished wall_us={} holddown_s={holddown_s:.3}",
        wall_us()
    );
    // Compliant base slice only — the over-limit block stays withdrawn.
    for msg in announce_msgs(TRIP_MEMBER, &own_slice(ctx, TRIP_MEMBER)) {
        if stubs[TRIP_MEMBER as usize]
            .tx
            .send(msg.into())
            .await
            .is_err()
        {
            eprintln!("FAIL: trip {trip} compliant re-announce send failed");
            std::process::exit(1);
        }
    }
    println!("trip {trip} reannounced wall_us={}", wall_us());
    wait_flap_completion(ctx, survivors, trip, "trip-reannounce").await;
    let reannounce_s = (survivors..ctx.obs.len())
        .filter_map(|i| completion_us(ctx, i))
        .max()
        .map_or(f64::NAN, |tc| tc.saturating_sub(t_up) as f64 / 1e6);
    disarm_survivors(ctx, survivors);
    let up = ctx
        .obs
        .iter()
        .filter(|o| o.established.load(Ordering::Relaxed))
        .count();
    let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
    if up != n_peers as usize || parse_errors != 0 {
        eprintln!(
            "FAIL: trip {trip} integrity check failed: sessions_up={up}/{n_peers}, parse_errors={parse_errors}"
        );
        std::process::exit(1);
    }
    let rss = rss_mib(pid);
    println!(
        "trip_csv,{trip},{n_peers},{teardown_s:.3},{withdraw_s:.3},{holddown_s:.3},{reannounce_s:.3},{rss},{up},{parse_errors}"
    );
    println!("trip {trip} complete wall_us={} rss_mib={rss}", wall_us());
}

/// Exercise recovery throughout the hold, then refresh the whole fleet.
async fn run_ibgp_rr_soak(ctx: &Arc<Ctx>, stubs: &mut [Stub], hold_secs: u64, pid: i32) {
    let n_peers = ctx.n_peers;
    let total = n_peers * ctx.per_peer;
    let expected = u64::from(total - ctx.per_peer);
    // Bound hold-phase memory: stop recording per-UPDATE events and
    // release what convergence + the control window accumulated (gap
    // stats are never consumed past this point).
    ctx.record_events.store(false, Ordering::Release);
    for observer in &ctx.obs {
        let mut events = observer.events.lock().unwrap();
        events.clear();
        events.shrink_to_fit();
    }
    let hold_start = Instant::now();
    let hold = Duration::from_secs(hold_secs);
    let rounds =
        u32::try_from(env_u64("RELOADSTALL_LIVE_ROUNDS", hold_secs.div_ceil(1800))).unwrap();
    assert!(rounds > 0);
    let mut completed = 0;
    loop {
        let elapsed = hold_start.elapsed();
        let up = ctx
            .obs
            .iter()
            .filter(|o| o.established.load(Ordering::Relaxed))
            .count();
        let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
        if up != n_peers as usize || parse_errors != 0 {
            eprintln!(
                "FAIL: rr hold integrity check failed at {}s: \
                 sessions_up={up}/{n_peers}, parse_errors={parse_errors}",
                elapsed.as_secs()
            );
            std::process::exit(1);
        }
        println!(
            "rr_hold elapsed_s={} churn_cycles={} sessions_up={up} rss_mib={}",
            elapsed.as_secs(),
            ctx.churn_cycles.load(Ordering::Relaxed),
            rss_mib(pid)
        );
        let next = hold * completed / rounds;
        if completed < rounds && elapsed >= next {
            completed += 1;
            flagship::round(ctx, stubs, completed).await;
        } else if elapsed >= hold {
            break;
        } else {
            tokio::time::sleep((next - elapsed).min(Duration::from_secs(60))).await;
        }
    }
    let (min_unique, max_unique) = flagship::terminal(ctx, stubs, rounds).await;
    let (up, parse_errors, _, _) = convergence_integrity(ctx);
    if up != n_peers as usize || parse_errors != 0 {
        eprintln!("FAIL: RR terminal sessions={up} parse_errors={parse_errors}");
        std::process::exit(1);
    }
    println!(
        "rr_terminal_receipt,peers={n_peers},prefixes={total},per_peer={},expected={expected},\
         min_unique={min_unique},max_unique={max_unique},sessions_up={up},\
         parse_errors={parse_errors},churn_cycles={},wall_us={}",
        ctx.per_peer,
        ctx.churn_cycles.load(Ordering::Relaxed),
        wall_us()
    );
}

/// Hold the live stub sessions open while an outer measurement runner captures
/// its final daemon evidence.
///
/// This is deliberately opt-in and file-based: the frozen positional CLI stays
/// unchanged, while the ready/ack boundary makes it impossible for the runner
/// to accidentally scrape after dropping every stub socket. The bounded wait
/// fails the receipt instead of parking the host if the runner disappears.
async fn await_evidence_capture(evidence_dir: &Path, timeout: Duration) -> std::io::Result<()> {
    std::fs::create_dir_all(evidence_dir)?;
    if std::fs::read_dir(evidence_dir)?.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "final evidence directory is not empty",
        ));
    }
    std::fs::write(evidence_dir.join("ready"), b"ready\n")?;
    let deadline = Instant::now() + timeout;
    while !evidence_dir.join("ack").is_file() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "final evidence acknowledgement not received within {}s",
                    timeout.as_secs()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

async fn await_pre_churn_evidence_capture(
    evidence_dir: &Path,
    timeout: Duration,
) -> std::io::Result<()> {
    std::fs::create_dir_all(evidence_dir)?;
    if std::fs::read_dir(evidence_dir)?.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "pre-churn evidence directory is not empty",
        ));
    }
    std::fs::write(evidence_dir.join("ready"), b"ready\n")?;
    if !std::fs::symlink_metadata(evidence_dir.join("ready"))?
        .file_type()
        .is_file()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pre-churn ready marker is not a regular file",
        ));
    }
    let deadline = Instant::now() + timeout;
    loop {
        match std::fs::symlink_metadata(evidence_dir.join("ack")) {
            Ok(metadata) if metadata.file_type().is_file() => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "pre-churn evidence acknowledgement not received within {}s",
                    timeout.as_secs()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn start_churn(no_churn: bool, stubs: &[Stub], ctx: &Arc<Ctx>) -> Vec<tokio::task::JoinHandle<()>> {
    if no_churn {
        return Vec::new();
    }
    let mut churn_tasks = Vec::new();
    let start = tokio::time::Instant::now();
    // The last CHURNERS stubs flap a dedicated block.
    for c in 0..CHURNERS {
        let i = ctx.n_peers - CHURNERS + c;
        let tx = stubs[i as usize].tx.clone();
        let block: Vec<Ipv4Prefix> = (0..CHURN_BLOCK).map(|j| churn_prefix(c, j)).collect();
        let block6: Vec<Ipv6Prefix> = (0..CHURN_BLOCK).map(|j| churn_prefix6(c, j)).collect();
        let cctx = Arc::clone(ctx);
        churn_tasks.push(tokio::spawn(async move {
            let mut tick = churn_ticker(start, c);
            let mut announced = false;
            loop {
                tick.tick().await;
                if flagship::enabled() && flagship::held(c, announced) {
                    announced = false;
                    continue;
                }
                let msg = if announced {
                    withdraw_msg(&block)
                } else {
                    // Always one UPDATE per flap, whatever the base packing.
                    announce_msgs_packed(&base_attrs(i), &block, NLRI_PER_MSG, false)
                        .pop()
                        .unwrap()
                };
                // Dual-stack: flap the IPv6 block in lockstep so both
                // families carry steady churn (and stable-marker proof).
                let msg6 = dualstack().then(|| {
                    if announced {
                        withdraw6_msg(&block6)
                    } else {
                        announce6_msgs(i, &block6).pop().unwrap()
                    }
                });
                announced = !announced;
                if tx.send(msg.into()).await.is_err() {
                    return;
                }
                if let Some(msg6) = msg6 {
                    if tx.send(msg6.into()).await.is_err() {
                        return;
                    }
                }
                if !flagship::enabled() {
                    cctx.churn_cycles.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    churn_tasks
}

/// Churner `c`'s offset within the shared churn period: the churners are
/// evenly phased, `CHURN_MS / CHURNERS` apart.
fn churn_phase(c: u32) -> Duration {
    Duration::from_micros(u64::from(c) * CHURN_MS * 1000 / u64::from(CHURNERS))
}

/// Churner `c`'s flap schedule: a fixed grid at `start + churn_phase(c) +
/// k * CHURN_MS`. A sleep after each flap re-anchors to the late wake-up, so a
/// stall shared by every churner collapsed their phases for the rest of the run
/// and left a gap of most of a period in the merged write stream. `Skip` fires
/// a late flap once and then returns to the grid, keeping the phases apart.
fn churn_ticker(start: tokio::time::Instant, c: u32) -> tokio::time::Interval {
    let mut tick =
        tokio::time::interval_at(start + churn_phase(c), Duration::from_millis(CHURN_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick
}

/// Twice the nominal merged churner write spacing (`CHURN_MS / CHURNERS`,
/// 15.625 ms): above it, the control window's observer gaps include a hole in
/// the harness's own churn stream rather than measuring the daemon.
const CONTROL_CHURN_GAP_BOUND_US: u64 = 2 * CHURN_MS * 1000 / CHURNERS as u64;

/// Largest gap (µs) in the merged churner write stream over [s_us, e_us],
/// including the leading and trailing edges as [`max_gap_ms`] does.
fn churn_write_max_gap_us(writes: &[(u64, u8)], s_us: u64, e_us: u64) -> u64 {
    let mut times: Vec<u64> = writes
        .iter()
        .map(|&(t, _)| t)
        .filter(|t| (s_us..=e_us).contains(t))
        .collect();
    times.sort_unstable();
    let mut last = s_us;
    let mut max_gap = 0;
    for t in times.into_iter().chain([e_us]) {
        max_gap = max_gap.max(t - last);
        last = t;
    }
    max_gap
}

/// The INVALID reason when the control window's churn stream was bunched.
fn control_churn_invalid(max_gap_us: u64) -> Option<String> {
    (max_gap_us > CONTROL_CHURN_GAP_BOUND_US).then(|| {
        format!(
            "control-window churner writes left a {:.1} ms gap, above the {:.2} ms bound (2x the {CHURN_MS} ms / {CHURNERS} churner spacing); observer gaps would measure the harness",
            max_gap_us as f64 / 1000.0,
            CONTROL_CHURN_GAP_BOUND_US as f64 / 1000.0,
        )
    })
}

fn no_churn_allowed(
    reloads: u32,
    control_secs: u64,
    pid: i32,
    flapstorm: Option<u32>,
    reload_cmd: Option<&str>,
    convergence_only: bool,
    ibgp_rr: Option<u16>,
) -> bool {
    reloads == 0
        && control_secs > 0
        && pid > 0
        && flapstorm.is_none()
        && reload_cmd.is_none()
        && !convergence_only
        && ibgp_rr.is_none()
}

fn converged_rejoin_allowed(flapstorm: Option<u32>, reloads: u32, other_mode: bool) -> bool {
    flapstorm.is_some() && reloads == 0 && !other_mode
}

fn no_churn_peer_count_allowed(n_peers: u32, no_churn: bool) -> bool {
    n_peers >= if no_churn { 2 } else { CHURNERS }
}

fn churner_index(n_peers: u32, member: u32) -> Option<u32> {
    let first = n_peers.checked_sub(CHURNERS)?;
    (first..n_peers).contains(&member).then(|| member - first)
}

fn final_evidence_allowed(_reloads: u32, flapstorm: Option<u32>) -> bool {
    flapstorm.is_none()
}

fn needs_first_exact_bitmap(reloads: u32, flapstorm: Option<u32>) -> bool {
    reloads > 0 || flapstorm.is_some()
}

fn take_single_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let count = args.iter().filter(|arg| arg.as_str() == flag).count();
    assert!(count <= 1, "{flag} may be specified only once");
    args.retain(|arg| arg != flag);
    count == 1
}

fn convergence_only_allowed(
    enabled: bool,
    reloads: u32,
    control_secs: u64,
    flapstorm: Option<u32>,
    reload_cmd: Option<&str>,
    evidence_dir: Option<&Path>,
    pre_churn_evidence_dir: Option<&Path>,
) -> bool {
    !enabled
        || (reloads == 0
            && control_secs == 0
            && flapstorm.is_none()
            && reload_cmd.is_none()
            && evidence_dir.is_some()
            && pre_churn_evidence_dir.is_none())
}

fn convergence_integrity(ctx: &Ctx) -> (usize, u64, u64, u64) {
    let counts: Vec<u64> = ctx
        .obs
        .iter()
        .map(|observer| observer.generation.lock().unwrap().unique)
        .collect();
    (
        ctx.obs
            .iter()
            .filter(|observer| observer.established.load(Ordering::Relaxed))
            .count(),
        ctx.parse_errors.load(Ordering::Relaxed),
        *counts.iter().min().unwrap_or(&0),
        *counts.iter().max().unwrap_or(&0),
    )
}

fn convergence_integrity_valid(
    n_peers: usize,
    expected: u64,
    up: usize,
    parse_errors: u64,
    min_unique: u64,
    max_unique: u64,
) -> bool {
    up == n_peers && parse_errors == 0 && min_unique == expected && max_unique == expected
}

#[allow(
    clippy::too_many_lines,
    reason = "benchmark entrypoint keeps scenario execution and measurement phases together"
)]
fn main() {
    let mut a: Vec<String> = std::env::args().collect();
    if a.get(1).is_some_and(|arg| arg == "--fleet") {
        return fleet::run(&a[2..]);
    }
    if a.get(1).is_some_and(|arg| arg == "--histories") {
        return histories::run(a[2].parse().unwrap());
    }
    if a.get(1).is_some_and(|arg| arg == "--recovery-mass-dirty") {
        recovery_mass_dirty::main(&a[2..]);
        return;
    }
    let convergence_only = take_single_flag(&mut a, "--convergence-only");
    let no_churn = take_single_flag(&mut a, "--no-churn");
    let converged_rejoin = take_single_flag(&mut a, "--converged-rejoin");
    let rejoin_coverage_only = take_single_flag(&mut a, "--rejoin-coverage-only");
    // --flapstorm K may appear anywhere; strip it before positional parsing.
    let mut flapstorm: Option<u32> = None;
    if let Some(pos) = a.iter().position(|s| s == "--flapstorm") {
        flapstorm = Some(
            a.get(pos + 1)
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| {
                    eprintln!("--flapstorm requires a stub count K");
                    std::process::exit(2);
                }),
        );
        a.drain(pos..=pos + 1);
    }
    let flap_rounds = take_flap_rounds(&mut a).unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    if flap_rounds.is_some() && flapstorm.is_none() {
        eprintln!("--flap-rounds requires --flapstorm");
        std::process::exit(2);
    }
    if rejoin_coverage_only && flapstorm.is_none() {
        eprintln!("--rejoin-coverage-only requires --flapstorm");
        std::process::exit(2);
    }
    let flap_rounds = flap_rounds.unwrap_or(DEFAULT_FLAP_ROUNDS);
    if a.len() < 10 {
        eprintln!(
            "usage: reloadstall <n_peers> <total_prefixes> <daemon_port> <daemon_pid> \
             <policy_live> <policy_a> <policy_b> <reloads> <control_secs> \
             [changed_peers] [reload_cmd] [--flapstorm K [--flap-rounds N] [--rejoin-coverage-only]]\n\
             [--convergence-only] [--no-churn] [--converged-rejoin]\n\
             reload_cmd: run `sh -c <reload_cmd>` per reload instead of SIGHUP-ing <daemon_pid>\n\
             daemon_pid 0: skip in-harness RSS sampling (outer sampler owns it); \
             requires reload_cmd, --flapstorm, or --convergence-only\n\
             --no-churn: hold at least two sessions for control_secs with reloads=0 and no churn\n\
             --flapstorm K: flap the first K stubs instead of reloading\n\
             --flap-rounds N: flapstorm rounds, 1..={MAX_FLAP_ROUNDS} (default {DEFAULT_FLAP_ROUNDS})"
        );
        std::process::exit(2);
    }
    let n_peers: u32 = a[1].parse().unwrap();
    let total_all: u32 = a[2].parse().unwrap();
    let port: u16 = a[3].parse().unwrap();
    let pid: i32 = a[4].parse().unwrap();
    let policy_live = a[5].clone();
    let policy_a = a[6].clone();
    let policy_b = a[7].clone();
    let reloads: u32 = a[8].parse().unwrap();
    let control_secs: u64 = a[9].parse().unwrap();
    let changed_peers: u32 = a.get(10).map_or(n_peers, |value| value.parse().unwrap());
    let reload_cmd: Option<String> = a.get(11).cloned();
    let evidence_dir = std::env::var_os("RELOADSTALL_EVIDENCE_DIR").map(PathBuf::from);
    let pre_churn_evidence_dir =
        std::env::var_os("RELOADSTALL_PRE_CHURN_EVIDENCE_DIR").map(PathBuf::from);
    let overlap_file = std::env::var_os("RELOADSTALL_OVERLAP_FILE").map(PathBuf::from);
    let received_view_file = std::env::var_os("RELOADSTALL_RECEIVED_VIEW_FILE").map(PathBuf::from);
    let stage_cmd = std::env::var("RELOADSTALL_STAGE_CMD").ok();
    let native_sighup =
        reloads > 0 && reload_cmd.is_none() && flapstorm.is_none() && !convergence_only;
    let reload_metrics_addr = std::env::var("RELOADSTALL_RELOAD_METRICS_ADDR")
        .ok()
        .or_else(|| native_sighup.then(|| "127.0.0.1:9179".to_owned()))
        .map(|value| value.parse::<SocketAddr>())
        .transpose()
        .unwrap_or_else(|_| {
            eprintln!(
                "RELOADSTALL_RELOAD_METRICS_ADDR must be a loopback SocketAddr with nonzero port"
            );
            std::process::exit(2);
        });
    if reload_metrics_addr.is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0)
        || reload_metrics_addr.is_some() && !native_sighup
    {
        eprintln!(
            "RELOADSTALL_RELOAD_METRICS_ADDR requires native SIGHUP reloads and a loopback SocketAddr with nonzero port"
        );
        std::process::exit(2);
    }
    let notification_metrics_addr = std::env::var("RELOADSTALL_SESSION_NOTIFICATION_METRICS_ADDR")
        .ok()
        .map(|value| value.parse::<SocketAddr>())
        .transpose()
        .unwrap_or_else(|_| {
            eprintln!("RELOADSTALL_SESSION_NOTIFICATION_METRICS_ADDR must be a loopback SocketAddr with nonzero port");
            std::process::exit(2);
        });
    if notification_metrics_addr.is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0)
        || notification_metrics_addr.is_some() && flapstorm.is_none()
    {
        eprintln!(
            "RELOADSTALL_SESSION_NOTIFICATION_METRICS_ADDR requires --flapstorm and a loopback SocketAddr with nonzero port"
        );
        std::process::exit(2);
    }
    let heap_metrics_addr = std::env::var("RELOADSTALL_HEAP_METRICS_ADDR")
        .ok()
        .map(|value| value.parse::<SocketAddr>());
    let heap_metrics_addr = match heap_metrics_addr {
        None => None,
        Some(Ok(addr)) if addr.ip().is_loopback() && addr.port() != 0 && flapstorm.is_some() => {
            Some(addr)
        }
        Some(_) => {
            eprintln!(
                "RELOADSTALL_HEAP_METRICS_ADDR requires --flapstorm and a loopback SocketAddr with nonzero port"
            );
            std::process::exit(2);
        }
    };
    // Soak-mode knobs; every default reproduces the frozen one-shot contract.
    let cycle_quiesce_secs = env_u64("RELOADSTALL_CYCLE_QUIESCE_SECS", 20);
    let paced_readers = usize::try_from(env_u64("RELOADSTALL_READER_COUNT", 0)).unwrap();
    let reader_pacing = ReaderPacing {
        round: 0,
        pause: Duration::from_millis(env_u64("RELOADSTALL_READER_PAUSE_MS", 0)),
        delay: Duration::from_millis(env_u64("RELOADSTALL_READER_DELAY_MS", 0)),
        bytes: usize::try_from(env_u64("RELOADSTALL_READER_BYTES", 1 << 16)).unwrap(),
    };
    assert!(
        (1..=1 << 16).contains(&reader_pacing.bytes),
        "RELOADSTALL_READER_BYTES must be in 1..=65536"
    );
    assert!(
        paced_readers == 0
            || (native_sighup
                && reloads > 0
                && flapstorm.is_none()
                && paced_readers < changed_peers as usize
                && paced_readers < n_peers.saturating_sub(CHURNERS) as usize
                && (!reader_pacing.pause.is_zero() || !reader_pacing.delay.is_zero())),
        "reader pacing requires native reloads and a non-churner subset of changed peers with pause or delay"
    );
    let trip_every = u32::try_from(env_u64("RELOADSTALL_TRIP_EVERY", 0)).unwrap();
    let trip_prefix_count = u32::try_from(env_u64("RELOADSTALL_TRIP_PREFIXES", 64)).unwrap();
    let trip_reestablish = Duration::from_secs(env_u64("RELOADSTALL_TRIP_REESTABLISH_SECS", 300));
    let final_quiesce = env_u64("RELOADSTALL_FINAL_QUIESCE_SECS", cycle_quiesce_secs);
    // iBGP-RR soak knobs; both absent reproduces the frozen eBGP contract.
    let ibgp_rr = ibgp_rr_mode(env_u64("RELOADSTALL_IBGP_RR_ASN", 0)).unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    let ibgp_hold_secs = env_u64("RELOADSTALL_IBGP_RR_HOLD_SECS", 0);
    let live = env_u64("RELOADSTALL_FLAGSHIP", 0) == 1;
    assert!(
        live || ibgp_rr.is_none(),
        "RR soak requires RELOADSTALL_FLAGSHIP=1"
    );
    if live {
        assert!(
            n_peers >= 16
                && total_all / n_peers >= 2
                && total_all.is_multiple_of(n_peers)
                && !no_churn
        );
        flagship::ENABLED.store(true, Ordering::Relaxed);
    }
    if let Some(shared_as) = ibgp_rr {
        IBGP_RR_ASN.store(u32::from(shared_as), Ordering::Relaxed);
    }
    // Small-UPDATE packing; absent reproduces the frozen contract.
    let small_per_msg = env_u64("RELOADSTALL_NLRI_PER_MSG", NLRI_PER_MSG as u64);
    if !(1..=NLRI_PER_MSG as u64).contains(&small_per_msg) {
        eprintln!("RELOADSTALL_NLRI_PER_MSG must be in 1..={NLRI_PER_MSG}, got {small_per_msg}");
        std::process::exit(2);
    }
    SMALL_NLRI_PER_MSG.store(u32::try_from(small_per_msg).unwrap(), Ordering::Relaxed);
    let small_stubs = env_u64("RELOADSTALL_NLRI_PER_MSG_STUBS", u64::from(u32::MAX));
    SMALL_NLRI_STUBS.store(
        u32::try_from(small_stubs).unwrap_or(u32::MAX),
        Ordering::Relaxed,
    );
    // Dual-stack / filtering knobs; both absent reproduces the frozen contract.
    let dualstack_enabled = env_u64("RELOADSTALL_DUALSTACK", 0) != 0;
    let filter_count = u32::try_from(env_u64("RELOADSTALL_FILTER_COUNT", 0)).unwrap();
    // Match the generator's GEN_EXPORT_PAIRS and its contiguous observer groups.
    let export_pairs = env_u64("RELOADSTALL_EXPORT_PAIRS", 0);
    if export_pairs != 0 {
        if a.len() < 11 || export_pairs > u64::from(changed_peers) {
            eprintln!(
                "RELOADSTALL_EXPORT_PAIRS requires an explicit changed_peers and 1..={changed_peers}, got {export_pairs}"
            );
            std::process::exit(2);
        }
        let (cohort, remainder) = export_split(changed_peers, export_pairs as u32);
        println!(
            "# export_shape pairs={export_pairs} changed_peers={changed_peers} \
             expected_cohort={cohort} expected_remainder={remainder}"
        );
    }
    let observer_pairs = observer_export_pairs(changed_peers, export_pairs as u32);
    let daemon_log = std::env::var_os("RELOADSTALL_DAEMON_LOG").map(PathBuf::from);
    if let Some(path) = &daemon_log {
        if reload_metrics_addr.is_none() {
            eprintln!("RELOADSTALL_DAEMON_LOG requires native SIGHUP reloads");
            std::process::exit(2);
        }
        daemon_log_len(path);
    }
    if dualstack_enabled {
        DUALSTACK.store(true, Ordering::Relaxed);
    }
    assert!(
        !no_churn
            || no_churn_allowed(
                reloads,
                control_secs,
                pid,
                flapstorm,
                reload_cmd.as_deref(),
                convergence_only,
                ibgp_rr,
            ),
        "--no-churn requires reloads=0, control_secs>0, daemon_pid>0, and no flapstorm, reload command, --convergence-only, or iBGP-RR mode"
    );
    let pacing = pacing_windows::configured(n_peers, total_all);
    assert!(
        (pacing.is_some() && flapstorm.is_none()) || no_churn_peer_count_allowed(n_peers, no_churn),
        "n_peers must be at least 2 with --no-churn, otherwise at least {CHURNERS}"
    );
    assert!(
        (1..=n_peers).contains(&changed_peers),
        "changed_peers must be in 1..={n_peers}"
    );
    assert!(
        pid != 0 || convergence_only || reload_cmd.is_some() || flapstorm.is_some(),
        "daemon_pid 0 (outer RSS sampler) requires --convergence-only, reload_cmd, or --flapstorm"
    );
    assert!(
        convergence_only_allowed(
            convergence_only,
            reloads,
            control_secs,
            flapstorm,
            reload_cmd.as_deref(),
            evidence_dir.as_deref(),
            pre_churn_evidence_dir.as_deref(),
        ),
        "--convergence-only requires reloads=0, control_secs=0, no --flapstorm, no reload_cmd, RELOADSTALL_EVIDENCE_DIR, and no pre-churn evidence directory"
    );
    assert!(
        evidence_dir.is_none() || final_evidence_allowed(reloads, flapstorm),
        "RELOADSTALL_EVIDENCE_DIR is not valid for flapstorm measurements"
    );
    assert!(
        stage_cmd.is_none()
            || (reloads > 0 && flapstorm.is_none() && !convergence_only && reload_cmd.is_none()),
        "RELOADSTALL_STAGE_CMD requires the native SIGHUP reload mode"
    );
    if let Some(k) = flapstorm {
        assert!(
            (1..=n_peers - CHURNERS).contains(&k),
            "--flapstorm K must be in 1..={} (the last {CHURNERS} stubs are churners)",
            n_peers - CHURNERS
        );
    }
    if dualstack_enabled {
        assert!(
            flapstorm.is_none()
                && !convergence_only
                && trip_every == 0
                && ibgp_rr.is_none()
                && overlap_file.is_none()
                && received_view_file.is_none(),
            "RELOADSTALL_DUALSTACK requires the reload mode without flapstorm, trips, \
             iBGP-RR, overlap, received-view, or --convergence-only"
        );
    }
    let ipv4_count = std::env::var("RELOADSTALL_IPV4_PREFIXES")
        .ok()
        .map(|value| {
            value
                .parse::<u32>()
                .expect("RELOADSTALL_IPV4_PREFIXES must be an unsigned integer")
        });
    let totals = if let Some(fleet) = &pacing {
        fleet.family_totals(dualstack_enabled, ipv4_count)
    } else {
        family_totals(total_all, n_peers, dualstack_enabled, ipv4_count)
    }
    .unwrap_or_else(|error| panic!("{error}"));
    let [total, total6] = totals;
    let per_peer = total / n_peers;
    if filter_count > 0 {
        assert!(
            reloads > 0
                && flapstorm.is_none()
                && !convergence_only
                && ibgp_rr.is_none()
                && trip_every == 0
                && overlap_file.is_none(),
            "RELOADSTALL_FILTER_COUNT requires the reload mode without flapstorm, trips, \
             iBGP-RR, overlap, or --convergence-only"
        );
        assert!(
            totals
                .iter()
                .take(if dualstack_enabled { 2 } else { 1 })
                .all(|&family_total| filter_count <= member_slice(family_total, n_peers, 0).1),
            "RELOADSTALL_FILTER_COUNT must fit member 0's slice in every family"
        );
    }
    if trip_every > 0 {
        assert!(
            reloads > 0 && flapstorm.is_none() && !convergence_only && reload_cmd.is_none(),
            "RELOADSTALL_TRIP_EVERY requires the SIGHUP reload mode (reloads > 0)"
        );
        assert!(
            n_peers > CHURNERS,
            "trips need a non-churner designated member: n_peers must exceed {CHURNERS}"
        );
        assert!(
            changed_peers == n_peers,
            "trips require the all-changed reload shape (changed_peers == n_peers)"
        );
        assert!(
            overlap_file.is_none(),
            "trips require disjoint announcements (no RELOADSTALL_OVERLAP_FILE)"
        );
        assert!(
            trip_prefix_count >= 1,
            "RELOADSTALL_TRIP_PREFIXES must be at least 1"
        );
    }
    if ibgp_rr.is_some() {
        // The iBGP-RR soak is the zero-reload shape: no policy
        // generations exist toward iBGP clients, and every other
        // instrument assumes the eBGP route-server scenario.
        assert!(
            reloads == 0
                && flapstorm.is_none()
                && !convergence_only
                && reload_cmd.is_none()
                && trip_every == 0,
            "RELOADSTALL_IBGP_RR_ASN requires reloads == 0 with no flapstorm, \
             reload_cmd, --convergence-only, or trip cycles"
        );
        assert!(
            overlap_file.is_none()
                && evidence_dir.is_none()
                && pre_churn_evidence_dir.is_none()
                && received_view_file.is_none(),
            "RELOADSTALL_IBGP_RR_ASN is incompatible with overlap, evidence, \
             and received-view files"
        );
        assert!(
            changed_peers == n_peers,
            "RELOADSTALL_IBGP_RR_ASN requires the all-peer shape (omit changed_peers)"
        );
    }
    assert!(
        ibgp_hold_secs == 0 || ibgp_rr.is_some(),
        "RELOADSTALL_IBGP_RR_HOLD_SECS requires RELOADSTALL_IBGP_RR_ASN"
    );
    // Overlap drives the reload mode (LAN-892 second announcers) or the
    // flapstorm failover shape, where the extras are prepended alternates
    // that take over part of the flapped window. Convergence-only
    // accounting assumes the historical disjoint announcements; the
    // received-view dump stays a reload-mode instrument (below).
    assert!(
        overlap_file.is_none() || (!convergence_only && (reloads > 0 || flapstorm.is_some())),
        "RELOADSTALL_OVERLAP_FILE requires the reload mode (reloads > 0) or --flapstorm"
    );
    if overlap_file.is_some() && flapstorm.is_some() {
        ALTERNATE_PREPEND.store(true, Ordering::Relaxed);
    }
    assert!(
        received_view_file.is_none()
            || (reloads > 0
                && flapstorm.is_none()
                && !convergence_only
                && changed_peers == n_peers
                && evidence_dir.is_some()),
        "RELOADSTALL_RECEIVED_VIEW_FILE requires the all-changed reload mode \
         with RELOADSTALL_EVIDENCE_DIR (the dump precedes the final boundary)"
    );
    let extras = match overlap_file.as_deref() {
        Some(path) => {
            let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
                eprintln!(
                    "cannot read RELOADSTALL_OVERLAP_FILE {}: {error}",
                    path.display()
                );
                std::process::exit(2);
            });
            parse_overlap_file(&text, n_peers, total, per_peer).unwrap_or_else(|error| {
                eprintln!(
                    "invalid RELOADSTALL_OVERLAP_FILE {}: {error}",
                    path.display()
                );
                std::process::exit(2);
            })
        }
        None => vec![Vec::new(); n_peers as usize],
    };
    let tag_share: f64 = std::env::var("RELOADSTALL_RS_CONTROL_TAG_SHARE").map_or(0.0, |value| {
        value
            .parse()
            .ok()
            .filter(|share| (0.0..=1.0).contains(share))
            .unwrap_or_else(|| {
                eprintln!("RELOADSTALL_RS_CONTROL_TAG_SHARE must be in 0.0..=1.0, got {value:?}");
                std::process::exit(2);
            })
    });
    if tag_share > 0.0 {
        assert!(
            reloads > 0
                && native_sighup
                && flapstorm.is_none()
                && !convergence_only
                && !dualstack_enabled
                && ibgp_rr.is_none()
                && overlap_file.is_none()
                && received_view_file.is_none()
                && filter_count == 0
                && trip_every == 0
                && pacing.is_none(),
            "RELOADSTALL_RS_CONTROL_TAG_SHARE requires the native SIGHUP IPv4 reload mode \
             without flapstorm, dual-stack, iBGP-RR, overlap, received-view, filtering, \
             trips, pacing windows, or --convergence-only"
        );
        let seed = env_u64("RELOADSTALL_RS_CONTROL_TAG_SEED", 1);
        let tags = rs_control_tags::build(tag_share, seed, total, n_peers);
        println!("rs_control_tags_summary {}", tags.summary);
        assert!(rs_control_tags::TAGS.set(tags).is_ok());
    }
    assert!(
        !converged_rejoin
            || converged_rejoin_allowed(
                flapstorm,
                reloads,
                rejoin_coverage_only
                    || changed_peers != n_peers
                    || reload_cmd.is_some()
                    || convergence_only
                    || no_churn
                    || dualstack_enabled
                    || ibgp_rr.is_some()
                    || trip_every > 0
                    || overlap_file.is_some()
                    || filter_count > 0
                    || notification_metrics_addr.is_some()
                    || heap_metrics_addr.is_some()
                    || std::env::var_os("RELOADSTALL_FAILOVER_METRICS_ADDR").is_some()
            ),
        "--converged-rejoin requires zero-reload, disjoint all-peer IPv4 --flapstorm without other measurement modes"
    );
    let rejoin_metrics_addr = std::env::var("RELOADSTALL_REJOIN_METRICS_ADDR").ok();
    assert!(
        converged_rejoin || rejoin_metrics_addr.is_none(),
        "RELOADSTALL_REJOIN_METRICS_ADDR requires --converged-rejoin"
    );
    let rejoin_metrics_addr: SocketAddr = rejoin_metrics_addr
        .as_deref()
        .unwrap_or("127.0.0.1:9179")
        .parse()
        .expect("RELOADSTALL_REJOIN_METRICS_ADDR must be a SocketAddr");
    let matrix = std::env::var("RELOADSTALL_IXP_WITNESS").ok();
    let ixp_denied = if matrix.as_deref() == Some("filtered") {
        assert!(total % n_peers == 0 && per_peer > 16 && !dualstack_enabled);
        (total - 16..total).collect()
    } else {
        Vec::new()
    };
    let wait_probe = match std::env::var("RELOADSTALL_UPDATE_WAIT").as_deref() {
        Err(_) | Ok("0") => {
            (pacing.is_some() || matrix.is_some()).then(|| update_wait::WaitProbe::silent(n_peers))
        }
        Ok("1") if (flapstorm.is_some() || reloads > 0) && !convergence_only => {
            Some(update_wait::WaitProbe::new(n_peers))
        }
        Ok("1") => {
            eprintln!("RELOADSTALL_UPDATE_WAIT=1 requires a reload or flapstorm run");
            std::process::exit(2);
        }
        Ok(_) => {
            eprintln!("RELOADSTALL_UPDATE_WAIT must be 0 or 1");
            std::process::exit(2);
        }
    };
    let gap = quiet_probe_gap(
        std::env::var("RELOADSTALL_QUIET_PROBE").ok().as_deref(),
        std::env::var("RELOADSTALL_QUIET_GAP_MS").ok().as_deref(),
    )
    .unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    assert!(
        gap.is_none() || wait_probe.is_some(),
        "RELOADSTALL_QUIET_PROBE needs the update-wait probe or its silent pacing twin"
    );
    let wait_probe = wait_probe.map(|p| p.with_quiet_gap(gap));
    let churn_metrics = match env_u64("RELOADSTALL_NEIGHBOR_CHURN", 0) {
        0 => None,
        1 if trip_every > 0 && wait_probe.is_none() && n_peers < 51_200 => reload_metrics_addr,
        _ => {
            eprintln!("neighbor churn needs IPv4 trip mode and one free stub address");
            std::process::exit(2);
        }
    };
    assert!(
        rejoin_metrics_addr.ip().is_loopback() && rejoin_metrics_addr.port() > 0,
        "RELOADSTALL_REJOIN_METRICS_ADDR must be loopback with nonzero port"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(24)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let ctx = Arc::new(Ctx {
            t0: Instant::now(),
            converged_rejoin,
            rejoin_require_eor: !rejoin_coverage_only,
            n_peers,
            per_peer,
            totals,
            churn_writes: Mutex::new(None),
            daemon: SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), port),
            obs: (0..n_peers).map(|_| Obs::new()).collect(),
            extras,
            parse_errors: AtomicU64::new(0),
            churn_cycles: AtomicU64::new(0),
            record_events: AtomicBool::new(true),
            wait_probe,
            pacing,
            ixp_denied,
        });
        if ctx.pacing.is_some() {
            assert!(
                native_sighup && !dualstack() && reloads == 2 && changed_peers == n_peers
                    && pid > 0 && ctx.extras.iter().all(Vec::is_empty)
                    && ibgp_rr.is_none() && trip_every == 0 && filter_count == 0
                    && !converged_rejoin && !no_churn && stage_cmd.is_none()
                    && evidence_dir.is_none() && pre_churn_evidence_dir.is_none()
                    && !ALTERNATE_PREPEND.load(Ordering::Relaxed),
                "pacing windows require two native full-change IPv4 reloads and disjoint inputs"
            );
            if let Err(error) = pacing_windows::run(&ctx, pid, [&policy_live, &policy_b, &policy_a], reload_metrics_addr.unwrap()).await {
                eprintln!("FAIL: pacing windows: {error}");
                std::process::exit(1);
            }
            return;
        }
        if let Some(probe) = ctx.wait_probe.as_ref() {
            println!(
                "# update_wait source={} witness={} prefix={} interval_ms={}",
                probe.source,
                probe.witness,
                update_wait::prefix(),
                update_wait::INTERVAL.as_millis()
            );
        }
        println!(
            "# reloadstall peers={n_peers} changed_peers={changed_peers} \
             stable_peers={} prefixes={total} per_peer={per_peer} pid={pid}",
            n_peers - changed_peers
        );
        if dualstack() {
            println!(
                "# dualstack total_prefixes={total_all} ipv4_prefixes={total} ipv6_prefixes={total6} \
                 distribution=quotient-remainder filter_count={filter_count}"
            );
        }

        // --- Establish all sessions (waves of 64). ---
        let mut stubs: Vec<Stub> = Vec::with_capacity(n_peers as usize);
        let mut establishment_retries = 0u32;
        let mut recovered_peers = 0u32;
        for wave in (0..n_peers).collect::<Vec<_>>().chunks(64) {
            let mut handles = Vec::new();
            for &i in wave {
                let c = Arc::clone(&ctx);
                handles.push((i, tokio::spawn(establish_stub(c, i, false))));
            }
            for (i, h) in handles {
                match h.await.unwrap() {
                    Ok((stub, retries)) => {
                        establishment_retries += retries;
                        recovered_peers += u32::from(retries > 0);
                        stubs.push(stub);
                    }
                    Err(e) => {
                        eprintln!("stub {i} failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!(
            "established {} at {:.1}s",
            stubs.len(),
            ctx.t0.elapsed().as_secs_f64()
        );
        println!(
            "establishment transport_retries={establishment_retries} recovered_peers={recovered_peers}"
        );

        let expected = u64::from(total - per_peer) - ctx.ixp_denied.len() as u64;
        // Per-observer completion target: overlap second announcers also
        // exclude their extra announced prefixes (a member never depends on
        // receiving what it announces; grouped mode may legitimately
        // suppress those toward the best-path announcer).
        let targets: Vec<u64> = if live {
            (0..n_peers).map(|i| u64::from(flagship::expected(&ctx, i))).collect()
        } else { ctx
            .extras
            .iter()
            .enumerate()
            .map(|(i, extra)| u64::from(total - member_slice(total, n_peers, i as u32).1) - extra.len() as u64)
            .zip(0..)
            .map(|(target, i)| {
                target - ctx.denied_to(i as u32).len() as u64
                    - rs_control_tags::TAGS.get().map_or(0, |tags| tags.suppressed[i].len() as u64)
            })
            .collect() };
        let targets6: Vec<u64> = (0..n_peers)
            .map(|i| u64::from(total6 - member_slice(total6, n_peers, i).1))
            .collect();
        let exact_initial = convergence_only || needs_first_exact_bitmap(reloads, flapstorm); // FIRST_EXACT_ARM:
        // Live flagships use the inventory, not the arrival-only tracker.
        let exact_initial = exact_initial && !live;
        // Dual-stack always gates on the exact per-family bitmaps: a
        // combined announcement count could be met by one family alone.
        let exact_initial = exact_initial || dualstack();
        if exact_initial {
            for (i, observer) in ctx.obs.iter().enumerate() {
                let (own_start, own_len) = member_slice(total, n_peers, i as u32);
                let mut generation = observer.generation.lock().unwrap();
                generation.reset(total, u64::from(total - own_len), own_start, own_len);
                generation.exclude_extra(&ctx.extras[i]);
                if !ctx.ixp_denied.is_empty() {
                    generation.exclude_extra(ctx.denied_to(i as u32));
                }
                if let Some(tags) = rs_control_tags::TAGS.get() {
                    generation.withhold(&tags.suppressed[i]);
                }
                if dualstack() {
                    let mut generation6 = observer.generation6.lock().unwrap();
                    let (own_start6, own_len6) = member_slice(total6, n_peers, i as u32);
                    generation6.reset(total6, u64::from(total6 - own_len6), own_start6, own_len6);
                }
                let mode = &observer.flap_mode;
                mode.store(FLAP_TRACK_ANNOUNCES, Ordering::Release);
            }
        }
        // --- Announce base table (FIRST_EXACT_SEND). ---
        for i in 0..n_peers {
            for m in announced_msgs(&ctx, i) {
                stubs[i as usize].tx.send(m.into()).await.unwrap();
            }
            if dualstack() {
                for m in announce6_msgs(i, &own_slice6(&ctx, i)) {
                    stubs[i as usize].tx.send(m.into()).await.unwrap();
                }
            }
            if live && i == flagship::V6_SOURCE {
                for msg in announce6_msgs(i, &[base_prefix6(0)]) {
                    stubs[i as usize].tx.send(msg.into()).await.unwrap();
                }
            }
            if live && i != 2 {
                stubs[i as usize].tx.send(withdraw6_msg(&[]).into()).await.unwrap();
            }
            if converged_rejoin || (live && i != 2) {
                stubs[i as usize].tx.send(withdraw_msg(&[]).into()).await.unwrap();
            }
        }
        // Require every observer's table-minus-own-slice; abort stalls (LAN-449).
        let mut last_sum = 0u64;
        let mut last_progress = Instant::now();
        let unique = loop { // FIRST_EXACT_COUNT_LOOP:
            tokio::time::sleep(Duration::from_millis(200)).await;
            let counts: Vec<u64> = ctx
                .obs
                .iter()
                .map(|observer| {
                    if live {
                        observer.live.lock().unwrap().count()
                    } else if exact_initial {
                        observer.generation.lock().unwrap().unique
                    } else {
                        observer.base_ann_total.load(Ordering::Relaxed)
                    }
                })
                .collect();
            // Dual-stack: the IPv6 bitmap must ALSO reach its own target at
            // every observer (its family-specific target; no overlap dimension).
            let counts6: Vec<u64> = if dualstack() {
                ctx.obs
                    .iter()
                    .map(|observer| observer.generation6.lock().unwrap().unique)
                    .collect()
            } else {
                Vec::new()
            };
            if counts
                .iter()
                .zip(&targets)
                .all(|(count, target)| count >= target)
                && counts6
                    .iter()
                    .zip(&targets6)
                    .all(|(count, target)| count >= target)
            {
                break (counts, counts6);
            }
            let sum: u64 = counts.iter().sum::<u64>() + counts6.iter().sum::<u64>();
            // Before the first observed announcement, allow the larger
            // FIRST_OUTPUT_WINDOW: large-policy imports compute for
            // minutes before anything reaches the wire.
            let window = if last_sum == 0 {
                FIRST_OUTPUT_WINDOW
            } else {
                STALL_WINDOW
            };
            if sum > last_sum {
                last_sum = sum;
                last_progress = Instant::now();
            } else if last_progress.elapsed() > window {
                let below: Vec<(usize, u64)> = counts
                    .iter()
                    .enumerate()
                    .filter(|&(i, &c)| c < targets[i])
                    .map(|(i, &c)| (i, c))
                    .collect();
                let below6: Vec<(usize, u64)> = counts6
                    .iter()
                    .enumerate()
                    .filter(|&(i, &c)| c < targets6[i])
                    .map(|(i, &c)| (i, c))
                    .collect();
                eprintln!(
                    "FAIL: base-table convergence stalled for {}s: expected >= {expected} \
                     base prefixes per observer, {} of {n_peers} observers below; \
                     first stalled (observer, observed): {:?}",
                    window.as_secs(),
                    below.len(),
                    &below[..below.len().min(10)]
                );
                if dualstack() {
                    eprintln!(
                        "FAIL: ipv6 convergence: {} of {n_peers} observers below; \
                         first stalled (observer, observed): {:?}",
                        below6.len(),
                        &below6[..below6.len().min(10)]
                    );
                }
                std::process::exit(1);
            }
        };
        let (unique, unique6) = unique;
        if exact_initial {
            if !convergence_only {
                for observer in &ctx.obs {
                    let _g = observer.generation.lock().unwrap();
                    observer.flap_mode.store(FLAP_OFF, Ordering::Release);
                }
            } // FIRST_EXACT_RECEIPT
            if dualstack() {
                println!(
                    "first_exact_bitmap,mode=reload,peers={n_peers},total={total},per_peer_min={},per_peer_max={},expected_min={},expected_max={},completed={},min_unique={},max_unique={}",
                    total / n_peers, total.div_ceil(n_peers), targets.iter().min().unwrap(), targets.iter().max().unwrap(),
                    unique.iter().zip(&targets).filter(|(count, target)| count >= target).count(),
                    unique.iter().min().unwrap(), unique.iter().max().unwrap()
                );
            } else {
            println!(
                "first_exact_bitmap,mode={},peers={n_peers},total={total},per_peer={per_peer},expected={expected},completed={},min_unique={},max_unique={}",
                if convergence_only {
                    "convergence-only"
                } else if flapstorm.is_some() {
                    "flapstorm"
                } else if ibgp_rr.is_some() {
                    "ibgp-rr"
                } else {
                    "reload"
                },
                unique
                    .iter()
                    .zip(&targets)
                    .filter(|(count, target)| count >= target)
                    .count(),
                unique.iter().min().unwrap(),
                unique.iter().max().unwrap()
            );
            }
            if dualstack() {
                println!(
                    "first_exact_bitmap6,mode=reload,peers={n_peers},total={total6},per_peer_min={},per_peer_max={},expected_min={},expected_max={},completed={},min_unique={},max_unique={}",
                    total6 / n_peers,
                    total6.div_ceil(n_peers),
                    targets6.iter().min().unwrap(),
                    targets6.iter().max().unwrap(),
                    unique6
                        .iter()
                        .zip(&targets6)
                        .filter(|(count, target)| count >= target)
                        .count(),
                    unique6.iter().min().unwrap(),
                    unique6.iter().max().unwrap()
                );
            }
        }
        if dualstack() {
            println!(
                "converged exact per-family observer inventories at {:.1}s rss_mib={}",
                ctx.t0.elapsed().as_secs_f64(),
                rss_mib(pid)
            );
        } else {
        if live {
            flagship::full(&ctx, 0).await;
        }
        println!(
            "converged (>= {}/observer) at {:.1}s rss_mib={}",
            targets.iter().min().unwrap(),
            ctx.t0.elapsed().as_secs_f64(),
            rss_mib(pid)
        );
        }

        if convergence_only {
            let evidence_dir = evidence_dir.as_deref().unwrap();
            let check = |stage| {
                let (up, parse_errors, min_unique, max_unique) =
                    convergence_integrity(&ctx);
                if !convergence_integrity_valid(
                    n_peers as usize,
                    expected,
                    up,
                    parse_errors,
                    min_unique,
                    max_unique,
                ) {
                    eprintln!(
                        "FAIL: convergence-only {stage} integrity check failed: unique={min_unique}..{max_unique} expected={expected}, sessions_up={up}/{n_peers}, parse_errors={parse_errors}"
                    );
                    std::process::exit(1);
                }
                (up, parse_errors, min_unique, max_unique)
            };
            check("pre-ack"); // CONVERGENCE_ONLY_INTEGRITY_CALL
            if let Err(error) = await_evidence_capture(evidence_dir, EVIDENCE_TIMEOUT).await {
                eprintln!("FAIL: convergence-only evidence handshake failed: {error}");
                std::process::exit(1);
            }
            let (up, parse_errors, min_unique, max_unique) =
                check("post-ack"); // CONVERGENCE_ONLY_INTEGRITY_CALL
            for observer in &ctx.obs {
                let _generation = observer.generation.lock().unwrap();
                observer.flap_mode.store(FLAP_OFF, Ordering::Release);
            } // CONVERGENCE_ONLY_DISARM
            println!(
                "convergence_only_receipt,peers={n_peers},prefixes={total},per_peer={per_peer},expected={expected},min_unique={min_unique},max_unique={max_unique},sessions_up={up},parse_errors={parse_errors}"
            );
            finish_or_exit(stubs, Vec::new()).await;
            print_refresh_accounting(&ctx);
            std::process::exit(0);
        }

        if let Some(evidence_dir) = pre_churn_evidence_dir.as_deref() {
            if let Err(error) =
                await_pre_churn_evidence_capture(evidence_dir, PRE_CHURN_EVIDENCE_TIMEOUT).await
            {
                eprintln!("FAIL: pre-churn evidence handshake failed: {error}");
                std::process::exit(1);
            }
        }

        // --- Start churn: last CHURNERS stubs flap a dedicated block. ---
        let churn_tasks = start_churn(no_churn, &stubs, &ctx);
        let wait_probe_task = update_wait::start(&ctx).await;
        if matrix.is_some() {
            update_wait::bracket(&ctx).await.expect("IXP witness is not receiving updates");
        }
        if !no_churn {
            // Let churn reach steady state.
            tokio::time::sleep(Duration::from_secs(3)).await;
        }

        // --- Control window. ---
        if !no_churn {
            *ctx.churn_writes.lock().unwrap() = Some(Vec::new());
        }
        update_wait::set_phase(&ctx, "control");
        let cs = now_us(&ctx);
        tokio::time::sleep(Duration::from_secs(control_secs)).await;
        let ce = now_us(&ctx);
        let control_churn_writes = ctx.churn_writes.lock().unwrap().take();
        let gaps: Vec<f64> = (0..n_peers as usize)
            .map(|i| max_gap_ms(&ctx, i, cs, ce, true))
            .collect();
        stats_line("control_maxgap_ms", gaps);
        if dualstack() {
            for (label, family) in [("v4", FAMILY_V4), ("v6", FAMILY_V6)] {
                let gaps: Vec<f64> = (0..n_peers as usize)
                    .map(|i| max_gap_ms_family(&ctx, i, cs, ce, true, Some(family)))
                    .collect();
                stats_line(&format!("control_maxgap_{label}_ms"), gaps);
            }
        }
        println!("control_rss_mib {}", rss_mib(pid));
        if let Some(writes) = control_churn_writes {
            let gap_us = churn_write_max_gap_us(&writes, cs, ce);
            println!(
                "control_churn_write_maxgap_ms {:.1} bound_ms {:.2} writes {}",
                gap_us as f64 / 1000.0,
                CONTROL_CHURN_GAP_BOUND_US as f64 / 1000.0,
                writes.len()
            );
            // The iBGP-RR soak reports no gap-based stall, so it only logs the line.
            if let Some(reason) = control_churn_invalid(gap_us).filter(|_| ibgp_rr.is_none()) {
                eprintln!("INVALID: {reason}");
                std::process::exit(3);
            }
        }

        // --- Flapstorm mode: an alternative to the reload loop. ---
        if let Some(k) = flapstorm {
            let mut prior_high = 0;
            if let Some(addr) = notification_metrics_addr {
                if n_peers != 700 || total != 400_400 || k != 50 {
                    eprintln!("RELOADSTALL_SESSION_NOTIFICATION_METRICS_ADDR requires the 700-peer, 400400-prefix, 50-flap receipt shape");
                    std::process::exit(2);
                }
                let up = ctx.obs.iter().filter(|o| o.established.load(Ordering::Relaxed)).count();
                let completed = unique.iter().zip(&targets).filter(|(count, target)| count >= target).count();
                let errors = ctx.parse_errors.load(Ordering::Relaxed);
                if up != 700 || completed != 700 || errors != 0 { eprintln!("FAIL: initial receipt integrity: sessions={up}, completions={completed}, parse_errors={errors}"); std::process::exit(1); }
                notification_checkpoint(addr, ("initial_drained", 0, up, completed, expected as u32, errors), &mut prior_high).await;
            }
            if converged_rejoin {
                update_wait::set_phase(&ctx, "converged_rejoin");
                if let Err(error) = run_converged_rejoin(
                    &ctx, &mut stubs, k, flap_rounds, pid, rejoin_metrics_addr,
                ).await {
                    eprintln!("FAIL: converged rejoin: {error}");
                    std::process::exit(1);
                }
            } else {
                run_flapstorm(
                    &ctx,
                    &mut stubs,
                    k,
                    flap_rounds,
                    pid,
                    notification_metrics_addr,
                    heap_metrics_addr,
                    &mut prior_high,
                )
                .await;
            }
            update_wait::finish(&ctx, wait_probe_task).await;
            println!("done rss_mib={}", rss_mib(pid));
            let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
            if parse_errors > 0 {
                eprintln!(
                    "FAIL: {parse_errors} daemon UPDATE decode error(s) — a wire defect; measurement is invalid"
                );
                std::process::exit(1);
            }
            finish_or_exit(stubs, churn_tasks).await;
            print_refresh_accounting(&ctx);
            std::process::exit(0);
        }

        // --- iBGP-RR soak mode: churn hold + terminal refresh verify. ---
        if ibgp_rr.is_some() {
            run_ibgp_rr_soak(&ctx, &mut stubs, ibgp_hold_secs, pid).await;
            println!("done rss_mib={}", rss_mib(pid));
            let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
            if parse_errors > 0 {
                eprintln!(
                    "FAIL: {parse_errors} daemon UPDATE decode error(s) — a wire defect; measurement is invalid"
                );
                std::process::exit(1);
            }
            finish_or_exit(stubs, churn_tasks).await;
            print_refresh_accounting(&ctx);
            std::process::exit(0);
        }

        println!(
            "reloadstall_csv_header,reload,peers_total,peers_changed,peers_stable,prefixes,\
             completion_p50_s,completion_p95_s,completion_max_s,\
             changed_maxgap_p50_ms,changed_maxgap_p95_ms,changed_maxgap_max_ms,\
             all_observer_maxgap_p50_ms,all_observer_maxgap_p95_ms,\
             all_observer_maxgap_max_ms,changed_first_generation_update_p50_ms,\
             changed_first_generation_update_p95_ms,changed_first_generation_update_max_ms,\
             rss_before_mib,rss_after_mib,stable_marker_peers,sessions_up,parse_errors"
        );
        if reload_metrics_addr.is_some() {
            println!(
                "reloadstall_actor_scrape_csv_header,reload,seq,window,since_trigger_ms,actor_poll_max_us"
            );
            println!(
                "reloadstall_actor_csv_header,reload,outcome,scrapes,actor_poll_pre_us,\
                 actor_poll_stage_us,actor_poll_max_us,phase_lines,phase_outcome,cohort_targets,remainder_targets,\
                 authoritative_remainder_apply_us,phase_total_us"
            );
            println!("reloadstall_actor_run_csv_header,reloads,actor_poll_max_us");
        }
        let mut run_actor_max_us: Option<u64> = None;
        if trip_every > 0 {
            println!(
                "trip_csv_header,trip,peers_total,teardown_s,withdraw_s,holddown_s,\
                 reannounce_s,rss_mib,sessions_up,parse_errors"
            );
        }

        if dualstack() {
            println!(
                "reloadstall_dualstack_csv_header,reload,peers_total,peers_changed,\
                 prefixes_total,ipv4_prefixes,ipv6_prefixes,generation,filter_count,\
                 v4_completion_p50_s,v4_completion_p95_s,v4_completion_max_s,\
                 v6_completion_p50_s,v6_completion_p95_s,v6_completion_max_s,\
                 v4_maxgap_p50_ms,v4_maxgap_p95_ms,v4_maxgap_max_ms,\
                 v6_maxgap_p50_ms,v6_maxgap_p95_ms,v6_maxgap_max_ms,\
                 v4_first_generation_update_p50_ms,v4_first_generation_update_p95_ms,\
                 v4_first_generation_update_max_ms,v6_first_generation_update_p50_ms,\
                 v6_first_generation_update_p95_ms,v6_first_generation_update_max_ms,\
                 v4_filtered_withdrawn,v4_filtered_expected,v6_filtered_withdrawn,\
                 v6_filtered_expected,filtered_leaked,bystander_withdrawn,stable_withdrawn,\
                 duplicate_withdrawn,stable_marker_peers_v4,stable_marker_peers_v6,\
                 sessions_up,parse_errors"
            );
        }

        // --- Reload loop. ---
        for r in 1..=reloads {
            // Only one reload window's UPDATE observations are ever read;
            // quiesce and trip cycles are not part of any gap window.
            ctx.record_events.store(true, Ordering::Release);
            // Snapshot before staging or timing the signal. Wire delivery may
            // finish before an apply acknowledgement fails and compensation
            // restores the prior generation; it is not a commit receipt.
            let (reload_before, actor_pre_us) = match reload_metrics_addr {
                Some(addr) => {
                    let (outcomes, actor) = fetch_pre_trigger_sample(addr, r).await;
                    (Some(outcomes), actor)
                }
                None => (None, None),
            };
            let transitions_before = match reload_metrics_addr {
                Some(addr) => policy_transitions(addr).await,
                None => None,
            };
            let next = if r % 2 == 1 { &policy_b } else { &policy_a };
            let expected_community = if r % 2 == 1 {
                COMMUNITY_GEN_B
            } else {
                COMMUNITY_GEN_A
            };
            // Filtering shape: generation B rejects the named base indexes
            // 0..filter_count of every family; generation A permits them again.
            let filtered: Vec<u32> = if r % 2 == 1 {
                (0..filter_count).collect()
            } else {
                Vec::new()
            };
            std::fs::copy(next, &policy_live).unwrap();
            if let Some(cmd) = &stage_cmd {
                let generation = if r % 2 == 1 { "b" } else { "a" };
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(cmd)
                    .env("RELOADSTALL_STAGE_GENERATION", generation)
                    .env("RELOADSTALL_STAGE_RELOAD", r.to_string())
                    .status();
                if !matches!(&status, Ok(status) if status.success()) {
                    eprintln!("reload {r} pre-trigger stage failed: {status:?}");
                    std::process::exit(1);
                }
            }
            let rss_before = rss_mib(pid);
            // Cumulative base-withdrawal snapshot: any growth at a STABLE
            // observer during this cycle is bystander damage.
            let withdrawn_before: Vec<(u64, u64)> = ctx
                .obs
                .iter()
                .map(|observer| {
                    (
                        observer.base_withdrawn.load(Ordering::Relaxed),
                        observer.base_withdrawn6.load(Ordering::Relaxed),
                    )
                })
                .collect();
            // Disarm, then fail on anything the previous cycle latched after
            // its last check, before the reset below clears it. That cycle's
            // actor row is already printed.
            let changed = &ctx.obs[..changed_peers as usize];
            for observer in changed {
                observer.expected_community.store(0, Ordering::Release);
            }
            if let Some(error) = latched_pair_error(changed, r - 1) {
                exit_after_actor_rows(None, run_actor_max_us, Some(error)).await;
            }
            for (i, observer) in ctx
                .obs
                .iter()
                .take(changed_peers as usize)
                .enumerate()
            {
                observer.expected_community.store(0, Ordering::Release);
                let (own_start, own_len) = member_slice(total, n_peers, i as u32);
                let mut generation = observer.generation.lock().unwrap();
                generation.reset(total, u64::from(total - own_len), own_start, own_len);
                generation.exclude_extra(&ctx.extras[i]);
                if !ctx.ixp_denied.is_empty() {
                    generation.exclude_extra(ctx.denied_to(i as u32));
                }
                if let Some(tags) = rs_control_tags::TAGS.get() {
                    generation.withhold(&tags.suppressed[i]);
                }
                generation.set_filtered(&filtered);
                generation.export_pair = observer_pairs.get(i).copied();
                drop(generation);
                if dualstack() {
                    let mut generation6 = observer.generation6.lock().unwrap();
                    let (own_start6, own_len6) = member_slice(total6, n_peers, i as u32);
                    generation6.reset(total6, u64::from(total6 - own_len6), own_start6, own_len6);
                    generation6.set_filtered(&filtered);
                    generation6.export_pair = observer_pairs.get(i).copied();
                }
            }
            // The tracker stays disarmed until its trigger timestamp exists,
            // so a delayed UPDATE from an older A/B generation cannot become
            // pre-trigger evidence (or underflow the duration below).
            if dualstack() {
                *ctx.churn_writes.lock().unwrap() = Some(Vec::new());
            }
            if paced_readers > 0 {
                arm_reader_pacing(&ctx, paced_readers, ReaderPacing { round: r, ..reader_pacing }).await;
                println!("reload {r} reader_pacing count={paced_readers} pause_ms={} delay_ms={} bytes={}",
                    reader_pacing.pause.as_millis(), reader_pacing.delay.as_millis(), reader_pacing.bytes);
            }
            // Close the staging window right before the trigger: this scrape
            // resets the actor gauge, so staging work (a stage command waiting
            // for a previous roster to settle) never lands in this reload.
            let actor_stage_us = match reload_metrics_addr {
                Some(addr) => fetch_pre_trigger_sample(addr, r).await.1,
                None => None,
            };
            // The phase-line offset is taken here too, after staging, so a
            // reload a stage command causes is never attributed to this one.
            let daemon_log_at_trigger = daemon_log
                .as_deref()
                .map(|path| (path.to_owned(), daemon_log_len(path)));
            let t_hup = now_us(&ctx);
            update_wait::set_phase(&ctx, format!("reload{r}"));
            let mut actor_window = reload_before.map(|before| {
                ActorWindow::new(r, before, actor_pre_us, actor_stage_us, daemon_log_at_trigger)
            });
            for observer in ctx.obs.iter().take(changed_peers as usize) {
                // An observer with nothing to receive (every route withheld
                // from it) completes at the trigger.
                observer.generation.lock().unwrap().maybe_complete(t_hup);
                observer
                    .expected_community
                    .store(expected_community, Ordering::Release);
            }
            let parked = live.then(|| tokio::spawn(flagship::park_in_reload(r)));
            let expected_stable = usize::try_from(n_peers - changed_peers).unwrap();
            if let Some(cmd) = &reload_cmd {
                // Matrix cells (BIRD/OpenBGPD) reload via a command, e.g.
                // `docker exec <c> birdc configure`; nonzero exit = reload
                // failure, same handling as a failed SIGHUP.
                println!("reload {r} reload_cmd wall_us={} policy={next}", wall_us());
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(cmd)
                    .status();
                if !matches!(&status, Ok(s) if s.success()) {
                    eprintln!("reload {r} reload_cmd failed: {status:?}");
                    // Command reloads have no metrics window to report.
                    std::process::exit(1);
                }
            } else {
                println!("reload {r} SIGHUP wall_us={} policy={next}", wall_us());
                let kill_rc = unsafe { libc::kill(pid, libc::SIGHUP) };
                if kill_rc != 0 {
                    let error = std::io::Error::last_os_error();
                    exit_after_actor_rows(
                        actor_window.as_mut(),
                        run_actor_max_us,
                        Some(format!("reload {r} failed to deliver SIGHUP: {error}")),
                    )
                    .await;
                }
            }
            // Completion is intentionally scoped to observers whose effective
            // export chain changed. Stable proof starts only after every
            // changed observer has the new generation, below.
            // Progress watchdog, not an absolute deadline: full-fleet
            // re-advertisement time scales with peers x prefixes, so any
            // fixed deadline falsely fails some larger shape while the wire
            // is still delivering. Fail loudly only when no changed observer
            // makes generation progress for STALL_WINDOW.
            let progress_sum = || -> Result<u64, String> {
                let mut total = 0;
                for (i, obs) in ctx.obs[..changed_peers as usize].iter().enumerate() {
                    let read = |g: &GenerationProgress, family| {
                        if let Some(error) = &g.pair_error {
                            return Err(format!("FAIL: reload {r} observer {i} {family}: {error}"));
                        }
                        Ok(g.unique + g.filtered_withdrawn)
                    };
                    total += read(&obs.generation.lock().unwrap(), "ipv4")?;
                    if dualstack() {
                        total += read(&obs.generation6.lock().unwrap(), "ipv6")?;
                    }
                }
                Ok(total)
            };
            let mut last_unique = 0u64;
            let mut last_progress = Instant::now();
            let mut ticks = 0u32;
            let mut applied = reload_before.is_none();
            let mut delivery_reported = false;
            let mut next_settlement_check = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if !applied && Instant::now() >= next_settlement_check {
                    let sample = match fetch_settlement_sample(reload_metrics_addr.unwrap()).await {
                        Ok(sample) => sample,
                        Err(error) => {
                            exit_after_actor_rows(
                                actor_window.as_mut(),
                                run_actor_max_us,
                                Some(format!("FAIL: reload {r} {error}")),
                            )
                            .await
                        }
                    };
                    let after = sample.0;
                    actor_window.as_mut().unwrap().record(sample);
                    let settled = reload_applied(reload_before.unwrap(), after);
                    if let Err(error) = settled {
                        // The failed reload's actor row carries its outcome
                        // (a rollback is `rejected_no_effect`).
                        exit_after_actor_rows(
                            actor_window.as_mut(),
                            run_actor_max_us,
                            Some(format!(
                                "FAIL: reload {r} {error}; see daemon log for rejection details"
                            )),
                        )
                        .await
                    }
                    applied = settled.unwrap();
                    if applied {
                        println!("reload {r} daemon_applied complete_before={} complete_after={}", reload_before.unwrap()[0], after[0]);
                    }
                    next_settlement_check = Instant::now() + Duration::from_secs(1);
                }
                let sum = match progress_sum() {
                    Ok(sum) => sum,
                    Err(error) => exit_after_actor_rows(actor_window.as_mut(), run_actor_max_us, Some(error)).await,
                };
                let done =
                    (0..changed_peers as usize).all(|i| completion_us(&ctx, i).is_some());
                if done && !applied && !delivery_reported {
                    println!("reload {r} receiver_barriers_complete awaiting_daemon_settlement");
                    delivery_reported = true;
                }
                if done && applied {
                    break;
                }
                ticks += 1;
                if ticks.is_multiple_of(100) {
                    let sat = (0..changed_peers as usize)
                        .filter(|&i| completion_us(&ctx, i).is_some())
                        .count();
                    eprintln!("reload {r} progress: complete={sat}/{changed_peers}");
                }
                // Before the first re-advertised prefix, allow the
                // larger FIRST_OUTPUT_WINDOW: a large-policy reload
                // re-parses and recompiles for minutes before the
                // first marker UPDATE reaches the wire (the reload
                // completion/stall *measurements* are timestamp-based
                // and unaffected by this watchdog).
                let window = if last_unique == 0 {
                    FIRST_OUTPUT_WINDOW
                } else {
                    STALL_WINDOW
                };
                if sum > last_unique {
                    last_unique = sum;
                    last_progress = Instant::now();
                } else if last_progress.elapsed() > window {
                    if done && !applied {
                        exit_after_actor_rows(
                            actor_window.as_mut(),
                            run_actor_max_us,
                            Some(format!("FAIL: reload {r} receiver delivery completed but daemon SIGHUP settlement is missing")),
                        )
                        .await;
                    }
                    println!(
                        "reload {r} STALLED: no re-advertisement progress for {}s",
                        window.as_secs()
                    );
                    let sat = (0..changed_peers as usize)
                        .filter(|&i| completion_us(&ctx, i).is_some())
                        .count();
                    eprintln!("reload {r} observers_complete {sat}/{changed_peers}");
                    // Per-observer expected-vs-observed for the first few
                    // incomplete observers, so a wedge here is diagnosable.
                    for i in (0..changed_peers as usize)
                        .filter(|&i| completion_us(&ctx, i).is_none())
                        .take(10)
                    {
                        let g = ctx.obs[i].generation.lock().unwrap();
                        eprintln!(
                            "reload {r} observer {i} incomplete: unique={}/{} filtered_withdrawn={}/{}",
                            g.unique,
                            g.target,
                            g.filtered_withdrawn,
                            g.filtered.len()
                        );
                        drop(g);
                        if dualstack() {
                            let g6 = ctx.obs[i].generation6.lock().unwrap();
                            eprintln!(
                                "reload {r} observer {i} ipv6 incomplete: unique={}/{} filtered_withdrawn={}/{}",
                                g6.unique,
                                g6.target,
                                g6.filtered_withdrawn,
                                g6.filtered.len()
                            );
                        }
                    }
                    // The STALLED line and diagnostics above are not `FAIL:`
                    // markers, so the runner has not stopped the harness yet.
                    exit_after_actor_rows(actor_window.as_mut(), run_actor_max_us, None).await;
                }
            }
            let reload_end_us = (0..changed_peers as usize)
                .filter_map(|i| completion_us(&ctx, i))
                .max()
                .expect("changed_peers is non-zero and every observer completed");
            // Close the actor window at receiver completion: settlement
            // scrapes stop at the outcome, but RIB work can continue until the
            // last changed observer has the new generation.
            if let Some(window) = actor_window.as_mut() {
                match fetch_settlement_sample(reload_metrics_addr.unwrap()).await {
                    Ok(sample) => window.record(sample),
                    Err(error) => {
                        exit_after_actor_rows(
                            Some(window),
                            run_actor_max_us,
                            Some(format!("FAIL: reload {r} {error}")),
                        )
                        .await
                    }
                }
                let (row, log_error) = window.take_row(20).await;
                println!("{}", row.expect("the window reports once, here"));
                run_actor_max_us = run_actor_max_us.max(window.max_us);
                if let Some(error) = log_error {
                    exit_after_actor_rows(
                        Some(window),
                        run_actor_max_us,
                        Some(format!("FAIL: reload {r} {error}")),
                    )
                    .await;
                }
            }
            // Which export-policy transition path this reload took: the
            // `bgp_rib_policy_transition_total` increase by outcome.
            if let (Some(addr), Some(before)) = (reload_metrics_addr, &transitions_before) {
                let delta = match policy_transitions(addr).await {
                    Some(after) => pacing_windows::delta(before, &after).unwrap_or_else(|error| format!("{error:?}")),
                    None => "absent".to_owned(),
                };
                println!("reloadstall_policy_transition,{r},{delta}");
            }
            // A route its control communities withhold from an observer must
            // never reach it. A later delivery stays latched in `pair_error`
            // for the next reset's and the final teardown's checks.
            if rs_control_tags::TAGS.get().is_some() {
                let leaked: u64 = ctx.obs[..changed_peers as usize]
                    .iter()
                    .map(|observer| observer.generation.lock().unwrap().withheld_delivered)
                    .sum();
                println!("reloadstall_rs_control_leaks,{r},{leaked}");
                if leaked > 0 {
                    exit_after_actor_rows(
                        None,
                        run_actor_max_us,
                        Some(format!("FAIL: reload {r} delivered {leaked} RS-control-withheld routes")),
                    )
                    .await;
                }
            }
            if dualstack() {
                let writes = ctx.churn_writes.lock().unwrap().take().unwrap();
                let v4 = churn_window(&writes, FAMILY_V4, t_hup, reload_end_us);
                let v6 = churn_window(&writes, FAMILY_V6, t_hup, reload_end_us);
                println!(
                    "reloadstall_churn_overlap,reload={r},trigger_us={t_hup},completion_us={reload_end_us},v4_writes={},v4_first_us={:?},v4_last_us={:?},v6_writes={},v6_first_us={:?},v6_last_us={:?},overlap_observed={}",
                    v4.0, v4.1, v4.2, v6.0, v6.1, v6.2, v4.0 > 0 && v6.0 > 0
                );
            }
            // Reset the evidence threshold only after the changed cohort has
            // fully received the target generation. Fresh stable-marker churn
            // after this point proves stable observers retained stable-out
            // through the completed transition, rather than merely sampling
            // an UPDATE queued before or during it.
            let marker_since_us = now_us(&ctx);
            let mut stable_ticks = 0u32;
            let mut last_stable = 0usize;
            let mut stable_progress = Instant::now();
            loop {
                let stable_marker_peers =
                    stable_marker_peers_since(&ctx, changed_peers, marker_since_us);
                if stable_marker_peers == expected_stable {
                    break;
                }
                if stable_marker_peers > last_stable {
                    last_stable = stable_marker_peers;
                    stable_progress = Instant::now();
                } else if stable_progress.elapsed() > STALL_WINDOW {
                    exit_after_actor_rows(
                        actor_window.as_mut(),
                        run_actor_max_us,
                        Some(format!(
                            "reload {r} STALLED: no post-completion stable-marker progress for {}s: {stable_marker_peers}/{expected_stable}",
                            STALL_WINDOW.as_secs()
                        )),
                    )
                    .await;
                }
                stable_ticks += 1;
                if stable_ticks.is_multiple_of(20) {
                    eprintln!(
                        "reload {r} post-completion stable markers: {stable_marker_peers}/{expected_stable}"
                    );
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // Changed-observer completion and gap metrics preserve the
            // historical measurement. The all-observer gap extends through
            // the slowest changed observer so stable sessions cannot disappear
            // from the receipt just because they have no completion marker.
            let mut comp_s: Vec<f64> = Vec::new();
            let mut gaps: Vec<f64> = Vec::new();
            let mut firsts: Vec<f64> = Vec::new();
            for i in 0..changed_peers as usize {
                if let Some(tc) = completion_us(&ctx, i) {
                    comp_s.push((tc - t_hup) as f64 / 1e6);
                    gaps.push(max_gap_ms(&ctx, i, t_hup, tc, false));
                    // Leading generation stall: trigger -> first base-prefix
                    // UPDATE carrying the expected generation marker.
                    let generation = ctx.obs[i].generation.lock().unwrap();
                    if let Some(first) = generation.first_marker_base_at_us {
                        let elapsed = first
                            .checked_sub(t_hup)
                            .expect("generation evidence predates reload trigger");
                        firsts.push(elapsed as f64 / 1000.0);
                    }
                }
            }
            let all_observer_gaps: Vec<f64> = (0..n_peers as usize)
                .map(|i| max_gap_ms(&ctx, i, t_hup, reload_end_us, true))
                .collect();
            let completion = stats_line(&format!("reload {r} completion_s"), comp_s);
            let changed_gap = stats_line(&format!("reload {r} maxgap_ms"), gaps);
            let all_gap = stats_line(
                &format!("reload {r} all_observer_maxgap_ms"),
                all_observer_gaps,
            );
            let first_generation_update = stats_line(
                &format!("reload {r} changed_first_generation_update_ms"),
                firsts,
            );
            if paced_readers > 0 {
                if !reader_pacing.pause.is_zero() {
                    let activated = ctx.obs.iter().take(paced_readers)
                        .filter(|observer| observer.reader_pause_started.load(Ordering::Acquire) == r)
                        .count();
                    println!("reload {r} stopped_readers_activated {activated}/{paced_readers}");
                    if activated != paced_readers {
                        exit_after_actor_rows(
                            actor_window.as_mut(),
                            run_actor_max_us,
                            Some(format!("FAIL: reload {r} a stopped reader saw no current-generation UPDATE")),
                        )
                        .await;
                    }
                }
                stats_line(&format!("reload {r} healthy_completion_s"),
                    (paced_readers..changed_peers as usize).filter_map(|i| completion_us(&ctx, i))
                        .map(|tc| (tc - t_hup) as f64 / 1e6).collect());
                stats_line(&format!("reload {r} healthy_maxgap_ms"),
                    (paced_readers..n_peers as usize)
                        .map(|i| max_gap_ms(&ctx, i, t_hup, reload_end_us, true)).collect());
            }
            let rss_after = rss_mib(pid);
            println!(
                "reload {r} rss_mib before={rss_before} after={} comms_sample={:?}",
                rss_after,
                ctx.obs[0].last_comms.lock().unwrap().clone()
            );
            let up = ctx
                .obs
                .iter()
                .filter(|o| o.established.load(Ordering::Relaxed))
                .count();
            println!("reload {r} sessions_up {up}/{n_peers}");
            let stable_marker_peers =
                stable_marker_peers_since(&ctx, changed_peers, marker_since_us);
            println!(
                "reload {r} stable_marker_peers {stable_marker_peers}/{expected_stable}"
            );
            let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
            // Named-churn and bystander accounting for this cycle.
            let mut filtered_withdrawn = [0u64; 2];
            let mut filtered_expected = [0u64; 2];
            let mut filtered_leaked = 0u64;
            let mut bystander_withdrawn = 0u64;
            let mut duplicate_withdrawn = 0u64;
            for obs in &ctx.obs[..changed_peers as usize] {
                let trackers = [
                    Some(obs.generation.lock().unwrap()),
                    dualstack().then(|| obs.generation6.lock().unwrap()),
                ];
                for (family, tracker) in trackers.into_iter().enumerate() {
                    let Some(g) = tracker else { continue };
                    filtered_withdrawn[family] += g.filtered_withdrawn;
                    filtered_expected[family] += g.filtered.len() as u64;
                    filtered_leaked += g.filtered_leaked;
                    bystander_withdrawn += g.bystander_withdrawn;
                    duplicate_withdrawn += g.duplicate_withdrawn;
                }
            }
            let stable_withdrawn: u64 = ctx
                .obs
                .iter()
                .zip(&withdrawn_before)
                .skip(changed_peers as usize)
                .map(|(observer, &(before4, before6))| {
                    (observer.base_withdrawn.load(Ordering::Relaxed) - before4)
                        + (observer.base_withdrawn6.load(Ordering::Relaxed) - before6)
                })
                .sum();
            println!(
                "reload {r} withdrawals: v4 named {}/{} v6 named {}/{} leaked={filtered_leaked} \
                 bystander={bystander_withdrawn} stable={stable_withdrawn} duplicate={duplicate_withdrawn}",
                filtered_withdrawn[0],
                filtered_expected[0],
                filtered_withdrawn[1],
                filtered_expected[1]
            );
            if let Err(error) = progress_sum() {
                exit_after_actor_rows(actor_window.as_mut(), run_actor_max_us, Some(error)).await;
            }
            if stable_marker_peers != expected_stable
                || up != n_peers as usize
                || parse_errors != 0
            {
                exit_after_actor_rows(
                    actor_window.as_mut(),
                    run_actor_max_us,
                    Some(format!(
                        "FAIL: reload {r} integrity check failed: stable_marker_peers={stable_marker_peers}/{expected_stable}, sessions_up={up}/{n_peers}, parse_errors={parse_errors}"
                    )),
                )
                .await;
            }
            if filtered_leaked != 0 || bystander_withdrawn != 0 || stable_withdrawn != 0 {
                exit_after_actor_rows(
                    actor_window.as_mut(),
                    run_actor_max_us,
                    Some(format!(
                        "FAIL: reload {r} policy-change integrity failed: filtered_leaked={filtered_leaked}, \
                         bystander_withdrawn={bystander_withdrawn}, stable_withdrawn={stable_withdrawn}"
                    )),
                )
                .await;
            }
            println!(
                "reloadstall_csv,{r},{n_peers},{changed_peers},{},{total_all},\
                 {:.6},{:.6},{:.6},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},\
                 {:.3},{:.3},{:.3},{rss_before},{rss_after},{stable_marker_peers},{up},{parse_errors}",
                n_peers - changed_peers,
                completion.p50,
                completion.p95,
                completion.max,
                changed_gap.p50,
                changed_gap.p95,
                changed_gap.max,
                all_gap.p50,
                all_gap.p95,
                all_gap.max,
                first_generation_update.p50,
                first_generation_update.p95,
                first_generation_update.max,
            );
            if dualstack() {
                // Per-family completion, leading stall, and delivery gap over
                // the changed observers, each family judged on its own bitmap.
                let mut family_stats = Vec::new();
                for (label, ipv6, family) in [("v4", false, FAMILY_V4), ("v6", true, FAMILY_V6)] {
                    let mut comp = Vec::new();
                    let mut gaps = Vec::new();
                    let mut firsts = Vec::new();
                    for i in 0..changed_peers as usize {
                        let Some(tc) = family_completion_us(&ctx, i, ipv6) else {
                            continue;
                        };
                        comp.push((tc - t_hup) as f64 / 1e6);
                        gaps.push(max_gap_ms_family(&ctx, i, t_hup, tc, false, Some(family)));
                        let first = if ipv6 {
                            ctx.obs[i].generation6.lock().unwrap().first_marker_base_at_us
                        } else {
                            ctx.obs[i].generation.lock().unwrap().first_marker_base_at_us
                        };
                        if let Some(first) = first {
                            firsts.push(first.saturating_sub(t_hup) as f64 / 1000.0);
                        }
                    }
                    family_stats.push((
                        stats_line(&format!("reload {r} {label}_completion_s"), comp),
                        stats_line(&format!("reload {r} {label}_maxgap_ms"), gaps),
                        stats_line(
                            &format!("reload {r} {label}_first_generation_update_ms"),
                            firsts,
                        ),
                    ));
                }
                let (v4, v6) = (&family_stats[0], &family_stats[1]);
                let stable_v4 =
                    stable_marker_peers_since_family(&ctx, changed_peers, marker_since_us, false);
                let stable_v6 =
                    stable_marker_peers_since_family(&ctx, changed_peers, marker_since_us, true);
                println!(
                    "reloadstall_dualstack_csv,{r},{n_peers},{changed_peers},{total_all},{total},{total6},{},{filter_count},\
                     {:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},\
                     {:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{},{},{},{filtered_leaked},{bystander_withdrawn},\
                     {stable_withdrawn},{duplicate_withdrawn},{stable_v4},{stable_v6},{up},{parse_errors}",
                    if r % 2 == 1 { "b" } else { "a" },
                    v4.0.p50,
                    v4.0.p95,
                    v4.0.max,
                    v6.0.p50,
                    v6.0.p95,
                    v6.0.max,
                    v4.1.p50,
                    v4.1.p95,
                    v4.1.max,
                    v6.1.p50,
                    v6.1.p95,
                    v6.1.max,
                    v4.2.p50,
                    v4.2.p95,
                    v4.2.max,
                    v6.2.p50,
                    v6.2.p95,
                    v6.2.max,
                    filtered_withdrawn[0],
                    filtered_expected[0],
                    filtered_withdrawn[1],
                    filtered_expected[1],
                );
            }
            drain_cycle_events(&ctx.obs);
            update_wait::set_phase(&ctx, format!("reload{r}_quiesce"));
            if let Some(addr) = churn_metrics {
                if let Err(error) = neighbor_churn::cycle(ctx.daemon, addr, n_peers, r).await {
                    let marker = format!("FAIL: reload {r} neighbor churn: {error}");
                    exit_after_actor_rows(None, run_actor_max_us, Some(marker)).await;
                }
            }
            let next_cycle = tokio::time::Instant::now() + Duration::from_secs(cycle_quiesce_secs);
            if let Some(parked) = parked {
                parked.await.unwrap();
                for observer in &ctx.obs {
                    observer.expected_community.store(0, Ordering::Release);
                }
                flagship::round(&ctx, &mut stubs, r).await;
            }
            // Quiesce and trip observations are never consumed; stop
            // recording so the per-observer Vec stays bounded by one reload
            // window instead of growing for the whole quiesce.
            ctx.record_events.store(false, Ordering::Release);
            tokio::time::sleep_until(next_cycle).await;
            if is_trip_slot(r, trip_every) {
                // The trip resets survivor trackers. Disarm, then fail on
                // anything this cycle latched after its last check.
                let changed = &ctx.obs[..changed_peers as usize];
                for observer in changed {
                    observer.expected_community.store(0, Ordering::Release);
                }
                if let Some(error) = latched_pair_error(changed, r) {
                    exit_after_actor_rows(None, run_actor_max_us, Some(error)).await;
                }
                // This reload's actor row is already printed; a trip-cycle
                // failure exits inside `run_trip_cycle` without the run row,
                // which only the soak (never a sweep) runs.
                update_wait::set_phase(&ctx, format!("trip{}", r / trip_every));
                run_trip_cycle(
                    &ctx,
                    &mut stubs,
                    r / trip_every,
                    pid,
                    trip_prefix_count,
                    trip_reestablish,
                )
                .await;
                if live {
                    flagship::full(&ctx, r).await;
                }
            }
        }

        if reload_metrics_addr.is_some() {
            println!(
                "reloadstall_actor_run_csv,{reloads},{}",
                or_absent(run_actor_max_us)
            );
        }

        // Hold every session up after a final-cycle trip so the outer
        // runner can drain the trip's daemon-side evidence from live
        // metrics before teardown (see final_quiesce_secs).
        let hold = final_quiesce_secs(reloads, trip_every, final_quiesce);
        if hold > 0 {
            println!("final quiesce {hold}s");
            update_wait::set_phase(&ctx, "final_quiesce");
            tokio::time::sleep(Duration::from_secs(hold)).await;
        }
        update_wait::finish(&ctx, wait_probe_task).await;

        let parse_errors = ctx.parse_errors.load(Ordering::Relaxed);
        let up = ctx
            .obs
            .iter()
            .filter(|observer| observer.established.load(Ordering::Relaxed))
            .count();
        if (no_churn || evidence_dir.is_some()) && (up != n_peers as usize || parse_errors != 0) {
            eprintln!(
                "FAIL: final integrity check failed: sessions_up={up}/{n_peers}, parse_errors={parse_errors}"
            );
            std::process::exit(1);
        }
        if no_churn || evidence_dir.is_some() {
            println!("final sessions_up {up}/{n_peers} parse_errors={parse_errors}");
        }
        let Some(evidence_dir) = evidence_dir.as_deref() else {
            println!("done rss_mib={}", rss_mib(pid));
            if parse_errors > 0 {
                eprintln!(
                    "FAIL: {parse_errors} daemon UPDATE decode error(s) — a wire defect; measurement is invalid"
                );
                std::process::exit(1);
            }
            finish_or_exit(stubs, churn_tasks).await;
            exit_on_latched_pair_error(&ctx.obs[..changed_peers as usize], reloads);
            print_refresh_accounting(&ctx);
            std::process::exit(0);
        };
        if let Some(path) = received_view_file.as_deref() {
            if let Err(error) = write_received_view(&ctx, path) {
                eprintln!("FAIL: received-view dump failed: {error}");
                std::process::exit(1);
            }
        }
        if let Err(error) = await_evidence_capture(evidence_dir, EVIDENCE_TIMEOUT).await {
            eprintln!("FAIL: final evidence handshake failed: {error}");
            std::process::exit(1);
        }
        println!("done rss_mib={}", rss_mib(pid));
        finish_or_exit(stubs, churn_tasks).await;
        exit_on_latched_pair_error(&ctx.obs[..changed_peers as usize], reloads);
        print_refresh_accounting(&ctx);
        std::process::exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn reader_pause_waits_for_delayed_generation_output_then_recovers() {
        let (client, mut server) = finish_test_connection().await;
        let ctx = finish_test_ctx();
        let stub = start_stub(Arc::clone(&ctx), 0, client, false);
        arm_reader_pacing(
            &ctx,
            1,
            ReaderPacing {
                round: 1,
                pause: Duration::from_secs(5),
                ..ReaderPacing::default()
            },
        )
        .await;
        assert_eq!(ctx.obs[0].reader_pacing_applied.load(Ordering::Acquire), 1);
        ctx.obs[0]
            .expected_community
            .store(COMMUNITY_GEN_B, Ordering::Release);
        let mut attrs = base_attrs(1);
        attrs.push(PathAttribute::Communities(vec![COMMUNITY_GEN_A]));
        let message = announce_msgs_with(1, &attrs, &[base_prefix(1)])
            .pop()
            .unwrap();
        server
            .write_all(&encode_message(&message).unwrap())
            .await
            .unwrap();
        server
            .write_all(&encode_message(&Message::Keepalive).unwrap())
            .await
            .unwrap();
        wait_reader_observation(&ctx.obs[0], |ob| {
            ob.base_ann_total.load(Ordering::Relaxed) == 1
        })
        .await;
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(ctx.obs[0].reader_pause_started.load(Ordering::Acquire), 0);
        *attrs.last_mut().unwrap() = PathAttribute::Communities(vec![COMMUNITY_GEN_B]);
        let message = announce_msgs_with(1, &attrs, &[base_prefix(2)])
            .pop()
            .unwrap();
        server
            .write_all(&encode_message(&message).unwrap())
            .await
            .unwrap();
        wait_reader_observation(&ctx.obs[0], |ob| {
            ob.reader_pause_started.load(Ordering::Acquire) == 1
        })
        .await;
        assert_eq!(ctx.obs[0].base_ann_total.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert_eq!(ctx.obs[0].base_ann_total.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        wait_reader_observation(&ctx.obs[0], |ob| {
            ob.base_ann_total.load(Ordering::Relaxed) == 2
        })
        .await;
        let message = announce_msgs_with(1, &attrs, &[base_prefix(3)])
            .pop()
            .unwrap();
        server
            .write_all(&encode_message(&message).unwrap())
            .await
            .unwrap();
        wait_reader_observation(&ctx.obs[0], |ob| {
            ob.base_ann_total.load(Ordering::Relaxed) == 3
        })
        .await;
        stub.reader.abort();
        stub.writer.abort();
        let _ = stub.reader.await;
        let _ = stub.writer.await;
    }

    async fn wait_reader_observation(observer: &Obs, condition: impl Fn(&Obs) -> bool) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let changed = observer.reader_observed.notified();
                if condition(observer) {
                    break;
                }
                changed.await;
            }
        })
        .await
        .unwrap();
    }

    pub(crate) fn finish_test_ctx() -> Arc<Ctx> {
        Arc::new(Ctx {
            t0: Instant::now(),
            converged_rejoin: false,
            rejoin_require_eor: true,
            n_peers: CHURNERS,
            per_peer: 1,
            totals: [CHURNERS, CHURNERS],
            churn_writes: Mutex::new(None),
            daemon: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1),
            obs: (0..CHURNERS).map(|_| Obs::new()).collect(),
            extras: vec![Vec::new(); CHURNERS as usize],
            parse_errors: AtomicU64::new(0),
            churn_cycles: AtomicU64::new(0),
            record_events: AtomicBool::new(true),
            ixp_denied: Vec::new(),
            wait_probe: None,
            pacing: None,
        })
    }

    pub(crate) async fn finish_test_connection() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), server.unwrap().0)
    }

    #[test]
    fn converged_rejoin_row_reports_live_sessions_and_parse_errors() {
        let ctx = finish_test_ctx();
        let stats = Stats {
            p50: 1.0,
            p95: 1.0,
            max: 2.0,
            n: 1,
        };
        for observer in ctx.obs.iter().skip(1) {
            observer.established.store(true, Ordering::Relaxed);
        }
        ctx.parse_errors.store(3, Ordering::Relaxed);
        let row = converged_rejoin_csv_row(&ctx, 1, 2, &stats, 0.5, 4, 100);
        let fields: Vec<&str> = row.split(',').collect();
        assert_eq!(
            fields.len(),
            12,
            "column count must match the header: {row}"
        );
        assert_eq!(fields[10], (CHURNERS - 1).to_string(), "sessions_up: {row}");
        assert_eq!(fields[11], "3", "parse_errors: {row}");
    }

    #[test]
    fn refresh_admission_is_per_observer_and_family() {
        let observers = [Obs::new(), Obs::new()];
        assert!(admit_refresh(&observers[0], false));
        assert!(!admit_refresh(&observers[0], false));
        assert!(admit_refresh(&observers[0], true));
        assert!(admit_refresh(&observers[1], false));
        assert_eq!(observers[0].refresh4.received.load(Ordering::Relaxed), 2);
        assert_eq!(observers[0].refresh4.suppressed.load(Ordering::Relaxed), 1);
        assert_eq!(observers[0].refresh6.suppressed.load(Ordering::Relaxed), 0);
        assert_eq!(observers[1].refresh4.received.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn closed_writer_does_not_complete_partially_queued_replay() {
        let observer = Obs::new();
        assert!(admit_refresh(&observer, false));
        let (tx, mut rx) = mpsc::channel(1);
        let messages = [base_prefix(0), base_prefix(1)]
            .map(|prefix| (announce_msgs(0, &[prefix]).pop().unwrap(), 1))
            .into_iter()
            .collect();
        let send = enqueue_replay(&tx, &observer, false, messages);
        let close = async {
            let first = rx.recv().await.unwrap();
            assert_eq!(first.replay.as_ref().unwrap().nlri, 1);
            drop(rx);
        };
        tokio::join!(send, close);
        assert_eq!(observer.refresh4.received.load(Ordering::Relaxed), 1);
        assert_eq!(observer.refresh4.completed.load(Ordering::Relaxed), 0);
        assert_eq!(observer.refresh4.sent_nlri.load(Ordering::Relaxed), 0);
        assert!(!observer.refresh4.pending.load(Ordering::Relaxed));
    }

    #[test]
    fn refresh_metadata_matches_multichunk_overlap_wire() {
        let mut ctx = finish_test_ctx();
        let inner = Arc::get_mut(&mut ctx).unwrap();
        inner.totals[0] = 901 * CHURNERS;
        inner.extras[0] = vec![901, 902];
        let mut wire_counts = Vec::new();
        for (message, count) in replay_messages(&ctx, 0, false) {
            let Message::Update(update) = message else {
                panic!("expected replay UPDATE")
            };
            let decoded = update.parse(true, false, &[]).unwrap().announced.len();
            assert_eq!(count as usize, decoded);
            wire_counts.push(decoded);
        }
        assert_eq!(wire_counts, [900, 3]);
    }

    #[tokio::test]
    async fn refresh_replay_counts_completed_and_written_nlri() {
        let (client, mut server) = finish_test_connection().await;
        let mut ctx = finish_test_ctx();
        let inner = Arc::get_mut(&mut ctx).unwrap();
        inner.per_peer = 2;
        inner.totals[0] = 2 * CHURNERS;
        inner.totals[1] = 2 * CHURNERS;
        for (message, count) in replay_messages(&ctx, 0, true) {
            let Message::Update(update) = message else {
                panic!("expected IPv6 UPDATE")
            };
            assert_eq!(
                split_unicast_families(&update.parse(true, false, &[]).unwrap())
                    .v6_ann
                    .len(),
                count as usize
            );
        }
        let stub = start_stub(Arc::clone(&ctx), 0, client, false);
        let request = encode_message(&Message::RouteRefresh(RouteRefreshMessage::new(
            Afi::Ipv4,
            Safi::Unicast,
        )))
        .unwrap();

        // Hold the real reader's latch so the first wire request takes the
        // duplicate path; no replay can be counted for that request.
        ctx.obs[0].refresh4.pending.store(true, Ordering::Release);
        server.write_all(&request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctx.obs[0].refresh4.suppressed.load(Ordering::Relaxed) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(ctx.obs[0].refresh4.completed.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.obs[0].refresh4.sent_nlri.load(Ordering::Relaxed), 0);

        ctx.obs[0].refresh4.pending.store(false, Ordering::Release);
        server.write_all(&request).await.unwrap();
        let mut header = [0u8; HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(2), server.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        let length = peek_message_length(&header, MAX_MESSAGE_LEN)
            .unwrap()
            .unwrap() as usize;
        let mut wire = BytesMut::from(&header[..]);
        wire.resize(length, 0);
        server.read_exact(&mut wire[HEADER_LEN..]).await.unwrap();
        let Message::Update(update) = decode_message(&mut wire.freeze(), MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected replay UPDATE");
        };
        assert_eq!(update.parse(true, false, &[]).unwrap().announced.len(), 2);
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctx.obs[0].refresh4.completed.load(Ordering::Relaxed) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(ctx.obs[0].refresh4.received.load(Ordering::Relaxed), 2);
        assert_eq!(ctx.obs[0].refresh4.completed.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.obs[0].refresh4.sent_nlri.load(Ordering::Relaxed), 2);
        assert_eq!(ctx.obs[0].refresh6.received.load(Ordering::Relaxed), 0);
        stub.reader.abort();
        stub.writer.abort();
        let _ = stub.reader.await;
        let _ = stub.writer.await;
        let mut refreshes = std::mem::take(&mut *stub.refreshes.lock().unwrap());
        refreshes.abort_all();
        while refreshes.join_next().await.is_some() {}
    }

    #[tokio::test]
    async fn fleet_finish_writes_queued_updates_and_cease_then_drains_to_eof() {
        let (client, mut server) = finish_test_connection().await;
        let stub = start_stub(finish_test_ctx(), 0, client, false);
        let update = announce_msgs(0, &[base_prefix(0)]).pop().unwrap();
        stub.tx.send(update.clone().into()).await.unwrap();
        stub.tx.send(update.into()).await.unwrap();
        let peer = tokio::spawn(async move {
            let mut sent = Vec::new();
            server.read_to_end(&mut sent).await.unwrap();
            let mut sent = bytes::Bytes::from(sent);
            let mut updates = 0;
            let mut ceased = false;
            while !sent.is_empty() {
                assert!(!ceased, "no messages may follow final Cease");
                match decode_message(&mut sent, MAX_MESSAGE_LEN).unwrap() {
                    Message::Update(_) => updates += 1,
                    Message::Notification(notification) => {
                        assert_eq!(notification.code, NotificationCode::Cease);
                        assert_eq!(notification.subcode, cease_subcode::ADMINISTRATIVE_SHUTDOWN);
                        ceased = true;
                    }
                    Message::Keepalive => {}
                    other => panic!("unexpected message: {other:?}"),
                }
            }
            assert_eq!(updates, 2);
            assert!(ceased);
            // The stub's write EOF must leave its reader alive to consume
            // pending daemon output before the daemon closes its half.
            server
                .write_all(&encode_message(&Message::Keepalive).unwrap())
                .await
                .unwrap();
            server.shutdown().await.unwrap();
        });
        finish_fleet(vec![stub], Vec::new(), Duration::from_secs(2))
            .await
            .unwrap();
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn fleet_finish_rejects_truncated_daemon_eof() {
        let (client, mut server) = finish_test_connection().await;
        let stub = start_stub(finish_test_ctx(), 0, client, false);
        let peer = tokio::spawn(async move {
            let mut sent = Vec::new();
            server.read_to_end(&mut sent).await.unwrap();
            server.write_all(&[0xff]).await.unwrap();
            server.shutdown().await.unwrap();
        });
        let error = finish_fleet(vec![stub], Vec::new(), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(error.contains("EOF in daemon frame"), "{error}");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn failed_refresh_task_marks_the_actual_reader_session_down() {
        let (client, mut server) = finish_test_connection().await;
        let ctx = finish_test_ctx();
        ctx.obs[0].established.store(true, Ordering::Relaxed);
        let stub = start_stub(Arc::clone(&ctx), 0, client, false);
        let failed = stub.refreshes.lock().unwrap().spawn(async {
            panic!("fixture refresh failure");
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !failed.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server
            .write_all(
                &encode_message(&Message::RouteRefresh(RouteRefreshMessage::new(
                    Afi::Ipv4,
                    Safi::Unicast,
                )))
                .unwrap(),
            )
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), stub.reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.contains("fixture refresh failure"), "{error}");
        assert!(!ctx.obs[0].established.load(Ordering::Relaxed));
        assert!(stub.refreshes.lock().unwrap().is_empty());
        stub.writer.abort();
        assert!(stub.writer.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn fleet_finish_reports_read_write_and_join_failures() {
        for failure in ["read: fixture error", "write: fixture error", "join"] {
            let (tx, mut rx) = mpsc::channel(1);
            let reader = tokio::spawn(async move {
                if failure == "join" {
                    panic!("fixture task failure");
                }
                if failure.starts_with("read") {
                    Err(failure.into())
                } else {
                    Ok(())
                }
            });
            let writer = tokio::spawn(async move {
                rx.recv().await.unwrap();
                if failure.starts_with("write") {
                    Err(failure.into())
                } else {
                    Ok(())
                }
            });
            let stub = Stub {
                tx,
                reader,
                writer,
                refreshes: Arc::new(Mutex::new(tokio::task::JoinSet::new())),
            };
            let error = finish_fleet(vec![stub], Vec::new(), Duration::from_secs(2))
                .await
                .unwrap_err();
            assert!(
                error.contains(if failure == "join" {
                    "fixture task failure"
                } else {
                    failure
                }),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn fleet_finish_timeout_aborts_and_reaps_every_owned_task() {
        struct TaskGuard(Arc<AtomicU32>);
        impl Drop for TaskGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let live = Arc::new(AtomicU32::new(4));
        let reader_guard = TaskGuard(Arc::clone(&live));
        let reader = tokio::spawn(async move {
            let _guard = reader_guard;
            std::future::pending::<Result<(), String>>().await
        });
        let (tx, mut rx) = mpsc::channel(1);
        let writer_guard = TaskGuard(Arc::clone(&live));
        let writer = tokio::spawn(async move {
            let _guard = writer_guard;
            rx.recv().await.unwrap();
            std::future::pending::<Result<(), String>>().await
        });
        let refreshes = Arc::new(Mutex::new(tokio::task::JoinSet::new()));
        let refresh_guard = TaskGuard(Arc::clone(&live));
        refreshes.lock().unwrap().spawn(async move {
            let _guard = refresh_guard;
            std::future::pending::<()>().await;
        });
        let churn_guard = TaskGuard(Arc::clone(&live));
        let churn = tokio::spawn(async move {
            let _guard = churn_guard;
            std::future::pending::<()>().await;
        });
        let error = finish_fleet(
            vec![Stub {
                tx,
                reader,
                writer,
                refreshes,
            }],
            vec![churn],
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert_eq!(
            live.load(Ordering::SeqCst),
            0,
            "all task futures must be dropped before cleanup returns"
        );
    }

    fn test_open(asn: u32) -> Vec<u8> {
        encode_message(&Message::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(asn).unwrap(),
            hold_time: HOLD_TIME,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            capabilities: vec![Capability::FourOctetAs { asn }],
        }))
        .unwrap()
        .to_vec()
    }

    #[test]
    fn stub_open_crosses_the_four_octet_asn_boundary() {
        for (peer, true_asn, expected_my_as) in [(1023, 65_535, u16::MAX), (1024, 65_536, AS_TRANS)]
        {
            assert_eq!(stub_asn(peer), true_asn);
            let open = stub_open(peer, true_asn, false);
            assert_eq!(open.my_as, expected_my_as);
            assert_eq!(open.four_byte_as(), true_asn);

            let mut wire = encode_message(&Message::Open(open)).unwrap().freeze();
            let Message::Open(decoded) = decode_message(&mut wire, MAX_MESSAGE_LEN).unwrap() else {
                panic!("encoded stub OPEN decoded as another message type");
            };
            assert_eq!(decoded.my_as, expected_my_as);
            assert_eq!(decoded.four_byte_as(), true_asn);
            assert!(decoded
                .capabilities
                .contains(&Capability::FourOctetAs { asn: true_asn }));
        }
    }

    #[tokio::test]
    async fn establishment_retries_a_transport_close_before_open() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let daemon = listener.local_addr().unwrap();
        let server_open = test_open(65_500);
        let server = tokio::spawn(async move {
            let (first, _) = listener.accept().await.unwrap();
            drop(first);

            let (mut second, _) = listener.accept().await.unwrap();
            let mut client_open = [0u8; 4096];
            assert!(second.read(&mut client_open).await.unwrap() > 0);
            second.write_all(&server_open).await.unwrap();
            let mut client_keepalive = [0u8; 19];
            second.read_exact(&mut client_keepalive).await.unwrap();
            let expected = encode_message(&Message::Keepalive).unwrap();
            assert_eq!(client_keepalive.as_slice(), expected.as_ref());
        });

        let client_open = test_open(64_512);
        let keepalive = encode_message(&Message::Keepalive).unwrap();
        let (stream, _, retries) = establish_stream_with_retry(
            daemon,
            Ipv4Addr::new(127, 0, 0, 2),
            &client_open,
            &keepalive,
            Duration::from_secs(2),
            &[],
        )
        .await
        .unwrap();

        assert_eq!(retries, 1);
        drop(stream);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn establishment_does_not_retry_an_invalid_bgp_header() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let daemon = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_open = [0u8; 4096];
            assert!(stream.read(&mut client_open).await.unwrap() > 0);
            stream.write_all(&[0u8; 19]).await.unwrap();
        });

        let client_open = test_open(64_512);
        let keepalive = encode_message(&Message::Keepalive).unwrap();
        let error = establish_stream_with_retry(
            daemon,
            Ipv4Addr::new(127, 0, 0, 2),
            &client_open,
            &keepalive,
            Duration::from_secs(2),
            &[],
        )
        .await
        .err()
        .unwrap();

        assert!(error.contains("invalid frame during open"), "{error}");
        server.await.unwrap();
    }

    #[test]
    fn flap_rounds_flag_parses_and_validates() {
        let argv = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let mut a = argv("rs 20 --flap-rounds 12 x");
        assert_eq!(take_flap_rounds(&mut a), Ok(Some(12)));
        assert_eq!(a, argv("rs 20 x"));
        let mut a = argv("rs 20 x");
        assert_eq!(take_flap_rounds(&mut a), Ok(None));
        assert_eq!(a, argv("rs 20 x"));
        let mut a = argv("rs --flap-rounds 1");
        assert_eq!(take_flap_rounds(&mut a), Ok(Some(1)));
        let mut a = argv(&format!("rs --flap-rounds {MAX_FLAP_ROUNDS}"));
        assert_eq!(take_flap_rounds(&mut a), Ok(Some(MAX_FLAP_ROUNDS)));
        for bad in [
            "rs --flap-rounds 0",
            "rs --flap-rounds 101",
            "rs --flap-rounds -1",
            "rs --flap-rounds x",
            "rs --flap-rounds",
            "rs --flap-rounds 3 --flap-rounds 4",
        ] {
            assert!(take_flap_rounds(&mut argv(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn heap_line_reports_mib_and_absent_gauges() {
        let body = "# HELP jemalloc_allocated_bytes x\n\
                    jemalloc_allocated_bytes 314572800\n\
                    jemalloc_active_bytes 335544320\n\
                    jemalloc_resident_bytes 367001600\n\
                    jemalloc_mapped_bytes 419430400\n";
        assert_eq!(
            heap_line(4, body).unwrap(),
            "flap 4 heap allocated_mib=300 active_mib=320 resident_mib=350 mapped_mib=400"
        );
        assert_eq!(
            heap_line(1, "jemalloc_allocated_bytes 1048576\n").unwrap(),
            "flap 1 heap allocated_mib=1 active_mib=absent resident_mib=absent mapped_mib=absent"
        );
        // Malformed or duplicated gauges fail instead of reading as absent.
        assert!(heap_line(1, "jemalloc_resident_bytes 1.5e8\n").is_err());
        assert!(heap_line(1, "jemalloc_active_bytes 1\njemalloc_active_bytes 2\n").is_err());
    }

    #[test]
    fn notification_metric_parser_fails_closed() {
        let n = "bgp_session_notification_outstanding";
        assert_eq!(metric_value(&format!("{n} 1\n"), n), Ok(1));
        assert!(metric_value(&format!("{n}{{x=\"y\"}} 1\n{n} 1\n"), n).is_err());
        assert!(metric_value(&format!("{n} 1\n{n} 2\n"), n).is_err());
        assert_eq!(metric_value("", n), Err(format!("missing {n}")));
        assert_eq!(optional_metric_value("", n), Ok(None));
        assert_eq!(optional_metric_value(&format!("{n} 7\n"), n), Ok(Some(7)));
        assert!(optional_metric_value(&format!("{n}{{x=\"y\"}} 1\n"), n).is_err());
        for value in ["-1", "1.0", "1e2", "NaN", "1 2"] {
            assert!(metric_value(&format!("{n} {value}\n"), n).is_err());
        }
    }

    #[test]
    fn reload_settlement_requires_one_success_and_rejects_compensation() {
        let before = [24, 0, 0, 0, 0];
        // Receiver generation markers may already be complete here. Until
        // the owning daemon operation finishes, completion remains false.
        assert_eq!(reload_applied(before, before), Ok(false));
        assert_eq!(reload_applied(before, [25, 0, 0, 0, 0]), Ok(true));
        for index in 1..5 {
            let mut after = before;
            after[index] = 1;
            let error = reload_applied(before, after).unwrap_err();
            assert!(error.contains(RELOAD_OUTCOMES[index]), "{error}");
            // An unexpected success cannot hide a rejection/partial result.
            after[0] += 1;
            assert!(reload_applied(before, after).is_err());
        }
        assert!(reload_applied(before, [23, 0, 0, 0, 0]).is_err());
        assert!(reload_applied(before, [26, 0, 0, 0, 0]).is_err());
        assert!(reload_applied([24, 1, 0, 0, 0], before).is_err());
    }

    #[test]
    fn reload_outcome_evidence_rejects_missing_duplicate_and_invalid_samples() {
        use std::fmt::Write as _;
        let mut body = String::new();
        for outcome in RELOAD_OUTCOMES {
            writeln!(body, "{} 0", reload_metric_name(outcome)).unwrap();
        }
        assert_eq!(reload_outcomes(&body), Ok([0; 5]));
        assert!(reload_outcomes("").is_err());
        let first = body.lines().next().unwrap();
        assert!(reload_outcomes(&body.replacen(first, "", 1)).is_err());
        assert!(reload_outcomes(&format!("{body}{first}\n")).is_err());
        let missing_coalesced = body.replacen(
            "bgp_sighup_signals_coalesced_total 0\n",
            "bgp_sighup_reload_outcomes_total{outcome=\"coalesced\"} 0\n",
            1,
        );
        assert_ne!(missing_coalesced, body);
        assert!(reload_outcomes(&missing_coalesced).is_err());
        for value in ["-1", "NaN", "0.5", "18446744073709551616", "1 123"] {
            assert!(reload_outcomes(&body.replacen(" 0\n", &format!(" {value}\n"), 1)).is_err());
        }
    }

    #[test]
    fn settlement_sample_reads_only_the_actor_poll_stage() {
        let outcomes: String = RELOAD_OUTCOMES
            .iter()
            .map(|outcome| format!("{} 0\n", reload_metric_name(outcome)))
            .collect();
        let gauge = |stage: &str, value: &str| {
            format!("bgp_rib_actor_slice_max_microseconds{{stage=\"{stage}\"}} {value}\n")
        };
        let body = format!(
            "{outcomes}{}{}",
            gauge("distribute_flush", "999999"),
            gauge("actor_poll", "41250")
        );
        assert_eq!(settlement_sample(&body), Ok(([0; 5], Some(41_250))));
        // A daemon without the gauge still settles; another stage alone is absent.
        assert_eq!(settlement_sample(&outcomes), Ok(([0; 5], None)));
        let other = format!("{outcomes}{}", gauge("distribute_flush", "7"));
        assert_eq!(settlement_sample(&other), Ok(([0; 5], None)));
        // Present but malformed or duplicated is an error, never a silent zero.
        for value in ["-1", "4.5", "NaN", "1 123"] {
            let broken = format!("{outcomes}{}", gauge("actor_poll", value));
            assert!(settlement_sample(&broken).is_err(), "{value}");
        }
        let duplicate = format!("{body}{}", gauge("actor_poll", "1"));
        assert!(settlement_sample(&duplicate).is_err());
    }

    #[test]
    fn reload_outcome_label_prefers_the_failing_outcome() {
        let before = [24, 0, 0, 0, 0];
        assert_eq!(reload_outcome_label(before, before), "pending");
        assert_eq!(reload_outcome_label(before, [25, 0, 0, 0, 0]), "complete");
        assert_eq!(
            reload_outcome_label(before, [24, 0, 1, 0, 0]),
            "rejected_no_effect"
        );
        assert_eq!(
            reload_outcome_label(before, [25, 1, 0, 0, 0]),
            "known_partial"
        );
        assert_eq!(reload_outcome_label(before, [24, 0, 0, 1, 0]), "coalesced");
    }

    #[test]
    fn phase_fields_read_the_first_reload_generation_phase_line() {
        let line = |total: u64, outcome: &str| {
            format!(
                "{{\"timestamp\":\"t\",\"level\":\"INFO\",\"fields\":{{\"message\":\"reload generation phase timing\",\
                 \"target\":\"reload_generation_phase\",\"total_targets\":700,\"cohort_targets\":100,\
                 \"remainder_targets\":600,\"outcome\":\"{outcome}\",\"authoritative_remainder_apply_us\":360000000,\
                 \"total_us\":{total},\"unattributed_us\":3}},\"target\":\"rustbgpd::peer_manager::policy\"}}\n"
            )
        };
        let noise = "{\"fields\":{\"message\":\"x\",\"total_us\":1},\"target\":\"other\"}\n";
        let tail = format!(
            "{noise}{}{noise}{}",
            line(361_000_000, "failed"),
            line(5, "committed")
        );
        assert_eq!(
            phase_fields(&tail),
            PhaseFields {
                lines: 2,
                outcome: Some("failed".to_owned()),
                cohort_targets: Some(100),
                remainder_targets: Some(600),
                authoritative_remainder_apply_us: Some(360_000_000),
                total_us: Some(361_000_000),
            }
        );
        assert_eq!(phase_fields(noise), PhaseFields::default());
        // A malformed value is absent, not zero or a neighbouring field.
        let broken = line(9, "committed")
            .replace("\"remainder_targets\":600", "\"remainder_targets\":\"6x\"");
        let fields = phase_fields(&broken);
        assert_eq!(fields.remainder_targets, None);
        assert_eq!(fields.cohort_targets, Some(100));
        assert_eq!(fields.total_us, Some(9));
    }

    #[test]
    fn export_split_batches_only_the_largest_pair() {
        // Single pair: the whole changed set is the cohort.
        assert_eq!(export_split(600, 1), (600, 0));
        // Grouped shape: 7 pairs of 100 leaves 600 in the remainder walk.
        assert_eq!(export_split(700, 7), (100, 600));
        // Uneven groups: the first pair holds the extra peer.
        assert_eq!(export_split(10, 3), (4, 6));
        // Distinct shape: no pair of two, so nothing is batched.
        assert_eq!(export_split(300, 300), (0, 300));
        assert_eq!(export_split(3, 2), (2, 1));
    }

    fn evidence_test_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "reloadstall-{label}-{}-{}",
            std::process::id(),
            wall_us()
        ))
    }

    #[tokio::test]
    async fn evidence_handshake_keeps_boundary_until_ack() {
        let directory = evidence_test_dir("ack");
        let waiter_dir = directory.clone();
        let waiter = tokio::spawn(async move {
            await_evidence_capture(&waiter_dir, Duration::from_secs(1)).await
        });
        while !directory.join("ready").is_file() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!waiter.is_finished(), "barrier advanced before regular ack");
        std::fs::write(directory.join("ack"), b"ack\n").unwrap();
        waiter.await.unwrap().unwrap();
        assert!(directory.join("ready").is_file());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn evidence_handshake_timeout_fails_closed() {
        let directory = evidence_test_dir("timeout");
        let error = await_pre_churn_evidence_capture(&directory, Duration::from_millis(10))
            .await
            .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(directory.join("ready").is_file());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn evidence_handshake_rejects_stale_boundary_files() {
        for marker in ["ready", "ack"] {
            let directory = evidence_test_dir(marker);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(marker), b"stale\n").unwrap();

            let error = await_pre_churn_evidence_capture(&directory, Duration::from_millis(10))
                .await
                .unwrap_err();

            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[tokio::test]
    async fn evidence_handshake_rejects_non_regular_ack() {
        let directory = evidence_test_dir("ack-directory");
        let writer_dir = directory.clone();
        let writer = tokio::spawn(async move {
            while !writer_dir.join("ready").is_file() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::fs::create_dir(writer_dir.join("ack")).unwrap();
        });
        let error = await_pre_churn_evidence_capture(&directory, Duration::from_millis(25))
            .await
            .unwrap_err();
        writer.await.unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pre_churn_evidence_barrier_is_ordered_before_churn() {
        let source = include_str!("main.rs");
        let marker = |needle: &str| source.find(needle).unwrap();
        let ordered = ["ARM:", "SEND", "COUNT_LOOP:", "RECEIPT"].map(|suffix| {
            let needle = ["FIRST_EXACT_", suffix].concat();
            assert_eq!(source.matches(&needle).count(), 1);
            marker(&needle)
        });
        let barrier = source
            .find("await_pre_churn_evidence_capture(evidence_dir, PRE_CHURN_EVIDENCE_TIMEOUT)")
            .unwrap();
        let churn = source
            .find("let churn_tasks = start_churn(no_churn, &stubs, &ctx);")
            .unwrap();
        let disarm_source = ["flap_mode.store(", "FLAP_OFF"].concat();
        let cutoff = marker("_g = observer.generation.lock().unwrap();");
        let disarm = source.match_indices(&disarm_source).nth(2).unwrap().0;
        assert!(ordered[..3].is_sorted() && ordered[2] < cutoff);
        assert!(cutoff < disarm && disarm < ordered[3]);
        assert!(ordered[3] < barrier && barrier < churn);
        let arm_source = "store(FLAP_TRACK_ANNOUNCES, Ordering::Release)";
        assert_eq!(source.matches(arm_source).count(), 2);
        let recheck_source = ["flap_mode.load(Ordering::Acquire) == ", "flap_mode"].concat();
        assert_eq!(source.matches(&recheck_source).count(), 1);
        let count_source = "observer.generation.lock().unwrap().unique";
        assert_eq!(source.matches(count_source).count(), 3);
        assert_eq!(source.matches(&disarm_source).count(), 4);
        let opt_in = ["RELOADSTALL_PRE_", "CHURN_EVIDENCE_DIR"].concat();
        assert_eq!(
            source.matches(&opt_in).count(),
            1,
            "removing opt-in or making the barrier unconditional changes behavior"
        );
    }

    #[test]
    fn no_churn_requires_a_finite_plain_zero_reload_window() {
        assert!(no_churn_allowed(0, 1, 1, None, None, false, None));
        for rejected in [
            no_churn_allowed(1, 1, 1, None, None, false, None),
            no_churn_allowed(0, 0, 1, None, None, false, None),
            no_churn_allowed(0, 1, 0, None, None, false, None),
            no_churn_allowed(0, 1, -1, None, None, false, None),
            no_churn_allowed(0, 1, 1, Some(1), None, false, None),
            no_churn_allowed(0, 1, 1, None, Some("reload"), false, None),
            no_churn_allowed(0, 1, 1, None, None, true, None),
            no_churn_allowed(0, 1, 1, None, None, false, Some(64512)),
        ] {
            assert!(!rejected);
        }
    }

    #[test]
    fn no_churn_allows_two_peers_without_churner_underflow() {
        for peers in 0..=CHURNERS + 1 {
            assert_eq!(no_churn_peer_count_allowed(peers, true), peers >= 2);
            assert_eq!(no_churn_peer_count_allowed(peers, false), peers >= CHURNERS);
        }
        for member in 0..2 {
            assert_eq!(churner_index(2, member), None);
        }
        assert_eq!(churner_index(CHURNERS, 0), Some(0));
        assert_eq!(churner_index(CHURNERS, CHURNERS - 1), Some(CHURNERS - 1));
        assert_eq!(churner_index(CHURNERS, CHURNERS), None);
        assert_eq!(churner_index(CHURNERS + 1, 0), None);
        assert_eq!(churner_index(CHURNERS + 1, 1), Some(0));
    }

    #[tokio::test]
    async fn no_churn_skips_tasks_and_updates_but_default_starts_them() {
        for (no_churn, peers) in [(true, 2), (true, CHURNERS), (false, CHURNERS)] {
            let mut ctx = finish_test_ctx();
            let inner = Arc::get_mut(&mut ctx).unwrap();
            inner.n_peers = peers;
            inner.obs.truncate(peers as usize);
            inner.extras.truncate(peers as usize);
            let mut stubs = Vec::new();
            let mut receivers = Vec::new();
            for _ in 0..peers {
                let (tx, rx) = mpsc::channel(32);
                receivers.push(rx);
                stubs.push(Stub {
                    tx,
                    reader: tokio::spawn(async { Ok(()) }),
                    writer: tokio::spawn(async { Ok(()) }),
                    refreshes: Arc::new(Mutex::new(tokio::task::JoinSet::new())),
                });
            }
            let tasks = start_churn(no_churn, &stubs, &ctx);
            if no_churn {
                assert!(tasks.is_empty());
                tokio::task::yield_now().await;
                for receiver in &mut receivers {
                    assert!(matches!(
                        receiver.try_recv(),
                        Err(mpsc::error::TryRecvError::Empty)
                    ));
                }
                assert_eq!(ctx.churn_cycles.load(Ordering::Relaxed), 0);
            } else {
                assert_eq!(tasks.len(), CHURNERS as usize);
                let outbound = tokio::time::timeout(Duration::from_secs(1), receivers[0].recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(outbound.message, Message::Update(_)));
                assert!(ctx.churn_cycles.load(Ordering::Relaxed) > 0);
            }
            finish_fleet(stubs, tasks, Duration::from_secs(1))
                .await
                .unwrap();
        }
    }

    #[test]
    fn final_evidence_accepts_reloads_but_rejects_flapstorm() {
        assert!(final_evidence_allowed(4, None));
        assert!(final_evidence_allowed(0, None));
        assert!(!final_evidence_allowed(0, Some(1)));
        assert!(!final_evidence_allowed(4, Some(1)));
    }

    #[test]
    fn optional_stage_hook_precedes_sampling_and_trigger() {
        let source = include_str!("main.rs");
        let copy = source.find("std::fs::copy(next, &policy_live)").unwrap();
        let stage = source
            .find(".env(\"RELOADSTALL_STAGE_GENERATION\", generation)")
            .unwrap();
        let rss = source[stage..]
            .find("let rss_before = rss_mib(pid)")
            .unwrap()
            + stage;
        let trigger = source[rss..].find("let t_hup = now_us(&ctx)").unwrap() + rss;
        assert!(copy < stage && stage < rss && rss < trigger);
        assert_eq!(source.matches("RELOADSTALL_STAGE_CMD").count(), 4);
    }

    #[test]
    fn actor_window_starts_after_staging_at_the_trigger() {
        // Split needles so this test's own text cannot satisfy the search.
        let source = include_str!("main.rs");
        let stage = source
            .find(&[".env(\"RELOADSTALL_STAGE_", "GENERATION\", generation)"].concat())
            .unwrap();
        let bracket = source[stage..]
            .find(&["let actor_stage_us = match reload_", "metrics_addr"].concat())
            .expect("a pre-trigger actor scrape follows the stage hook")
            + stage;
        let trigger = source[stage..]
            .find(&["let t_hup = now_us", "(&ctx)"].concat())
            .unwrap()
            + stage;
        assert!(stage < bracket && bracket < trigger);
        // Neither bracket counts toward the reload window or its max.
        let mut window = ActorWindow::new(1, [0; 5], Some(70_000), Some(90_000), None);
        assert_eq!(window.max_us, None);
        window.record(([0; 5], Some(1_200)));
        window.record(([1, 0, 0, 0, 0], None));
        assert_eq!((window.scrapes, window.max_us), (2, Some(1_200)));
        assert_eq!(
            (window.pre_us, window.stage_us),
            (Some(70_000), Some(90_000))
        );
        assert!(actor_row(&window, "complete", &PhaseFields::default())
            .starts_with("reloadstall_actor_csv,1,complete,2,70000,90000,1200,0,"));
    }

    #[tokio::test]
    async fn daemon_log_offset_is_taken_after_staging() {
        // The offset is captured at the pre-trigger bracket, after the stage
        // hook, never with the pre-stage outcome baseline.
        let source = include_str!("main.rs");
        let stage = source
            .find(&[".env(\"RELOADSTALL_STAGE_", "GENERATION\", generation)"].concat())
            .unwrap();
        let capture = source
            .find(&["(path.to_owned(), daemon_log_", "len(path))"].concat())
            .expect("the daemon-log offset is captured in the reload loop");
        let trigger = source[stage..]
            .find(&["let t_hup = now_us", "(&ctx)"].concat())
            .unwrap()
            + stage;
        assert!(
            stage < capture && capture < trigger,
            "offset captured before staging"
        );
        // A phase line a stage command causes lands before the offset and is
        // not attributed to the triggered reload.
        let log = evidence_test_dir("phase-offset");
        let line = |cohort: u32| {
            format!(
                "{{\"fields\":{{\"target\":\"reload_generation_phase\",\"cohort_targets\":{cohort},\
                 \"outcome\":\"committed\",\"total_us\":1}},\"target\":\"x\"}}\n"
            )
        };
        std::fs::write(&log, line(77)).unwrap();
        let offset = daemon_log_len(&log);
        std::fs::write(&log, format!("{}{}", line(77), line(3))).unwrap();
        let mut window = ActorWindow::new(1, [0; 5], None, None, Some((log.clone(), offset)));
        let (row, error) = window.take_row(20).await;
        std::fs::remove_file(&log).unwrap();
        assert_eq!(error, None);
        assert!(row.unwrap().contains(",1,committed,3,"));
    }

    #[tokio::test]
    async fn failure_after_trigger_keeps_the_actor_and_run_rows() {
        // Every failure exit between the trigger and the end of the reload's
        // checks goes through `exit_after_actor_rows`; only a command reload,
        // which has no metrics window, exits directly.
        let source = include_str!("main.rs");
        let start = source
            .find(&["let t_hup = now_us", "(&ctx);"].concat())
            .unwrap();
        let end = source[start..]
            .find(&["drain_cycle_events", "(&ctx.obs);"].concat())
            .unwrap()
            + start;
        let exits = source[start..end].matches("std::process::exit(").count();
        assert_eq!(
            exits, 1,
            "a post-trigger failure exits without the actor rows"
        );
        // A rejected reload before settlement whose daemon log has no phase
        // line (a rejected policy parse writes none): the rows come first,
        // then the marker, and the log is read once without waiting for it.
        let log = evidence_test_dir("failure-no-phase");
        std::fs::write(
            &log,
            "{\"fields\":{\"message\":\"policy parse rejected\"}}\n",
        )
        .unwrap();
        let mut window = ActorWindow::new(
            4,
            [7, 0, 0, 0, 0],
            Some(10),
            Some(20),
            Some((log.clone(), 0)),
        );
        window.record(([7, 0, 0, 0, 0], Some(55_000)));
        let started = Instant::now();
        let report = failure_report(
            Some(&mut window),
            Some(40_000),
            Some("FAIL: reload 4 rejected".to_owned()),
        )
        .await;
        let waited = started.elapsed();
        std::fs::remove_file(&log).unwrap();
        assert!(
            waited < Duration::from_millis(500),
            "waited {waited:?} for a phase line"
        );
        assert_eq!(
            report,
            (
                vec![
                    "reloadstall_actor_csv,4,pending,1,10,20,55000,0,absent,absent,absent,absent,absent"
                        .to_owned(),
                    "reloadstall_actor_run_csv,4,55000".to_owned(),
                ],
                Some("FAIL: reload 4 rejected".to_owned())
            )
        );
        // The exit helper writes and flushes the rows before the marker.
        let source = include_str!("main.rs");
        let helper = source
            .find(&["async fn exit_after_", "actor_rows("].concat())
            .unwrap();
        let body = &source[helper..helper + source[helper..].find("\n}\n").unwrap()];
        let rows = body.find("println!(\"{row}\")").unwrap();
        let flush = body.find("stdout().flush()").unwrap();
        let marker = body.find("eprintln!(\"{marker}\")").unwrap();
        assert!(
            rows < flush && flush < marker,
            "marker printed before the rows"
        );
        // After the reload's row was printed (a later integrity failure),
        // only the run row is repeated.
        assert_eq!(
            actor_failure_rows(&mut window, Some(90_000)).await,
            ["reloadstall_actor_run_csv,4,90000"]
        );
    }

    #[test]
    fn first_exact_bitmap_mode_matrix() {
        assert!(!needs_first_exact_bitmap(0, None));
        assert!(needs_first_exact_bitmap(1, None));
        assert!(needs_first_exact_bitmap(0, Some(1)));
        assert!(needs_first_exact_bitmap(1, Some(1)));
    }

    #[test]
    fn convergence_only_mode_matrix_is_fail_closed() {
        let evidence = Path::new("evidence");
        let pre_churn = Path::new("pre-churn");
        assert!(convergence_only_allowed(
            true,
            0,
            0,
            None,
            None,
            Some(evidence),
            None
        ));
        for rejected in [
            convergence_only_allowed(true, 1, 0, None, None, Some(evidence), None),
            convergence_only_allowed(true, 0, 1, None, None, Some(evidence), None),
            convergence_only_allowed(true, 0, 0, Some(1), None, Some(evidence), None),
            convergence_only_allowed(true, 0, 0, None, Some("reload"), Some(evidence), None),
            convergence_only_allowed(true, 0, 0, None, None, None, None),
            convergence_only_allowed(true, 0, 0, None, None, Some(evidence), Some(pre_churn)),
        ] {
            assert!(!rejected);
        }
        let mut duplicate = vec!["--convergence-only".to_owned(); 2];
        assert!(std::panic::catch_unwind(move || take_single_flag(
            &mut duplicate,
            "--convergence-only"
        ))
        .is_err());
    }

    #[test]
    fn convergence_only_integrity_requires_exact_equality_and_health() {
        assert!(convergence_integrity_valid(8, 700, 8, 0, 700, 700));
        assert!(!convergence_integrity_valid(8, 700, 8, 0, 699, 700));
        assert!(!convergence_integrity_valid(8, 700, 8, 0, 700, 701));
        assert!(!convergence_integrity_valid(8, 700, 7, 0, 700, 700));
        assert!(!convergence_integrity_valid(8, 700, 8, 1, 700, 700));
    }

    #[test]
    fn convergence_only_source_arms_and_checks_around_ack_before_churn() {
        let source = include_str!("main.rs");
        let exact_arm = [
            "let exact_initial = convergence_only || ",
            "needs_first_exact_bitmap(reloads, flapstorm)",
        ]
        .concat();
        assert!(source.contains(&exact_arm));
        let call_marker = ["CONVERGENCE_ONLY_", "INTEGRITY_CALL"].concat();
        assert_eq!(source.matches(&call_marker).count(), 2);
        let first_check = source.find("check(\"pre-ack\")").unwrap();
        let ack_marker = ["await_evidence_", "capture(evidence_dir, EVIDENCE_TIMEOUT)"].concat();
        let ack = source.find(&ack_marker).unwrap();
        let second_check = source.find("check(\"post-ack\")").unwrap();
        let disarm = source.find("CONVERGENCE_ONLY_DISARM").unwrap();
        let receipt = source.find("convergence_only_receipt,").unwrap();
        let exit = source[receipt..].find("std::process::exit(0)").unwrap() + receipt;
        let pre_churn = source
            .find("if let Some(evidence_dir) = pre_churn_evidence_dir")
            .unwrap();
        let churn = source
            .find("let churn_tasks = start_churn(no_churn, &stubs, &ctx);")
            .unwrap();
        assert!(first_check < ack && ack < second_check && second_check < disarm);
        assert!(disarm < receipt);
        assert!(receipt < exit && exit < pre_churn && pre_churn < churn);
    }

    #[test]
    fn pre_churn_evidence_timeout_is_exactly_sixty_seconds() {
        assert_eq!(PRE_CHURN_EVIDENCE_TIMEOUT, Duration::from_secs(60));
    }

    #[test]
    fn final_evidence_timeout_covers_runner_sample_and_load_drain() {
        // One sampling iteration (5 s readyz + 5 s metrics scrape) plus a
        // management-load stop wait (5 s timeout + 2 s) bound the runner's
        // delay before it writes ack.
        assert!(EVIDENCE_TIMEOUT >= Duration::from_secs(20));
    }

    #[test]
    fn generation_progress_counts_unique_prefixes_only() {
        let mut progress = GenerationProgress::default();
        progress.reset(128, 2, 100, 26);

        progress.observe(7, 10);
        progress.observe(7, 20);
        assert_eq!(
            progress.unique, 1,
            "a duplicate announce is not completion progress"
        );
        assert_eq!(progress.completed_at_us, None);

        progress.observe(63, 30);
        assert_eq!(progress.unique, 2);
        assert_eq!(progress.completed_at_us, Some(30));
        progress.observe(64, 40);
        assert_eq!(
            progress.completed_at_us,
            Some(30),
            "completion time is stable"
        );
    }

    #[test]
    fn quiet_source_requires_a_receipt_gap_between_50_and_100_ms() {
        assert_eq!(quiet_probe_gap(None, None), Ok(None));
        for (value, ms) in [(None, 75), (Some("50"), 50), (Some("100"), 100)] {
            assert_eq!(
                quiet_probe_gap(Some("1"), value),
                Ok(Some(Duration::from_millis(ms)))
            );
        }
        for value in ["", "-1", "49", "101", "75.5"] {
            assert!(quiet_probe_gap(Some("1"), Some(value)).is_err());
        }
        assert!(quiet_probe_gap(None, Some("75")).is_err());
        assert!(quiet_probe_gap(Some("yes"), None).is_err());
    }

    #[test]
    fn export_pairs_follow_contiguous_generator_groups() {
        assert_eq!(observer_export_pairs(7, 3), [0, 0, 0, 1, 1, 2, 2]);
        assert_eq!(observer_export_pairs(3, 3), [0, 1, 2]);
        assert_eq!(observer_export_pairs(3, 1), [0, 0, 0]);
        assert!(observer_export_pairs(7, 0).is_empty());
    }

    #[test]
    fn generation_progress_checks_export_pair_on_each_base_announcement() {
        const PAIR: u32 = 65_401 << 16;
        for generation in [COMMUNITY_GEN_A, COMMUNITY_GEN_B] {
            for (pair, tags, accepted) in [
                (0, vec![], true),
                (0, vec![PAIR], false),
                (0, vec![PAIR | 1], false),
                (1, vec![PAIR | 1], true),
                (1, vec![PAIR | 1, PAIR | 1], true),
                (1, vec![], false),
                (1, vec![PAIR | 2], false),
                (1, vec![PAIR | 1, PAIR | 2], false),
            ] {
                let mut communities = vec![generation];
                communities.extend(tags);
                for ipv6 in [false, true] {
                    let mut progress = GenerationProgress::default();
                    progress.reset(2, 2, 0, 0);
                    progress.export_pair = Some(pair);
                    if ipv6 {
                        observe_generation6(
                            &mut progress,
                            generation,
                            &communities,
                            &[base_prefix6(0), base_prefix6(1)],
                            2,
                            10,
                        );
                    } else {
                        observe_generation(
                            &mut progress,
                            generation,
                            &communities,
                            [base_prefix(0), base_prefix(1)],
                            2,
                            10,
                        );
                    }
                    assert_eq!(
                        progress.completed_at_us.is_some(),
                        accepted,
                        "pair={pair}, communities={communities:?}, ipv6={ipv6}"
                    );
                    assert_eq!(progress.unique, if accepted { 2 } else { 0 });
                    assert_eq!(progress.pair_error.is_none(), accepted);
                    assert_eq!(progress.received[0], if accepted { 3 } else { 0 });
                }
            }
        }
    }

    #[test]
    fn export_pair_mismatch_requires_current_base_rows_and_survives_a_correction() {
        let mut progress = GenerationProgress::default();
        progress.reset(2, 2, 0, 0);
        progress.export_pair = Some(2);

        let current = COMMUNITY_GEN_B;
        let wrong = [current, (65_401 << 16) | 1];
        observe_generation(
            &mut progress,
            current,
            &[COMMUNITY_GEN_A],
            [base_prefix(0)],
            2,
            1,
        );
        observe_generation(&mut progress, current, &wrong, [churn_prefix(0, 0)], 2, 2);
        assert!(progress.pair_error.is_none());
        assert_eq!(progress.unique, 0);

        observe_generation(
            &mut progress,
            current,
            &wrong,
            [churn_prefix(0, 0), base_prefix(1)],
            2,
            3,
        );
        observe_generation(
            &mut progress,
            current,
            &[current, (65_401 << 16) | 2],
            [base_prefix(0), base_prefix(1)],
            2,
            4,
        );
        assert_eq!(progress.unique, 2);
        assert_eq!(
            progress.pair_error.as_deref(),
            Some("base index 1 expected export pair 2, received 65401:* values [1]")
        );
        progress.reset(2, 2, 0, 0);
        assert!(progress.pair_error.is_none());
    }

    #[test]
    fn pair_errors_latched_after_the_last_check_fail_before_reset_and_exit() {
        let observers = [Obs::new(), Obs::new()];
        assert_eq!(latched_pair_error(&observers, 3), None);
        observers[1].generation6.lock().unwrap().pair_error = Some("late".into());
        assert_eq!(
            latched_pair_error(&observers, 3).as_deref(),
            Some("FAIL: reload 3 observer 1 ipv6: late")
        );

        let source = include_str!("main.rs");
        let check = ["latched_pair_error(changed, ", "r - 1)"].concat();
        let check = source.find(&check).unwrap();
        // The only reset that arms an export pair, in the reload loop.
        let reset = ["generation.export_pair = ", "observer_pairs"].concat();
        assert_eq!(source.matches(&reset).count(), 1);
        assert!(check < source.find(&reset).unwrap());
        let exit = ["exit_on_latched_pair_error(", "&ctx.obs"].concat();
        assert_eq!(source.matches(&exit).count(), 2);
        // A trip re-arms survivors through `reset`, so its check comes first.
        let trip = ["latched_pair_error(changed, ", "r)"].concat();
        let trip = source.find(&trip).unwrap();
        let call = ["run_trip_", "cycle(\n                    &ctx"].concat();
        let call = source.find(&call).unwrap();
        assert!(trip < call && call - trip < 800);
    }

    #[test]
    fn generation_progress_rejects_stale_policy_markers() {
        let mut progress = GenerationProgress::default();
        progress.reset(128, 1, 100, 27);
        let announced = [base_prefix(7)];

        observe_generation(
            &mut progress,
            0,
            &[COMMUNITY_GEN_B],
            announced.iter().copied(),
            128,
            5,
        );
        assert_eq!(
            progress.first_marker_base_at_us, None,
            "generation evidence must stay empty while the tracker is disarmed"
        );

        observe_generation(
            &mut progress,
            COMMUNITY_GEN_B,
            &[COMMUNITY_GEN_A],
            announced.iter().copied(),
            128,
            10,
        );
        assert_eq!(progress.unique, 0);
        assert_eq!(progress.completed_at_us, None);
        assert_eq!(progress.first_marker_base_at_us, None);

        // Churn carrying the expected marker is not base-generation output.
        observe_generation(
            &mut progress,
            COMMUNITY_GEN_B,
            &[COMMUNITY_GEN_B],
            std::iter::once(churn_prefix(0, 0)),
            128,
            15,
        );
        assert_eq!(progress.first_marker_base_at_us, None);

        observe_generation(
            &mut progress,
            COMMUNITY_GEN_B,
            &[COMMUNITY_GEN_B],
            announced.iter().copied(),
            128,
            20,
        );
        assert_eq!(progress.unique, 1);
        assert_eq!(progress.completed_at_us, Some(20));
        assert_eq!(progress.first_marker_base_at_us, Some(20));

        progress.reset(128, 1, 100, 27);
        assert_eq!(
            progress.first_marker_base_at_us, None,
            "a new generation must not inherit first-output evidence"
        );
    }

    #[test]
    fn generation_progress_reads_partial_flagged_communities() {
        // BIRD sets the RFC 4271 Partial bit on transit routes (flags 0xe0),
        // so COMMUNITIES decodes to `CommunitiesPartial`. Both flavours must
        // drive generation progress identically or the harness reports a
        // false reload stall against a daemon that re-advertised correctly.
        let announced = [base_prefix(7)];
        let mut observed = Vec::new();

        for attribute in [
            PathAttribute::Communities(vec![COMMUNITY_GEN_B]),
            PathAttribute::CommunitiesPartial(vec![COMMUNITY_GEN_B]),
        ] {
            let attributes = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                attribute,
            ];
            let communities = observed_communities(&attributes);
            assert_eq!(communities, [COMMUNITY_GEN_B]);

            let mut progress = GenerationProgress::default();
            progress.reset(128, 1, 100, 27);
            observe_generation(
                &mut progress,
                COMMUNITY_GEN_B,
                communities,
                announced.iter().copied(),
                128,
                20,
            );
            observed.push((progress.unique, progress.first_marker_base_at_us));
        }

        assert_eq!(observed[0], (1, Some(20)));
        assert_eq!(
            observed[0], observed[1],
            "Partial-flagged COMMUNITIES must be observed like the bare variant"
        );
    }

    #[test]
    fn generation_progress_rejects_observers_own_slice() {
        let mut progress = GenerationProgress::default();
        progress.reset(4, 3, 2, 1);

        progress.observe(2, 5);
        assert_eq!(progress.first_marker_base_at_us, None);
        progress.observe(0, 10);
        progress.observe(1, 20);
        assert_eq!(progress.unique, 2, "own prefix must not advance completion");
        assert_eq!(progress.completed_at_us, None);
        assert_eq!(
            progress.first_marker_base_at_us,
            Some(10),
            "excluded own-slice output must not set or replace accepted evidence"
        );

        progress.observe(3, 40);
        assert_eq!(progress.unique, 3);
        assert_eq!(progress.completed_at_us, Some(40));
    }

    #[test]
    fn flap_window_tracks_only_flapped_slices() {
        // 4 peers x 2 prefixes each, K=2 flapped: window = indices [0, 4),
        // exclusion covers [4, 8) — the arm_survivors reset shape.
        let mut progress = GenerationProgress::default();
        progress.reset(8, 4, 4, 4);

        progress.observe(4, 10); // survivor's own slice: excluded
        progress.observe(7, 20); // another survivor slice: excluded
        assert_eq!(progress.unique, 0, "non-flapped indices must not count");

        for idx in 0..4u64 {
            progress.observe(usize::try_from(idx).unwrap(), 30 + idx);
        }
        assert_eq!(progress.unique, 4);
        assert_eq!(progress.completed_at_us, Some(33));
    }

    #[test]
    fn stable_marker_freshness_rejects_missing_and_pre_threshold_evidence() {
        assert!(!stable_marker_is_fresh(0, 100));
        assert!(!stable_marker_is_fresh(99, 100));
        assert!(stable_marker_is_fresh(100, 100));
        assert!(stable_marker_is_fresh(101, 100));
    }

    #[test]
    fn failover_arm_counts_only_the_expected_direction() {
        let mut progress = GenerationProgress::default();
        progress.reset(8, 3, 3, 5);
        progress.announce_expected = vec![0b010];
        progress.observe_failover(1, true, 5);
        assert_eq!(
            progress.unique, 0,
            "an alternate's key must not complete on a withdrawal"
        );
        progress.observe_failover(0, false, 6);
        assert_eq!(
            progress.unique, 0,
            "a no-alternate key must not complete on an announcement"
        );
        progress.observe_failover(0, true, 7);
        progress.observe_failover(1, false, 8);
        progress.observe_failover(2, true, 9);
        assert_eq!(progress.unique, 3);
        assert_eq!(progress.completed_at_us, Some(9));
        progress.reset(8, 3, 3, 5);
        assert!(
            progress.announce_expected.is_empty(),
            "reset disarms failover"
        );
    }

    #[test]
    fn failover_allocation_validation_fails_closed() {
        // 12 peers x 2 prefixes, 2 flapped (window [0, 4)); peers 4..12 churn.
        let ctx_with = |extras: Vec<Vec<u32>>| Ctx {
            t0: Instant::now(),
            converged_rejoin: false,
            rejoin_require_eor: true,
            n_peers: 12,
            per_peer: 2,
            totals: [24, 0],
            churn_writes: Mutex::new(None),
            daemon: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1),
            obs: (0..12).map(|_| Obs::new()).collect(),
            extras,
            parse_errors: AtomicU64::new(0),
            churn_cycles: AtomicU64::new(0),
            record_events: AtomicBool::new(true),
            ixp_denied: Vec::new(),
            wait_probe: None,
            pacing: None,
        };
        let mut extras = vec![Vec::new(); 12];
        extras[2] = vec![0, 3];
        let ctx = ctx_with(extras.clone());
        let error = validate_failover_allocation(&ctx, 2, 4).unwrap_err();
        assert!(
            error.contains("did not lose the initial tie-break"),
            "{error}"
        );
        *ctx.obs[2].extras_seen.lock().unwrap() = vec![0b01];
        assert!(
            validate_failover_allocation(&ctx, 2, 4).is_err(),
            "one owner path missing"
        );
        *ctx.obs[2].extras_seen.lock().unwrap() = vec![0b11];
        assert_eq!(validate_failover_allocation(&ctx, 2, 4), Ok(()));
        ctx.obs[0].base_withdrawn.store(3, Ordering::Relaxed);
        assert_eq!(
            validate_failover_allocation(&ctx, 2, 4),
            Ok(()),
            "an owner's transient withdrawals are not a tie-break failure"
        );

        let mut outside = extras.clone();
        outside[2] = vec![0, 5];
        let error = validate_failover_allocation(&ctx_with(outside), 2, 4).unwrap_err();
        assert!(
            error.contains("outside the --flapstorm 2 cohort"),
            "{error}"
        );
        let mut churner = vec![Vec::new(); 12];
        churner[4] = vec![1];
        let error = validate_failover_allocation(&ctx_with(churner), 2, 4).unwrap_err();
        assert!(error.contains("is a churner"), "{error}");
    }

    #[test]
    fn process_cpu_seconds_reads_this_process() {
        let pid = i32::try_from(std::process::id()).unwrap();
        let before = process_cpu_seconds(pid).expect("own /proc stat is readable");
        let started = Instant::now();
        let mut x = 0u64;
        // Busy-spin until at least one clock tick is charged; a reader stuck
        // on one value fails at the deadline.
        while process_cpu_seconds(pid).unwrap() <= before {
            for i in 0..1_000_000u64 {
                x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "CPU seconds never advanced"
            );
        }
        assert!(process_cpu_seconds(0).is_none());
    }

    #[test]
    fn overlap_file_parses_and_rejects_malformed_allocations() {
        let extras = parse_overlap_file("1\t0\n0\t7\n1\t5\n", 4, 8, 2).unwrap();
        assert_eq!(extras, vec![vec![7], vec![0, 5], vec![], vec![]]);
        assert!(parse_overlap_file("", 4, 8, 2)
            .unwrap()
            .iter()
            .all(Vec::is_empty));
        for (bad, why) in [
            ("1 0", "missing tab"),
            ("x\t0", "member parse"),
            ("1\tx", "index parse"),
            ("4\t0", "member out of range"),
            ("1\t8", "prefix out of range"),
            ("1\t3", "own-slice prefix"),
            ("1\t0\n1\t0", "duplicate"),
        ] {
            assert!(parse_overlap_file(bad, 4, 8, 2).is_err(), "{why}");
        }
    }

    #[test]
    fn withheld_delivery_after_the_leak_row_stays_latched_until_checked() {
        let observers: Vec<Obs> = (0..2).map(|_| Obs::new()).collect();
        {
            let mut progress = observers[1].generation.lock().unwrap();
            progress.reset(8, 6, 2, 2); // observer 1 of 4, per_peer 2
            progress.withhold(&[0, 5]);
            assert_eq!(progress.target, 4);
            for index in [1, 4, 6, 7] {
                progress.observe(index, 10);
            }
            assert_eq!(progress.completed_at_us, Some(10));
            assert_eq!(progress.withheld_delivered, 0);
            assert_eq!(progress.pair_error, None);
            // The reload's leak row has been printed; a withheld route
            // arrives during the quiesce.
            progress.observe(5, 20);
            assert_eq!(progress.withheld_delivered, 1);
        }
        let error =
            latched_pair_error(&observers, 1).expect("a late withheld delivery fails the run");
        assert!(
            error.contains("observer 1 ipv4") && error.contains("base index 5"),
            "{error}"
        );
    }

    #[test]
    fn observer_with_every_route_withheld_completes_at_the_trigger() {
        let mut progress = GenerationProgress::default();
        progress.reset(4, 3, 0, 1);
        progress.withhold(&[1, 2, 3]);
        assert_eq!(progress.target, 0);
        assert_eq!(progress.completed_at_us, None);
        progress.maybe_complete(42);
        assert_eq!(progress.completed_at_us, Some(42));
        // The reload loop applies that check at the trigger, before SIGHUP.
        let source = include_str!("main.rs");
        let trigger = source
            .find(&["let t_hup = ", "now_us(&ctx)"].concat())
            .unwrap();
        let complete = source[trigger..]
            .find(&[".maybe_complete(", "t_hup)"].concat())
            .unwrap()
            + trigger;
        let signal = source[trigger..]
            .find(&["libc::kill(pid, ", "libc::SIGHUP)"].concat())
            .unwrap()
            + trigger;
        assert!(complete < signal);
    }

    #[test]
    fn received_view_records_before_exclusion_and_extras_shrink_target() {
        let mut progress = GenerationProgress::default();
        progress.reset(8, 6, 2, 2); // observer 1 of 4, per_peer 2
        progress.exclude_extra(&[5]);
        assert_eq!(progress.target, 5);

        progress.observe(2, 10); // own slice: excluded from completion
        progress.observe(5, 20); // overlap extra: excluded from completion
        assert_eq!(progress.unique, 0);
        for idx in [0, 1, 4, 6, 7] {
            progress.observe(idx, 30);
        }
        assert_eq!(progress.unique, 5);
        assert_eq!(progress.completed_at_us, Some(30));
        // The received view keeps every delivered prefix, including the
        // excluded own announcements (the per-client-best runner-up path).
        let received: Vec<usize> = (0..8)
            .filter(|idx| progress.received[idx / 64] & (1 << (idx % 64)) != 0)
            .collect();
        assert_eq!(received, vec![0, 1, 2, 4, 5, 6, 7]);
        progress.reset(8, 6, 2, 2);
        assert!(progress.excluded_extra.is_empty(), "reset clears extras");
        assert!(progress.received.iter().all(|&slot| slot == 0));
    }

    #[test]
    fn trip_slot_schedule_matches_planned_counts() {
        // trip_every 0 (the frozen one-shot default) never trips.
        assert!((1..=48).all(|r| !is_trip_slot(r, 0)));
        // The flagship shape: 48 reloads, trip every 8th -> 6 trips.
        let slots: Vec<u32> = (1..=48).filter(|&r| is_trip_slot(r, 8)).collect();
        assert_eq!(slots, vec![8, 16, 24, 32, 40, 48]);
        // The smoke shape: 5 reloads, trip every 2nd -> 2 trips.
        let slots: Vec<u32> = (1..=5).filter(|&r| is_trip_slot(r, 2)).collect();
        assert_eq!(slots, vec![2, 4]);
    }

    #[test]
    fn reload_cycle_drain_keeps_observer_events_bounded() {
        let observer = || {
            let observer = Obs::new();
            *observer.events.lock().unwrap() = (0..1000)
                .map(|t_us| Event {
                    t_us,
                    base_ann: 1,
                    other: 0,
                    families: FAMILY_V4,
                })
                .collect();
            observer
        };
        let obs = vec![observer(), observer()];
        let capacity_before = obs[0].events.lock().unwrap().capacity();
        drain_cycle_events(&obs);
        for o in &obs {
            let events = o.events.lock().unwrap();
            assert!(events.is_empty(), "cycle drain must empty every observer");
            assert_eq!(
                events.capacity(),
                capacity_before,
                "drain keeps capacity: memory bound = busiest single cycle"
            );
        }
        // The drain must run inside the reload loop, after the cycle's CSV
        // row (its stats consumed the events) and before the quiesce.
        let source = include_str!("main.rs");
        let call = ["drain_cycle_events", "(&ctx.obs)"].concat();
        assert_eq!(source.matches(&call).count(), 1);
        let csv_needle = ["reloadstall_csv,", "{r}"].concat();
        let csv = source.find(&csv_needle).unwrap();
        let drain = source.find(&call).unwrap();
        let quiesce_needle = ["from_secs(cycle_", "quiesce_secs)"].concat();
        let quiesce = source.find(&quiesce_needle).unwrap();
        assert!(csv < drain && drain < quiesce);
        // Recording stops before the quiesce and resumes at the next reload.
        let disable = source[drain..]
            .find("record_events.store(false, Ordering::Release)")
            .map(|i| i + drain)
            .unwrap();
        let sleep_at = source[disable..]
            .find("tokio::time::sleep_until(next_cycle).await;")
            .map(|i| i + disable)
            .unwrap();
        assert!(drain < disable && disable < sleep_at);
        let enable = source
            .find("record_events.store(true, Ordering::Release)")
            .unwrap();
        let trigger = source.find("let t_hup = now_us(&ctx);").unwrap();
        assert!(enable < trigger);
    }

    #[test]
    fn final_quiesce_applies_only_when_the_last_reload_trips() {
        // Flagship: 48 reloads, trip every 8th -> trip 6 rides reload 48,
        // so the engine must hold sessions for the runner's evidence drain.
        assert_eq!(final_quiesce_secs(48, 8, 120), 120);
        // Masked smoke shape: last trip on reload 4 of 5 settles while the
        // engine is still alive; no hold.
        assert_eq!(final_quiesce_secs(5, 2, 120), 0);
        // The frozen one-shot contract (no trips) never holds.
        assert_eq!(final_quiesce_secs(4, 0, 120), 0);
    }

    #[test]
    fn trip_block_is_outside_every_completion_bitmap() {
        for total in [600, 400_000] {
            let block = trip_block(total, 64);
            assert_eq!(block.len(), 64);
            assert_eq!(block[0], base_prefix(total));
            for prefix in &block {
                assert_eq!(
                    base_prefix_index(*prefix, total),
                    None,
                    "trip prefixes must never advance an observer bitmap"
                );
            }
        }
    }

    #[test]
    fn soak_env_defaults_preserve_the_one_shot_contract() {
        // Absent env vars must reproduce the historical quiesce and
        // trip-free behavior exactly.
        assert_eq!(env_u64("RELOADSTALL_TEST_UNSET_KNOB", 20), 20);
        assert!(!is_trip_slot(4, 0));
    }

    #[test]
    fn ibgp_rr_mode_accepts_u16_asns_only() {
        assert_eq!(ibgp_rr_mode(0), Ok(None));
        assert_eq!(ibgp_rr_mode(1), Ok(Some(1)));
        assert_eq!(ibgp_rr_mode(64512), Ok(Some(64512)));
        assert_eq!(ibgp_rr_mode(65535), Ok(Some(65535)));
        assert!(ibgp_rr_mode(65536).is_err());
        assert!(ibgp_rr_mode(4_200_000_000).is_err());
    }

    #[test]
    fn ibgp_rr_attrs_switch_and_ebgp_default_is_untouched() {
        // The mode static is process-global and read by every concurrently
        // running test that builds announcements, so iBGP attributes are
        // built through the explicit-mode constructor instead of flipping it.
        let ebgp = base_attrs(7);
        assert_eq!(
            ebgp,
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64519])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 9, 0, 8)),
            ],
            "eBGP announcement attributes are a frozen contract"
        );

        let ibgp = base_attrs_for(7, 64512);
        assert_eq!(
            ibgp,
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 9, 0, 8)),
                PathAttribute::LocalPref(100),
            ],
            "iBGP origination: empty AS_PATH + LOCAL_PREF, same next-hop"
        );
        // The iBGP UPDATE must encode (empty AS_PATH is a valid empty
        // attribute) and decode back to the same generated shape.
        let messages = announce_msgs_with(7, &base_attrs_for(7, 64512), &[base_prefix(3)]);
        assert_eq!(messages.len(), 1);
        let bytes = encode_message(&messages[0]).expect("iBGP UPDATE encodes");
        let mut buf = bytes::Bytes::copy_from_slice(&bytes);
        let Message::Update(update) = decode_message(&mut buf, MAX_MESSAGE_LEN).unwrap() else {
            panic!("expected an UPDATE");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 1);
        assert!(parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(100))));
        assert!(parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::AsPath(path) if path.segments.is_empty())));
    }

    #[test]
    fn base_prefix_index_round_trips_and_rejects_non_base_routes() {
        for index in [0, 1, 65_535, 65_536, 400_399] {
            assert_eq!(
                base_prefix_index(base_prefix(index), 400_400),
                Some(index as usize)
            );
        }
        assert_eq!(base_prefix_index(base_prefix(400_400), 400_400), None);
        assert_eq!(
            base_prefix_index(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 24), 400_400),
            None
        );
        // 1M-route shape (LAN-449): indexes past 655359 use first octets >= 30
        // and must still round-trip; the total gate stays the upper bound.
        for index in [655_359, 655_360, 999_999] {
            assert_eq!(
                base_prefix_index(base_prefix(index), 1_000_000),
                Some(index as usize)
            );
        }
        assert_eq!(base_prefix_index(base_prefix(1_000_000), 1_000_000), None);
        assert_eq!(
            base_prefix_index(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 24), 1_000_000),
            None
        );
    }

    #[test]
    fn family_mix_is_exact_and_rejects_invalid_or_empty_families() {
        assert_eq!(
            family_totals(400_400, 700, true, None),
            Ok([200_200, 200_200])
        );
        assert_eq!(
            family_totals(400_400, 700, true, Some(360_360)),
            Ok([360_360, 40_040])
        );
        assert_eq!(family_totals(401, 20, true, Some(361)), Ok([361, 40]));
        for ipv4 in [Some(0), Some(19), Some(382), Some(401), Some(402), None] {
            assert!(family_totals(401, 20, true, ipv4).is_err());
        }
        assert!(family_totals(400, 20, false, Some(360)).is_err());
        assert!(family_totals(401, 20, false, None).is_err());
        assert_eq!(family_totals(400, 20, false, None), Ok([400, 0]));
    }

    #[test]
    fn asymmetric_slices_cover_exact_inventory_and_track_each_observer() {
        for (peers, totals) in [(700, [360_360, 40_040]), (20, [361, 40])] {
            for total in totals {
                let mut end = 0;
                for member in 0..peers {
                    let (start, len) = member_slice(total, peers, member);
                    assert_eq!(start, end);
                    assert!((total / peers..=total.div_ceil(peers)).contains(&len));
                    end = start + len;
                }
                assert_eq!(end, total);
            }
        }
        // Exercise both sides of the remainder boundary with independent targets.
        for member in 0..20 {
            for total in [361, 40] {
                let (start, len) = member_slice(total, 20, member);
                let mut generation = GenerationProgress::default();
                generation.reset(total, u64::from(total - len), start, len);
                let missing = (0..total)
                    .find(|i| !(start..start + len).contains(i))
                    .unwrap();
                for index in 0..total {
                    if index != missing {
                        generation.observe(index as usize, 10);
                        generation.observe(index as usize, 11);
                    }
                }
                assert_eq!(generation.unique, u64::from(total - len - 1));
                assert_eq!(generation.completed_at_us, None);
                generation.observe(missing as usize, 12);
                assert_eq!(generation.completed_at_us, Some(12));
                // Named withdrawals exclude the actual own slice, not member * floor.
                generation.reset(total, u64::from(total - len), start, len);
                generation.set_filtered(&[0]);
                assert_eq!(generation.filtered.len(), usize::from(member != 0));
            }
        }
    }

    #[test]
    fn churn_overlap_counts_only_known_written_blocks_inside_completion() {
        let block: Vec<_> = (0..CHURN_BLOCK).map(|j| churn_prefix(3, j)).collect();
        let block6: Vec<_> = (0..CHURN_BLOCK).map(|j| churn_prefix6(3, j)).collect();
        for message in [
            announce_msgs(7, &block).pop().unwrap(),
            withdraw_msg(&block),
        ] {
            assert_eq!(churn_family(&message, 3), FAMILY_V4);
            assert_eq!(churn_family(&message, 2), 0);
        }
        for message in [
            announce6_msgs(7, &block6).pop().unwrap(),
            withdraw6_msg(&block6),
        ] {
            assert_eq!(churn_family(&message, 3), FAMILY_V6);
        }
        assert_eq!(
            churn_family(&announce_msgs(7, &[base_prefix(0)]).pop().unwrap(), 3),
            0
        );
        assert_eq!(churn_family(&Message::Keepalive, 3), 0);
        let writes = [
            (9, FAMILY_V4),
            (10, FAMILY_V4),
            (12, FAMILY_V6),
            (19, FAMILY_V4),
            (21, FAMILY_V6),
        ];
        assert_eq!(
            churn_window(&writes, FAMILY_V4, 10, 20),
            (2, Some(10), Some(19))
        );
        assert_eq!(
            churn_window(&writes, FAMILY_V6, 10, 20),
            (1, Some(12), Some(12))
        );
        assert_eq!(churn_window(&writes, FAMILY_V6, 13, 20), (0, None, None));
    }

    /// Two seconds of churner writes (µs) with each churner at its own offset in the period.
    fn churn_stream(offsets_us: [u64; CHURNERS as usize]) -> Vec<(u64, u8)> {
        let mut writes: Vec<(u64, u8)> = (0..16)
            .flat_map(|k| offsets_us.map(|o| (1_000_000 + o + k * CHURN_MS * 1000, FAMILY_V4)))
            .collect();
        writes.reverse(); // writer tasks push out of order
        writes
    }

    #[test]
    fn control_churn_gap_invalidates_only_a_bunched_write_stream() {
        assert_eq!(CONTROL_CHURN_GAP_BOUND_US, 31_250);
        let (s, e) = (1_000_000, 1_000_000 + 15 * CHURN_MS * 1000);
        let even = churn_stream(std::array::from_fn(|c| {
            churn_phase(c as u32).as_micros() as u64
        }));
        assert_eq!(churn_write_max_gap_us(&even, s, e), 15_625);
        assert_eq!(control_churn_invalid(15_625), None);
        // The 2026-10-19 shape: six churners collapsed onto one phase.
        let bunched = churn_stream([0, 0, 0, 17_000, 29_400, 0, 0, 0]);
        let gap = churn_write_max_gap_us(&bunched, s, e);
        assert_eq!(gap, 95_600);
        let reason = control_churn_invalid(gap).expect("bunched stream is INVALID");
        assert!(reason.contains("95.6 ms gap"), "{reason}");
        // The bound itself is still valid; leading/trailing edges count.
        assert_eq!(control_churn_invalid(31_250), None);
        assert!(control_churn_invalid(31_251).is_some());
        assert_eq!(churn_write_max_gap_us(&even, s, e + 149_375), 40_000);
        assert_eq!(churn_write_max_gap_us(&[], s, s + 50_000), 50_000);
    }

    #[test]
    fn churn_phases_are_even_across_the_period() {
        let spacing = Duration::from_micros(CHURN_MS * 1000 / u64::from(CHURNERS));
        assert_eq!(churn_phase(0), Duration::ZERO);
        for c in 1..CHURNERS {
            assert_eq!(churn_phase(c) - churn_phase(c - 1), spacing);
        }
        assert_eq!(
            churn_phase(CHURNERS - 1) + spacing,
            Duration::from_millis(CHURN_MS)
        );
    }

    /// A stall shared by every churner must not collapse their phases: after
    /// it, each churner's flaps return to its own grid slot.
    #[tokio::test(start_paused = true)]
    async fn churn_ticker_keeps_phase_after_a_shared_stall() {
        let start = tokio::time::Instant::now();
        let mut ticks: Vec<_> = (0..CHURNERS).map(|c| churn_ticker(start, c)).collect();
        for tick in &mut ticks {
            tick.tick().await;
        }
        tokio::time::advance(Duration::from_millis(3 * CHURN_MS + 20)).await;
        for _ in 0..3 {
            for (c, tick) in ticks.iter_mut().enumerate() {
                let at = tick.tick().await - start;
                let slot = at.as_micros() % u128::from(CHURN_MS * 1000);
                assert_eq!(
                    slot,
                    churn_phase(c as u32).as_micros(),
                    "churner {c} at {at:?}"
                );
            }
        }
        // The late flap fires once, not as a catch-up burst of missed flaps.
        let mut tick = churn_ticker(tokio::time::Instant::now(), 3);
        tick.tick().await;
        tokio::time::advance(Duration::from_millis(3 * CHURN_MS + 20)).await;
        tick.tick().await;
        let at = tick.tick().await;
        // The timer wheel wakes at millisecond resolution; a burst would be a period stale.
        assert!(tokio::time::Instant::now() - at < Duration::from_millis(1));
    }

    // ---- dual-stack negative cases: packet totals never masquerade as delivery ----

    #[test]
    fn base_prefix6_index_round_trips_and_rejects_non_base_routes() {
        for index in [0, 1, 65_535, 65_536, 200_199] {
            assert_eq!(
                base_prefix6_index(base_prefix6(index), 200_200),
                Some(index as usize)
            );
        }
        // Past the per-family total, the churn space, a wrong length, and a
        // foreign first segment are all rejected.
        assert_eq!(base_prefix6_index(base_prefix6(200_200), 200_200), None);
        assert_eq!(base_prefix6_index(churn_prefix6(0, 0), 200_200), None);
        assert_eq!(
            base_prefix6_index(Ipv6Prefix::new(base_prefix6(7).addr, 64), 200_200),
            None
        );
        let mut segments = base_prefix6(7).addr.segments();
        segments[0] = 0x3000;
        assert_eq!(
            base_prefix6_index(Ipv6Prefix::new(Ipv6Addr::from(segments), 48), 200_200),
            None
        );
    }

    #[test]
    fn dualstack_announce_and_withdraw_round_trip_through_mp_attributes() {
        let prefixes = [base_prefix6(3), base_prefix6(200_199)];
        let messages = announce6_msgs(7, &prefixes);
        assert_eq!(messages.len(), 1);
        let bytes = encode_message(&messages[0]).expect("IPv6 UPDATE encodes");
        let mut buf = bytes::Bytes::copy_from_slice(&bytes);
        let Message::Update(update) = decode_message(&mut buf, MAX_MESSAGE_LEN).unwrap() else {
            panic!("expected an UPDATE");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let nlri = split_unicast_families(&parsed);
        assert!(nlri.v4_ann.is_empty() && nlri.v4_wd.is_empty() && nlri.v6_wd.is_empty());
        assert_eq!(nlri.v6_ann, prefixes);
        assert_eq!(nlri.families(), FAMILY_V6);
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.next_hop, IpAddr::V6(stub_next_hop6(7)));
        assert!(rustbgpd_wire::is_valid_ipv6_nexthop(&stub_next_hop6(7)));
        assert!(!parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::NextHop(_))));

        let bytes = encode_message(&withdraw6_msg(&prefixes)).unwrap();
        let mut buf = bytes::Bytes::copy_from_slice(&bytes);
        let Message::Update(update) = decode_message(&mut buf, MAX_MESSAGE_LEN).unwrap() else {
            panic!("expected an UPDATE");
        };
        let nlri = split_unicast_families(&update.parse(true, false, &[]).unwrap());
        assert_eq!(nlri.v6_wd, prefixes);
        assert!(nlri.v6_ann.is_empty() && nlri.v4_wd.is_empty());

        // A full per-peer IPv6 slice at the 700-member shape (286 /48s)
        // fits one message; the chunking cap is what keeps larger slices
        // under the 4096-byte maximum.
        let slice: Vec<Ipv6Prefix> = (0..286).map(base_prefix6).collect();
        assert_eq!(announce6_msgs(0, &slice).len(), 1);
        let big: Vec<Ipv6Prefix> = (0..NLRI6_PER_MSG as u32 + 1).map(base_prefix6).collect();
        for message in announce6_msgs(0, &big) {
            assert!(encode_message(&message).unwrap().len() <= usize::from(MAX_MESSAGE_LEN));
        }
    }

    #[test]
    fn dualstack_completion_is_independent_per_family() {
        // 4 peers x 2 prefixes per family; observer 1 excludes its own [2, 4).
        let mut v4 = GenerationProgress::default();
        let mut v6 = GenerationProgress::default();
        v4.reset(8, 6, 2, 2);
        v6.reset(8, 6, 2, 2);
        let both = |v4: &GenerationProgress, v6: &GenerationProgress| {
            Some(v4.completed_at_us?.max(v6.completed_at_us?))
        };

        // Empty family: every IPv4 prefix twice over is still no IPv6 delivery.
        for round in 0..2u64 {
            for idx in [0, 1, 4, 5, 6, 7] {
                v4.observe(idx, 10 + round);
            }
        }
        assert_eq!(v4.unique, 6);
        assert_eq!(v4.completed_at_us, Some(10));
        assert_eq!(v6.unique, 0);
        assert_eq!(both(&v4, &v6), None, "IPv4 totals must not complete IPv6");

        // Missing prefix: five of six IPv6 prefixes is not completion, and
        // duplicates of a delivered prefix never fill the hole.
        for idx in [0, 1, 4, 5, 6] {
            v6.observe(idx, 20);
        }
        for _ in 0..10 {
            v6.observe(6, 21);
        }
        assert_eq!(v6.unique, 5);
        assert_eq!(
            both(&v4, &v6),
            None,
            "a missing IPv6 prefix blocks completion"
        );

        // Own-slice IPv6 indexes never count either (out-of-range prefixes
        // are rejected earlier, by `base_prefix6_index`).
        v6.observe(2, 22);
        v6.observe(3, 22);
        assert_eq!(v6.unique, 5);

        v6.observe(7, 30);
        assert_eq!(v6.completed_at_us, Some(30));
        assert_eq!(
            both(&v4, &v6),
            Some(30),
            "completion is the LAST family's completion"
        );
    }

    #[test]
    fn matrix_rejoin_requires_exact_permitted_rows_and_does_not_double_subtract() {
        let mut ctx = finish_test_ctx();
        let fleet = Arc::get_mut(&mut ctx).unwrap();
        fleet.n_peers = 3;
        fleet.totals[0] = 96;
        fleet.ixp_denied = (80..96).collect();
        let mut returning = RejoinProgress::new(&ctx, 0, 1);
        returning.observe(
            &(32..79).map(base_prefix).collect::<Vec<_>>(),
            &[],
            true,
            96,
            2,
        );
        assert_eq!(returning.complete_us, None);
        returning.observe(&[base_prefix(79)], &[], false, 96, 3);
        assert_eq!(returning.complete_us, Some(3));
        let mut origin = RejoinProgress::new(&ctx, 2, 1);
        origin.observe(
            &(0..64).map(base_prefix).collect::<Vec<_>>(),
            &[],
            true,
            96,
            4,
        );
        assert_eq!(origin.complete_us, Some(4));
    }

    #[test]
    fn filtering_generation_requires_named_withdrawals_and_rejects_leaks() {
        // Observer 1 of 4 (own slice [2, 4)); named set = base indexes 0..3,
        // of which 2 is own-announced and therefore not expected here.
        let mut progress = GenerationProgress::default();
        progress.reset(8, 6, 2, 2);
        progress.set_filtered(&[0, 1, 2]);
        assert_eq!(progress.filtered, vec![0, 1]);
        assert_eq!(
            progress.target, 4,
            "bystander target excludes the named set"
        );

        // Every bystander carries the marker: not complete without withdrawals.
        for idx in [4, 5, 6, 7] {
            progress.observe(idx, 10);
        }
        assert_eq!(progress.unique, 4);
        assert_eq!(progress.completed_at_us, None);

        // One named withdrawal is not all of them; a bystander withdrawal is
        // damage; an own-slice withdrawal is ignored.
        progress.observe_withdrawn(0, 20);
        assert_eq!(progress.completed_at_us, None);
        progress.observe_withdrawn(5, 21);
        assert_eq!(progress.bystander_withdrawn, 1);
        progress.observe_withdrawn(3, 21);
        assert_eq!(progress.bystander_withdrawn, 1);

        progress.observe_withdrawn(1, 30);
        assert_eq!(progress.filtered_withdrawn, 2);
        assert_eq!(progress.completed_at_us, Some(30));

        // A named prefix delivered WITH the marker is a leak, never progress;
        // a repeated named withdrawal is counted separately.
        progress.observe(0, 40);
        assert_eq!(progress.filtered_leaked, 1);
        assert_eq!(progress.unique, 4);
        progress.observe_withdrawn(0, 41);
        assert_eq!(progress.duplicate_withdrawn, 1);
        assert_eq!(progress.filtered_withdrawn, 2);

        // Withdrawals first, then the last bystander marker, also completes.
        let mut reversed = GenerationProgress::default();
        reversed.reset(8, 6, 2, 2);
        reversed.set_filtered(&[0, 1]);
        reversed.observe_withdrawn(0, 5);
        reversed.observe_withdrawn(1, 6);
        for idx in [4, 5, 6] {
            reversed.observe(idx, 7);
        }
        assert_eq!(reversed.completed_at_us, None);
        reversed.observe(7, 8);
        assert_eq!(reversed.completed_at_us, Some(8));

        // A permit-set-preserving generation (no named set) treats every
        // base withdrawal as bystander damage, and reset clears the set.
        reversed.reset(8, 6, 2, 2);
        assert!(reversed.filtered.is_empty());
        reversed.observe_withdrawn(0, 9);
        assert_eq!(reversed.bystander_withdrawn, 1);
    }

    #[test]
    fn dualstack_stub_open_carries_both_families_and_ipv4_only_is_untouched() {
        let ipv4 = stub_open(7, stub_asn(7), false);
        assert_eq!(
            ipv4.capabilities,
            vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast
                },
                Capability::FourOctetAs { asn: stub_asn(7) },
                Capability::RouteRefresh,
            ],
            "IPv4-only OPEN is a frozen contract"
        );
        let dual = stub_open(7, stub_asn(7), true);
        assert!(missing_family(&dual, required_families(true)).is_none());
        assert_eq!(
            missing_family(&ipv4, required_families(true)),
            Some((Afi::Ipv6, Safi::Unicast))
        );
        assert!(required_families(false).is_empty());
    }

    #[test]
    fn rejoin_requires_exact_table_and_first_eor() {
        let mut table = GenerationProgress::default();
        table.reset(4, 3, 0, 1);
        let mut rejoin = RejoinProgress {
            open_sent_us: 10,
            require_eor: true,
            table,
            eor_us: None,
            complete_us: None,
        };
        rejoin.observe(
            &[base_prefix(1), base_prefix(1), base_prefix(2)],
            &[],
            false,
            4,
            20,
        );
        assert_eq!(rejoin.complete_us, None, "missing EoR cannot complete");
        rejoin.observe(&[], &[base_prefix(2)], true, 4, 30);
        assert_eq!(rejoin.table.unique, 1, "withdrawal clears current coverage");
        rejoin.observe(&[base_prefix(2)], &[], false, 4, 35);
        assert_eq!(rejoin.table.unique, 2);
        assert_eq!(rejoin.complete_us, None, "incomplete EoR is not completion");
        rejoin.observe(&[base_prefix(3)], &[], false, 4, 40);
        assert_eq!(
            rejoin.complete_us,
            Some(40),
            "last required route completes the rejoin"
        );
        rejoin.observe(&[], &[], true, 4, 50);
        assert_eq!(
            rejoin.complete_us,
            Some(40),
            "later EoR does not move first completion"
        );
        rejoin.observe(&[], &[base_prefix(3)], false, 4, 55);
        rejoin.observe(&[base_prefix(3)], &[], false, 4, 58);
        assert_eq!(
            rejoin.complete_us,
            Some(40),
            "later churn does not move first completion"
        );

        let mut table_first = RejoinProgress {
            open_sent_us: 10,
            require_eor: true,
            table: rejoin.table,
            eor_us: None,
            complete_us: None,
        };
        table_first.observe(&[], &[], false, 4, 50);
        assert_eq!(
            table_first.complete_us, None,
            "full table without EoR cannot complete"
        );
        table_first.observe(&[], &[], true, 4, 60);
        assert_eq!(
            table_first.complete_us,
            Some(60),
            "EoR after the table completes rejoin"
        );
    }

    #[test]
    fn converged_rejoin_requires_helper_state_for_each_peer() {
        let sample = |i, active, stale| {
            format!(
                "bgp_gr_active_peers{{peer=\"{}\"}} {active}\nbgp_gr_stale_routes{{peer=\"{}\"}} {stale}\n",
                stub_addr(i),
                stub_addr(i)
            )
        };
        let retained = sample(0, 1, 4) + &sample(1, 1, 4);
        assert_eq!(gr_state_matches(&retained, 2, 4, true), Ok(true));
        assert_eq!(
            gr_state_matches(&(sample(0, 1, 4) + &sample(1, 0, 4)), 2, 4, true),
            Ok(false),
            "stale routes without active helper state are insufficient"
        );
        assert_eq!(
            gr_state_matches(&(sample(0, 1, 4) + &sample(1, 1, 3)), 2, 4, true),
            Ok(false),
            "one missing source key must fail"
        );
        assert!(
            gr_state_matches(&sample(0, 1, 4), 2, 4, true).is_err(),
            "missing peer is not zero"
        );
        assert!(
            gr_state_matches(&(retained.clone() + &sample(0, 1, 4)), 2, 4, true).is_err(),
            "duplicate proof must fail"
        );
        assert!(gr_state_matches(&retained.replace(" 4\n", " NaN\n"), 2, 4, true).is_err());
        assert_eq!(
            gr_state_matches(&(sample(0, 0, 0) + &sample(1, 0, 0)), 2, 4, false),
            Ok(true)
        );
        assert_eq!(
            gr_state_matches(&retained, 2, 4, false),
            Ok(false),
            "source EoR must clear helper state"
        );
    }

    #[test]
    fn converged_rejoin_rejects_survivor_damage_and_latched_incomplete_coverage() {
        let ctx = finish_test_ctx();
        for (i, o) in ctx.obs.iter().enumerate() {
            o.established.store(i >= 2, Ordering::Relaxed);
        }
        let withdrawn = vec![0; ctx.obs.len()];
        assert!(converged_integrity(&ctx, 2, &withdrawn, true).is_ok());
        ctx.obs[2].established.store(false, Ordering::Relaxed);
        assert!(converged_integrity(&ctx, 2, &withdrawn, true).is_err());
        ctx.obs[2].established.store(true, Ordering::Relaxed);
        ctx.obs[2].base_withdrawn.store(1, Ordering::Relaxed);
        assert!(converged_integrity(&ctx, 2, &withdrawn, true).is_err());
        ctx.obs[2].base_withdrawn.store(0, Ordering::Relaxed);
        ctx.parse_errors.store(1, Ordering::Relaxed);
        assert!(converged_integrity(&ctx, 2, &withdrawn, true).is_err());

        let mut proof = RejoinProgress::new(&ctx, 2, 10);
        let prefixes: Vec<_> = (0..CHURNERS).filter(|&i| i != 2).map(base_prefix).collect();
        proof.observe(&prefixes, &[], false, CHURNERS, 20);
        *ctx.obs[2].rejoin.lock().unwrap() = Some(proof);
        assert!(
            !current_rejoin_tables_complete(&ctx, 2, 3),
            "full bitmap without EoR must fail"
        );
        let mut proof = ctx.obs[2].rejoin.lock().unwrap();
        proof
            .as_mut()
            .unwrap()
            .observe(&[], &[], true, CHURNERS, 30);
        drop(proof);
        assert!(current_rejoin_tables_complete(&ctx, 2, 3));
        let mut proof = ctx.obs[2].rejoin.lock().unwrap();
        proof
            .as_mut()
            .unwrap()
            .observe(&[], &[base_prefix(0)], false, CHURNERS, 40);
        assert!(
            proof.as_ref().unwrap().complete_us.is_some(),
            "first completion remains latched"
        );
        drop(proof);
        assert!(
            !current_rejoin_tables_complete(&ctx, 2, 3),
            "latched completion cannot conceal a lost key"
        );
    }

    #[test]
    fn converged_rejoin_capability_and_mode_contract() {
        assert!(converged_rejoin_allowed(Some(1), 0, false));
        assert!(!converged_rejoin_allowed(None, 0, false));
        assert!(!converged_rejoin_allowed(Some(1), 1, false));
        assert!(!converged_rejoin_allowed(Some(1), 0, true));
        for restart_state in [false, true] {
            let mut open = stub_open(1, stub_asn(1), false);
            open.capabilities.push(rejoin_gr_capability(restart_state));
            let bytes = encode_message(&Message::Open(open.clone()))
                .unwrap()
                .freeze();
            assert_eq!(
                decode_message(&mut bytes.clone(), MAX_MESSAGE_LEN).unwrap(),
                Message::Open(open)
            );
            let Capability::GracefulRestart {
                restart_state: actual,
                families,
                ..
            } = rejoin_gr_capability(restart_state)
            else {
                panic!("GR capability required")
            };
            assert_eq!(actual, restart_state);
            assert_eq!(
                families,
                vec![GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true
                }]
            );
        }
    }

    #[tokio::test]
    async fn converged_replay_rejects_lost_coverage_before_any_source_write() {
        let ctx = finish_test_ctx();
        let mut progress = RejoinProgress::new(&ctx, 0, 10);
        let prefixes: Vec<_> = (1..CHURNERS).map(base_prefix).collect();
        progress.observe(&prefixes, &[], true, CHURNERS, 20);
        progress.observe(&[], &[base_prefix(1)], false, CHURNERS, 30);
        assert!(
            progress.complete_us.is_some(),
            "first completion is latched"
        );
        *ctx.obs[0].rejoin.lock().unwrap() = Some(progress);
        let (tx, mut rx) = mpsc::channel(4);
        let stubs = [Stub {
            tx,
            reader: tokio::spawn(async { Ok(()) }),
            writer: tokio::spawn(async { Ok(()) }),
            refreshes: Arc::new(Mutex::new(tokio::task::JoinSet::new())),
        }];
        assert!(replay_rejoined_sources(&ctx, &stubs, 1).await.is_err());
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "source replay must not repair missing measurement coverage"
        );
        ctx.obs[0].rejoin.lock().unwrap().as_mut().unwrap().observe(
            &[base_prefix(1)],
            &[],
            false,
            CHURNERS,
            40,
        );
        replay_rejoined_sources(&ctx, &stubs, 1).await.unwrap();
        assert_eq!(
            rx.try_recv().unwrap().message,
            announced_msgs(&ctx, 0).remove(0)
        );
        assert_eq!(rx.try_recv().unwrap().message, withdraw_msg(&[]));
        let [stub] = stubs;
        stub.reader.await.unwrap().unwrap();
        stub.writer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn converged_refresh_cannot_replay_before_all_joiners_cross_boundary() {
        async fn next_frame(server: &mut TcpStream) -> Message {
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut header = [0u8; HEADER_LEN];
                server.read_exact(&mut header).await.unwrap();
                let length = usize::from(
                    peek_message_length(&header, MAX_MESSAGE_LEN)
                        .unwrap()
                        .unwrap(),
                );
                let mut wire = BytesMut::from(&header[..]);
                wire.resize(length, 0);
                server.read_exact(&mut wire[HEADER_LEN..]).await.unwrap();
                decode_message(&mut wire.freeze(), MAX_MESSAGE_LEN).unwrap()
            })
            .await
            .unwrap()
        }

        let mut ctx = finish_test_ctx();
        Arc::get_mut(&mut ctx).unwrap().converged_rejoin = true;
        for i in 0..2 {
            let mut progress = RejoinProgress::new(&ctx, i, 10);
            let prefixes: Vec<_> = (0..CHURNERS).filter(|&p| p != i).map(base_prefix).collect();
            progress.observe(&prefixes, &[], true, CHURNERS, 20);
            if i == 1 {
                progress.observe(&[], &[base_prefix(0)], false, CHURNERS, 30);
                assert!(
                    progress.complete_us.is_some(),
                    "first completion is latched"
                );
            }
            *ctx.obs[i as usize].rejoin.lock().unwrap() = Some(progress);
        }
        let (client, mut server) = finish_test_connection().await;
        let stub = start_stub(Arc::clone(&ctx), 0, client, true);
        let request = encode_message(&Message::RouteRefresh(RouteRefreshMessage::new(
            Afi::Ipv4,
            Safi::Unicast,
        )))
        .unwrap();
        let source = announced_msgs(&ctx, 0).remove(0);

        // Initial GR responders are unchanged before the cohort is closed.
        server.write_all(&request).await.unwrap();
        assert_eq!(next_frame(&mut server).await, source);
        for observer in ctx.obs.iter().take(2) {
            observer
                .source_replay_blocked
                .store(true, Ordering::Release);
        }
        server.write_all(&request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctx.obs[0].refresh4.received.load(Ordering::Relaxed) != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // Wait for every admitted response to queue its frames, then append a
        // wire barrier. Any bypassed source UPDATE must precede this KEEPALIVE.
        let mut refreshes = std::mem::take(&mut *stub.refreshes.lock().unwrap());
        while let Some(result) = refreshes.join_next().await {
            result.unwrap();
        }
        stub.tx.send(Message::Keepalive.into()).await.unwrap();
        assert_eq!(
            next_frame(&mut server).await,
            Message::Keepalive,
            "refresh must not replenish a source before the guarded boundary"
        );
        assert_eq!(ctx.obs[0].refresh4.suppressed.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.obs[0].refresh4.sent_nlri.load(Ordering::Relaxed), 1);

        let (tx, mut rx) = mpsc::channel(4);
        let stubs = [
            stub,
            Stub {
                tx,
                reader: tokio::spawn(async { Ok(()) }),
                writer: tokio::spawn(async { Ok(()) }),
                refreshes: Arc::new(Mutex::new(tokio::task::JoinSet::new())),
            },
        ];
        assert!(replay_rejoined_sources(&ctx, &stubs, 2).await.is_err());
        assert!(ctx.obs[0].source_replay_blocked.load(Ordering::Acquire));
        assert!(ctx.obs[1].source_replay_blocked.load(Ordering::Acquire));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        ctx.obs[1].rejoin.lock().unwrap().as_mut().unwrap().observe(
            &[base_prefix(0)],
            &[],
            false,
            CHURNERS,
            40,
        );
        replay_rejoined_sources(&ctx, &stubs, 2).await.unwrap();
        assert_eq!(next_frame(&mut server).await, source);
        assert_eq!(next_frame(&mut server).await, withdraw_msg(&[]));
        assert_eq!(
            rx.try_recv().unwrap().message,
            announced_msgs(&ctx, 1).remove(0)
        );
        assert_eq!(rx.try_recv().unwrap().message, withdraw_msg(&[]));

        server.write_all(&request).await.unwrap();
        assert_eq!(next_frame(&mut server).await, source);
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctx.obs[0].refresh4.completed.load(Ordering::Relaxed) != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(ctx.obs[0].refresh4.received.load(Ordering::Relaxed), 3);
        assert_eq!(ctx.obs[0].refresh4.suppressed.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.obs[0].refresh4.sent_nlri.load(Ordering::Relaxed), 2);
        for stub in stubs {
            stub.reader.abort();
            stub.writer.abort();
            let _ = stub.reader.await;
            let _ = stub.writer.await;
            let mut refreshes = std::mem::take(&mut *stub.refreshes.lock().unwrap());
            refreshes.abort_all();
            while refreshes.join_next().await.is_some() {}
        }
    }

    #[tokio::test]
    async fn converged_readiness_rejects_http_failure_and_timeout() {
        for response in [
            Some(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice()),
            None,
        ] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 128];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                if let Some(response) = response {
                    socket.write_all(response).await.unwrap();
                } else {
                    std::future::pending::<()>().await;
                }
            });
            // The 503 response is written immediately, so a generous deadline
            // keeps that control from racing the scheduler; only the silent
            // server needs the short deadline to prove timeout enforcement.
            let budget = if response.is_some() {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(20)
            };
            let error = fetch_http(addr, "/readyz", Instant::now() + budget)
                .await
                .unwrap_err();
            let expected = if response.is_some() {
                "/readyz HTTP status is not 200: HTTP/1.1 503 Service Unavailable"
            } else {
                "/readyz checkpoint exceeded deadline"
            };
            assert_eq!(error, expected);
            server.abort();
            let _ = server.await;
        }
    }

    async fn traced_http_fixture(
        response: Option<&'static [u8]>,
        hold_eof: bool,
    ) -> (Result<String, String>, HttpFetchTrace) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (received, request_received) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0; 128];
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0 && request.len() + read <= 1024);
                request.extend_from_slice(&chunk[..read]);
            }
            if let Some(bytes) = response {
                socket.write_all(bytes).await.unwrap();
            }
            received.send(()).unwrap();
            if hold_eof {
                released.await.unwrap();
            }
        });
        let client = tokio::spawn(async move {
            let mut trace = HttpFetchTrace::default();
            let result = fetch_http_traced(
                addr,
                "/readyz",
                Instant::now() + Duration::from_secs(5),
                Some(&mut trace),
            )
            .await;
            (result, trace)
        });
        tokio::time::timeout(Duration::from_secs(2), request_received)
            .await
            .unwrap()
            .unwrap();
        let result = client.await.unwrap();
        let _ = release.send(());
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn http_trace_retains_200_while_waiting_for_eof() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (result, trace) = traced_http_fixture(Some(RESPONSE), true).await;
        assert_eq!(result.unwrap_err(), "/readyz checkpoint exceeded deadline");
        assert_eq!(trace.response, RESPONSE);
        assert_eq!(trace.phase, "response_read_to_eof");
        assert!(trace.read_completed_at.is_none());
    }

    #[tokio::test]
    async fn http_trace_silent_server_retains_zero_response_bytes() {
        let (result, trace) = traced_http_fixture(None, true).await;
        assert_eq!(result.unwrap_err(), "/readyz checkpoint exceeded deadline");
        assert_eq!(trace.phase, "response_read_to_eof");
        assert!(trace.response.is_empty());
    }

    #[tokio::test]
    async fn http_trace_preserves_503_status_error() {
        const RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
        let (result, trace) = traced_http_fixture(Some(RESPONSE), false).await;
        assert_eq!(
            result.unwrap_err(),
            "/readyz HTTP status is not 200: HTTP/1.1 503 Service Unavailable"
        );
        assert_eq!(trace.phase, "response_validation");
        assert_eq!(trace.response, RESPONSE);
    }

    #[tokio::test]
    async fn http_trace_preserves_success_and_correctness_clock_nulls() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (result, trace) = traced_http_fixture(Some(RESPONSE), false).await;
        assert_eq!(result.unwrap(), "ok");
        assert_eq!(trace.phase, "response_validation");
        assert_eq!(trace.response, RESPONSE);
        assert!(trace.connected_at.is_none());
        assert!(trace.request_written_at.is_none());
        assert!(trace.read_completed_at.is_none());
    }

    #[test]
    fn http_trace_hex_prefix_is_bounded_and_encodes_control_bytes() {
        assert_eq!(diagnostic_hex(b"\0\r\n\"\\"), "000d0a225c");
        let bytes = vec![255; HTTP_TRACE_PREFIX_BYTES + 17];
        assert_eq!(diagnostic_hex(&bytes), "ff".repeat(HTTP_TRACE_PREFIX_BYTES));
    }

    #[test]
    fn rejoin_without_eor_requires_exact_current_coverage() {
        let mut ctx = finish_test_ctx();
        let ctx = Arc::get_mut(&mut ctx).unwrap();
        ctx.rejoin_require_eor = false;
        ctx.n_peers = 4;
        ctx.totals = [4, 0];
        let mut rejoin = RejoinProgress::new(ctx, 0, 10);
        rejoin.observe(
            &[
                base_prefix(0),
                base_prefix(1),
                base_prefix(1),
                base_prefix(2),
            ],
            &[],
            false,
            4,
            20,
        );
        assert_eq!(
            rejoin.table.unique, 2,
            "own routes and duplicates do not count"
        );
        assert_eq!(rejoin.complete_us, None, "missing coverage cannot complete");
        rejoin.observe(&[], &[base_prefix(2)], false, 4, 25);
        rejoin.observe(&[base_prefix(3)], &[], false, 4, 30);
        assert_eq!(
            rejoin.complete_us, None,
            "withdrawn coverage must be restored"
        );
        rejoin.observe(&[base_prefix(2)], &[], false, 4, 40);
        assert_eq!(rejoin.complete_us, Some(40));
        assert_eq!(rejoin.eor_us, None, "coverage must not fabricate an EoR");
        rejoin.observe(&[], &[], true, 4, 50);
        assert_eq!(rejoin.eor_us, Some(50));
        assert_eq!(
            rejoin.complete_us,
            Some(40),
            "late EoR does not move coverage completion"
        );
    }

    #[tokio::test]
    async fn dualstack_establishment_fails_closed_on_an_unnegotiated_family() {
        // Empty-family negative: a peer whose OPEN carries only IPv4 unicast
        // must fail establishment in dual-stack mode (fatal, not retried),
        // and pass once IPv6 unicast is negotiated too.
        let ipv4_only = encode_message(&Message::Open(stub_open(0, 65_500, false)))
            .unwrap()
            .to_vec();
        let dual = encode_message(&Message::Open(stub_open(0, 65_500, true)))
            .unwrap()
            .to_vec();
        for (server_open, expect_ok) in [(ipv4_only, false), (dual, true)] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let daemon = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut client_open = [0u8; 4096];
                assert!(stream.read(&mut client_open).await.unwrap() > 0);
                stream.write_all(&server_open).await.unwrap();
                let mut tail = [0u8; 19];
                let _ = stream.read(&mut tail).await;
            });
            let client_open =
                encode_message(&Message::Open(stub_open(1, stub_asn(1), true))).unwrap();
            let keepalive = encode_message(&Message::Keepalive).unwrap();
            let result = establish_stream_with_retry(
                daemon,
                Ipv4Addr::new(127, 0, 0, 2),
                &client_open,
                &keepalive,
                Duration::from_secs(2),
                required_families(true),
            )
            .await;
            match result {
                Ok((stream, _, retries)) => {
                    assert!(expect_ok, "IPv4-only OPEN must not establish");
                    assert_eq!(retries, 0);
                    drop(stream);
                }
                Err(error) => {
                    assert!(!expect_ok, "dual-stack OPEN must establish: {error}");
                    assert!(error.contains("did not negotiate Ipv6/Unicast"), "{error}");
                }
            }
            server.await.unwrap();
        }
    }

    #[test]
    fn family_gap_only_counts_that_family() {
        let ctx = Ctx {
            t0: Instant::now(),
            converged_rejoin: false,
            rejoin_require_eor: true,
            n_peers: 1,
            per_peer: 1,
            totals: [1, 1],
            churn_writes: Mutex::new(None),
            daemon: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1),
            obs: vec![Obs::new()],
            extras: vec![Vec::new()],
            parse_errors: AtomicU64::new(0),
            churn_cycles: AtomicU64::new(0),
            record_events: AtomicBool::new(true),
            ixp_denied: Vec::new(),
            wait_probe: None,
            pacing: None,
        };
        let push = |t_us, families| {
            ctx.obs[0].events.lock().unwrap().push(Event {
                t_us,
                base_ann: 1,
                other: 0,
                families,
            });
        };
        push(100, FAMILY_V4);
        push(200, FAMILY_V6);
        push(300, FAMILY_V4);
        push(1000, FAMILY_V4 | FAMILY_V6);
        // Any-family: 700 (300 -> 1000); IPv4 only: 700; IPv6 only: 800.
        assert_eq!(max_gap_ms(&ctx, 0, 0, 1000, false), 0.7);
        assert_eq!(
            max_gap_ms_family(&ctx, 0, 0, 1000, false, Some(FAMILY_V4)),
            0.7
        );
        assert_eq!(
            max_gap_ms_family(&ctx, 0, 0, 1000, false, Some(FAMILY_V6)),
            0.8
        );
    }

    #[test]
    fn small_update_packing_splits_with_distinct_meds() {
        let prefixes: Vec<Ipv4Prefix> = (0..3).map(base_prefix).collect();
        let messages = announce_msgs_packed(&base_attrs(7), &prefixes, 1, true);
        assert_eq!(messages.len(), 3, "one UPDATE per prefix");
        for (index, message) in messages.iter().enumerate() {
            let bytes = encode_message(message).expect("small UPDATE encodes");
            let mut buf = bytes::Bytes::copy_from_slice(&bytes);
            let Message::Update(update) = decode_message(&mut buf, MAX_MESSAGE_LEN).unwrap() else {
                panic!("expected an UPDATE");
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            assert_eq!(parsed.announced.len(), 1);
            assert!(parsed
                .attributes
                .contains(&PathAttribute::Med(u32::try_from(index).unwrap())));
        }
        // The frozen default: every stub packs NLRI_PER_MSG without a MED,
        // and the churn flap stays one UPDATE for its whole block.
        assert_eq!(nlri_packing(7), (NLRI_PER_MSG, false));
        let block: Vec<Ipv4Prefix> = (0..CHURN_BLOCK).map(base_prefix).collect();
        assert_eq!(
            announce_msgs_packed(&base_attrs(7), &block, NLRI_PER_MSG, false).len(),
            1
        );
    }
}
