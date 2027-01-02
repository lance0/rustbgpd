# Check a release candidate

Run from the root of a clean Linux x86-64 checkout with full history and release tags. Use the runner **in that checkout**. A passing run qualifies only that commit. Budget about two to four hours on an idle machine with warm caches, excluding the external package workflow and four 24-hour soaks. The estimates below are planning ranges, not deadlines or performance claims.

## Prepare the machine

Use a non-root account with Docker access, cgroup v2, TCP-AO, TCP MD5 and netem. Install the workspace Rust toolchain and MSRV, Python 3.12, uv, a C compiler, protoc with `grpc_python_plugin`, grpcurl, jq, curl, just, gh and the [formal dependencies](../../.github/scripts/install-formal-tools.sh). Put the pinned Kani on PATH. Authenticate gh for workflow reads and dispatches. Allow registry access for the standalone library consumer. Do not set `PYTHONOPTIMIZE`: several drivers use assertions.

```bash
python3.12 -m venv ../candidate-env
. ../candidate-env/bin/activate
pip install grpcio-tools==1.86.1 googleapis-common-protos==1.76.0 PyYAML
# Populate uv's offline cache as well.
uv pip install --python 3.12 --target ../candidate-wheels grpcio-tools==1.86.1 googleapis-common-protos==1.76.0 tomli-w==1.2.0
export TLC_TIMEOUT=780s
commit=$(git rev-parse HEAD)
check=(python -B tests/release/candidate.py --commit "$commit" --out ../candidate)
"${check[@]}" --list  # exit 3 is expected before the checks run
```

Preload the listed images. See the [comparison](../interop/daemon-comparison/README.md), [monitoring](../interop/monitoring/README.md) and [session](../interop/session-options/run.py) drivers for local image names. Reserve the comparison subnets `10.234.127.0/24` and `fd42:1234::/64`, exchange subnets `10.77.1.0/24` and `fd77:1::/64`, and reflector subnet `10.88.77.0/24`. Use a disposable worker without concurrent labs. The host must reach its private Docker bridges. The fault labs change limits and links inside disposable containers, not on the host.

Preflight probes TCP ports without reserving them. `everything-on` and `observer-histories` use 1179, 9179, 11019, 3323 and 3324 on process-specific loopback addresses. `observer-histories` also uses 11020. Wildcard listeners can block both labs. `rtr-md5` defaults to 13323, 19179 and 11179 (`RTR_PORT`, `METRICS_PORT` and `BGP_PORT`).

The four SRv6 labs need privileged Docker, Linux VRF strict mode, SRv6 End.DT46 and host `ping`. The packed lab also needs NEXT-CSID. Preflight starts an offline container to check `ip` and `tcpdump` in `RB_IMAGE` (default `frr-run:trixie-10.7.1`), plus `tshark` for uSID. The FRR labs require FRR 10.7.1. The labs check binary compatibility and forwarding at run time.

Build the namespace test image with `docker build -f crates/evpn-linux/tests/docker/Dockerfile -t rustbgpd-netns-tests .`. Both namespace rows need Docker `NET_ADMIN` and `SYS_ADMIN`. `srv6-netns` needs registry access for Cargo. `fib-netns` mounts the candidate's daemon test executable read-only in an offline container.

The [VRF neighbor lab](../../docs/interop.md#bgp-neighbors-in-a-linux-vrf) needs Linux VRF support, three free internal Docker bridges and a BIRD 3 image. Use `VRF_FRR_IMAGE` to override its FRR image separately from `FRR_IMAGE`: the VRF lab runs Python in the FRR container. The networks lab picks a private `172.31.20.0/24` through `172.31.219.0/24` bridge. The recursive lab runs OSPF and BGP inside isolated namespaces.

After loading the images, run preflight. An active containerlab network blocks Docker rows even if its subnet does not overlap. Wait for the other lab to finish or use a separate worker.

```bash
"${check[@]}" --preflight
```

`--preflight` checks local prerequisites without pulling images, building binaries or running rows. Fix every reported problem before starting. It checks the `ci` profile definition; the documented-limits row builds the optimized binaries. Keep at least 10 GiB free on the checkout and temporary filesystems, with extra room for cold builds and logs. The check cannot guarantee registry access, workflow permissions or kernel support. Use `--only` to check a worker's assigned rows. The soak host has its own preflight.

## Run and diagnose

Use the [candidate sequence](../../docs/project/release-checklist.md#10-candidate) for release day. Keep each output directory private and intact, including `summary.json` (a relative link), every `checks-*` directory and any external receipts. Logs can contain configurations and traces.

- `--only contract labs models` selects several names or groups. A lab includes the build. Use one writer per output directory. `--resume` works from the first invocation: it skips passes and retries failed, interrupted and missing rows on the same commit. For pending labs Cargo must still locate the executables. After forced termination remove only that attempt's leftover containers and networks.
- For `FAIL`, read the log and saved evidence. For a comparison inspect `tables.jsonl` and replay the seed. If the contract changed, review the diff against the blob in [promises.md](promises.md) and map each new obligation to a passing test before updating the hash. A source fix needs a new commit and fresh directories.
- After an environment fix, repeat with `--resume` or `--only failed` in the **same folder**. Omitting `--resume` repeats even passed selections. Review earlier failures alongside later attempts. Across folders a failure still counts even if another folder shows a pass. Do not drop a folder to change the verdict.
- `NOT RUN` means evidence is outstanding. `--list` shows the commands. Dispatch the package workflow on a published branch or tag at the exact SHA. `--only package-install` checks the completed non-PR run, SHA, jobs and steps. `--only manual` checks package and soak receipts without launching them.
- Exit 0 means the selection passed, 1 a current failure, 2 invalid input or inconsistent evidence, 3 incomplete. Only `--verdict DIR ...` over **all** output folders qualifies the candidate. It checks each attempt against its snapshot, rejects mixed commits and repeats the soak analysis.

## Return the four soaks

On a quiet host at the same clean SHA, follow the [soak preflight](../soak/README.md). Use a fresh absolute output root outside the checkout. Leave `SOAK_BIN_DIR` unset so the runners build from source. Run one at a time per host:

```bash
unset SOAK_BIN_DIR
for name in soak-rs-flagship soak-rr-flagship soak-evpn-rr soak-hot-reload; do
  RUN_DIR_OVERRIDE="$HOME/candidate-soaks/$name" SOAK_SECONDS=86400 \
    bash "tests/soak/run-$name.sh" || exit 1
done
```

After cleanup, run this from the candidate checkout. Replace `soak-host` with the SSH destination. The trailing slash puts the four directories directly under `../soaks/`, not inside another `candidate-soaks/` directory.

```bash
mkdir -m 700 ../soaks &&
  rsync -a soak-host:candidate-soaks/ ../soaks/ &&
  python -B tests/release/candidate.py --commit "$(git rev-parse HEAD)" --out ../soaks --resume --only soaks
# Once the local and package rows also pass:
python -B tests/release/candidate.py --commit "$(git rev-parse HEAD)" --verdict ../local ../package ../soaks
```

Copy failed attempts too. Record them with `--only soaks` before moving a failed scenario directory aside intact for a retry. Never merge files from two runs.

Each directory needs `run.json`, `binaries.sha256`, `cleanup.complete`, `verdict.json`, `samples.csv` and `rustbgpd.log`, plus these analyzer inputs:

| Directory | Additional files |
|---|---|
| `soak-rs-flagship` | `cycles.log`, `management-plane-load.jsonl` and every referenced `doctor-report-*.json` |
| `soak-rr-flagship` | `cycles.log` |
| `soak-evpn-rr` | Same as route server, plus `probe.jsonl` and `metrics-snapshots.txt.gz` |
| `soak-hot-reload` | `events.jsonl`, `probe.jsonl`, `metrics.prom` |

The runner compares `run.json`'s `git_head` to the full `--commit` SHA. `unknown`, `-dirty` and `-untracked` do not match. It checks the recorded binary paths (`release`, except `scale` for `reloadstall`), the scenario settings including both flagships' live recovery rounds, at least 86,400 seconds and normal cleanup with exit 0. The candidate's own analyzer must reproduce the saved verdict with every gate passing.

## What runs locally

The [release checklist](../../docs/project/release-checklist.md) still governs tagging, packaging and conditional interop. The runner checks the locked build, [contract](promises.md), twelve operator histories, five old-image upgrade/rollback paths, and every formal recipe. The staged upgrade also compares direct and two-hop migration from the oldest image through the newest, including dataset reloads and rollback (one seed, about two minutes).

| Lab | Candidate size | Estimate | Distinct check |
|---|---|---|---|
| daemon-comparison | One table and session history for each of ten roles, plus clear-F | 10–25 min | Compare received paths, including validation, per-client best, ORR, labeled routes and EVPN; check A-D withdrawal before EOR. |
| everything-on | One 100-step history, 12 peers | <1 min | Compare mixed route-server and reflector exports, including VPN, labeled, EVPN and FlowSpec, against the input model. |
| observer-histories | Four histories, including a lagging consumer | <1 min | Check unicast, VPN, labeled unicast and EVPN across reconnects and restarts. Compare BMP before and after import (MED rewrite and ASPA rejection), MRT, route and EVPN events with live tables and metrics for the families each source reports. |
| operators-at-once | 32 histories, two workers | 1–5 min | Find a legal order for racing writes, including lease expiry and restart. |
| flowspec-controller | Ten histories | 1–5 min | Check concurrent writes, VPN rules, CLI listings and oversized replacements at two receivers. |
| flowspec-histories | Short form: preflight and three histories | <1 min | Two controllers, four loopback receivers, leases/windows, GR, restarts, config transactions, audit lines and fresh-daemon replay. |
| policy-reference | 100,000 pairs and 300 live blocks | 2–8 min | Compare the independent interpreter with rewrites, counters, exports and monitoring. |
| documented-limits | All boundary cases, optimized `ci` binaries | 2–10 min plus build | Fill leases before expiry and check numeric limits, refusal reasons and pagination. |
| reload-matrix | Full settings matrix, mixed and invalid edits | 5–15 min | Check each documented reload class against live state. |
| reflector-features | One seed per scenario | 2–5 min | Check cluster hierarchies, replay, rotation and traffic with negative controls. |
| exchange-filters | Ten exchanges and two full feature cycles | 2–6 min | Compare rendered filters with an independent reference and live BIRD tables. |
| session-options | One history per profile | 3–10 min | Observe socket replacement and reconnects across option changes. |
| srv6-vpn-edge-frr | Full edge lab | Minutes | Check two VRFs against FRR, withdrawal, restarts and reload. |
| srv6-vpn-edge-rr | Two PEs and a reflector | Minutes | Check full encapsulation and bidirectional IPv4 and IPv6 traffic. |
| srv6-usid-frr | Classic and uSID peers | Minutes | Decode service SIDs and verify forwarding and recovery. |
| srv6-packed | Two locator layouts | Minutes | Verify packed transit, wrong functions and removal of the transit action. |
| srv6-netns | Four namespace selectors | Minutes plus build | Require the inner tests for SRv6 forwarding, VRF route observation, VRF replacement and locator changes to pass. |
| feature-tests | Named tests outside the v1 table | <1 min plus build | Check VRF isolation, next-hop tracking and `rbgp nexthop`, main and recursive tables, live SRv6 and BMP changes, mixed rollback, FRR import, archive checks and OpenRC command arguments. |
| fib-netns | Linux kernel tests | <1 min | Check VRF gateway and source selection, main-table protections, recursive resolution and tracking wakes after kernel changes. |
| vrf-neighbors | FRR and BIRD, six sessions | 1–4 min | Check identical addresses across three tables, withdrawals, listener replacement and crash recovery. The candidate does not request live VRF creation or removal. |
| networks-frr | eBGP and iBGP | 1–3 min | Check configured prefixes across reload, abort, competing routes and graceful restart, including ordering before End-of-RIB. |
| fib-recursive-next-hops | Two OSPF links, 10,000 BGP routes | 1–2 min | Change the OSPF cost and check both kernel routes and the reported gateway. |
| monitoring | Two instances, fault sequence and replay | 3–10 min | Query dashboards and check alert firing and recovery. Leave million-route timing to scale runs. |
| host-and-network-trouble | All fault histories | 5–25 min | Check recovery from resource, link, storage and clock faults. |
| stop-at-every-write | Default points in all cases | 1–5 min plus build | Interrupt file operations and boot the daemon without faults on each recovered image. Builds its own daemon in `target/write-recovery`, with file renames through libc. |
| RTR TCP MD5 | Three cache cases | 1 min | Check authenticated cache sync and refusal without a matching key. |
| library-crates | All wire feature combinations | 3–10 min | Compile an external MSRV consumer against unpacked packages. |
| rrtransport smoke | Two sessions, 100 routes | 1–5 min | Match staged and decoded route sets in one update group. |

## Separate checks

Sizes and times below describe a useful separate run, not extra candidate coverage. Numbered labs already in the [interop workflow](../../.github/workflows/interop.yml), [kernel workflow](../../.github/workflows/kernel-dataplane.yml) or checklist stay there. Images, fixtures, result readers and driver self-tests are not standalone daemon labs.

| Lab | Size | Estimate | Why separate |
|---|---|---|---|
| api-clients | Four generated clients | 10–25 min | Requires the Go, TypeScript, Java and C++ client toolchains. |
| import-behavior | Three cases per source | 1–3 min | Records semantic differences for review; a successful import does not establish equivalent behavior. |
| Static archives and live OpenRC | Both musl targets, Alpine guest | >10 min plus guest setup | The [release workflow](../../.github/workflows/release.yml) builds the archives and checks their contents and dynamic dependencies. A service-script test cannot establish that the packaged daemon starts and stops on Alpine. |
| [Small-host sizing](../../docs/how-to/size-a-host.md) | One and two full feeds | Over an hour per churn run | A memory limit, feed replay, reconnect and sustained churn are required. The published measurements apply to their recorded builds, not this candidate. |
| large-configuration | Eight peers per role | 2–10 min | Measures cost without a latency gate; histories cover small edits. |
| large-histories | 20 clients, 50,000 routes | 5–20 min plus builds | Needs optimized daemon and scale driver for the delivery and memory thresholds. |
| older-neighbors | Two versions, both roles | 5–15 min | Builds archived upstream packages; use for compatibility investigations. |
| outside-tools | One history per role | 5–15 min | Needs separately provisioned looking-glass, gNMI and MRT readers. |
| package-upgrades | Old → candidate → old | 10–30 min per distribution | Requires versioned packages and privileged systemd guests; run during the manual package rehearsal. |
| peer-sync | One ownership sequence | 4 min plus build | Needs a revision-specific development image and privileged links. |
| peer-sync-frr | One forwarding topology | 2–5 min | Requires host-PID containers and extra system packages. |
| real-routes | 2,000 RIB and 500 update records | 3–8 min | Requires an external routing archive; use a fixed capture for investigation. |
| M0 | Two nodes | <1 min | Topologies only; use M1 for assertions. |
| M3, M12, M20 | One topology each | 2–3 min each | Older feature smokes overlap the hosted FRR checks. |
| M30b, M31, M32, M32b | One topology each | 2–4 min each | Earlier EVPN reflection and mobility scenarios overlap hosted EVPN checks. |
| M37 churn and soak | One topology | Minutes to hours | These drive a running VTEP lab, not a standalone verdict. |
| M53 spike | Two nodes | 1–2 min | Observes peer behavior without a candidate assertion. |
| M82 vendor leg, M119, M120 | One topology each | 5–8 min each | Require a separately licensed network OS; the synthetic M82 leg runs in CI. |
| M90 | Six nodes | 5–8 min | Historical differential; use the current renderer comparisons. |
| M96 | Two nodes | 1–3 min | Requires the pinned IXP capture and a separate musl toolchain. |
| M97 | Four nodes | 5–10 min plus setup | Installs an external application and database from the network. |
| M105 | Seven nodes | 3–5 min | Observational receiver matrix without an expected-outcome gate. |
| M106 | Seven nodes | 6–10 min plus builds | Requires a separate renderer and peer image set; exchange and session checks cover the component behaviors, not this combination. |
| M111, M112 | One capture each | 3–5 min each | SRv6 inspection needs packet capture; offline replay runs in CI. |
| M113 | One raw peer | 3–5 min | Alpha SMET check requires a specific host decoder. |
| M126 | Two nodes | 7–10 min plus build | Requires the external FastNetMon package and bridge image; run for bridge releases. |
| BMP passive-withdraw parity | Three nodes | 1–2 min | Requires a dedicated capture container and host packet decoder. |
| Guarded FlowSpec controller loss | Loss and stall | 1–2 min each | Dedicated timing qualification with a revision-matched development image. |
| Guarded and VPN FlowSpec rollback | One version pair each | 2–5 min | Historical version pairs and vendor-specific probes, not this candidate pair. |
| RR upgrade BMP trial | One archive pair | 2–4 min | Historical release archives rather than candidate binaries. |
| RR vJunos BMP trial and vendor clients | One vendor topology | 5–30 min | Require operator-provided images. |
| commands-at-size | Six peers, 500 routes | 3–8 min | Reports command costs; individual read failures need review. |
| evpn-load fanout | Two receivers, 40 routes | 5–10 min | Measures churn; the EVPN soak owns endurance qualification. |
| netns-calibration | One guest | 2–5 min | Calibrates the kernel and VM, not the daemon. |
| Criterion, RIB memory and route paging comparisons | Two refs | 10–60 min | Need an independent baseline and timing isolation. |
| smoke-benches | Two shards | Up to 30 min each | CI already exercises the bench bodies. |
| FIB kernel dump | One namespace | Minutes | Compares kernel dump strategies, not daemon behavior. |
| MRT scratch and growth campaigns | Four blocks or archived rows | Minutes to hours | Require multiple builds or retained measurement evidence. |
| rrharness flood, churn, late join and recovery memory | Four-client smoke | Minutes | Manager-only measurements; the transport smoke checks real sessions. |
| Source departure and cold join | 8 × 1,024 or 16,000 rows | Minutes to hours | Cost comparisons need matched builds. |
| rrtransport credit, grouped-old and RR1000 | 4–1,000 receivers | Minutes to hours | Require memory budgets and an isolated host. |
| reloadstall, policy stats, mass dirty and converged rejoin | 700 peers or a full table | Tens of minutes to hours | Measure pacing, memory and recovery with separately built drivers. |
| Failover, unsent and membership churn | 700 peers | Minutes to hours | Measure load-sensitive thresholds, not portable correctness. |
| Enhanced route refresh receipt | 100,000 prefixes | 6 min plus builds | Includes a five-minute timeout and isolated memory sampling. |
| Matrix and headline campaigns | Multiple arms | Hours to days | Comparative measurements require controlled scheduling. |
| IRR reload, memory, BMP buffer and transaction campaigns | 320 members | Tens of minutes | Need pinned datasets and isolated cost measurements. |
| Route server 1000 | 1,000 peers | 10 min plus builds | Fixed memory and readiness ceilings need a dedicated host. |
| RPKI cell | 500,000 VRPs | Tens of minutes | Times revalidation against a pinned cache; comparison roles check decisions. |
| EVPN qualification and terminal debt | Three-client smoke or paired runs | Minutes to hours | Require source-specific instrumentation and two builds. |
