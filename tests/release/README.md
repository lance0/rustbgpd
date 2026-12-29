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
"${check[@]}" --list
```

Preload the listed images. See the [comparison](../interop/daemon-comparison/README.md), [monitoring](../interop/monitoring/README.md) and [session](../interop/session-options/run.py) drivers for local image names. Reserve the comparison subnets `10.234.127.0/24` and `fd42:1234::/64`, exchange subnets `10.77.1.0/24` and `fd77:1::/64`, reflector subnet `10.88.77.0/24`, and loopback ports 13323, 19179 and 11179. Use a disposable worker without concurrent labs. The host must reach its private Docker bridges. The fault labs change limits and links inside disposable containers, not on the host.

## Run and diagnose

1. Run `"${check[@]}"`. Read the table and keep the entire output directory private. It contains test configurations, traces and logs. Each attempt has its own `checks-*` directory. The top-level `summary.json` is the latest combined result.
2. `FAIL`: read the named log and the driver's saved evidence. For a comparison inspect `tables.jsonl` and replay the seed. Distinguish an incorrect expectation from a product change or an unavailable prerequisite. If the contract changed, review the diff against the blob in [promises.md](promises.md) and map every new obligation to a passing test before updating the hash. Preserve failed attempts. After fixing the environment use `"${check[@]}" --only failed`, or name one check. A source fix needs a new clean commit and output directory.
3. `NOT RUN`: `--list` shows missing receipts and commands. Dispatch the package workflow on a published branch or tag pointing at the exact SHA, not a pull-request merge. Follow the [soak procedure](../soak/README.md). Use `"${check[@]}" --only manual` with the same output directory. A subset never substitutes for other checks. Exit 0 requires every row to pass; 1 means incomplete or failed, 2 means invalid invocation or checkout.

Before repeating a soak, move its previous directory intact outside the output tree. `--only manual` reads receipts; it does not start or replace soaks. After forced termination check for leftover containers and networks using the lab's own names. Remove only resources from that attempt.

## What runs locally

The [release checklist](../../docs/project/release-checklist.md) still governs tagging, packaging and conditional interop. The runner checks the locked build, [contract](promises.md), twelve operator histories, five old-image upgrade/rollback paths, and every formal recipe. The staged upgrade also compares direct and two-hop migration from the oldest image through the newest, including dataset reloads and rollback (one seed, about two minutes).

| Lab | Candidate size | Estimate | Distinct check |
|---|---|---|---|
| daemon-comparison | One table and session history for each of ten roles, plus clear-F | 10–25 min | Compare received paths, including validation, per-client best, ORR, labeled routes and EVPN; check A-D withdrawal before EOR. |
| everything-on | One 100-step history, 12 peers | <1 min | Compare mixed route-server and reflector exports, including VPN, labeled, EVPN and FlowSpec, against the input model. |
| observer-histories | Four histories, including a lagging consumer | <1 min | Check unicast, VPN, labeled unicast and EVPN across reconnects and restarts. Compare BMP, MRT, route and EVPN events with live tables and metrics for the families each source reports. |
| operators-at-once | 32 histories, two workers | 1–5 min | Find a legal order for racing writes, including lease expiry and restart. |
| flowspec-controller | Ten histories | 1–5 min | Check concurrent writes, VPN rules, CLI listings and oversized replacements at two receivers. |
| flowspec-histories | Short form: preflight and three histories | <1 min | Two controllers, four loopback receivers, leases/windows, GR, restarts, config transactions, audit lines and fresh-daemon replay. |
| policy-reference | 100,000 pairs and 300 live blocks | 2–8 min | Compare the independent interpreter with rewrites, counters, exports and monitoring. |
| documented-limits | All boundary cases, optimized `ci` binaries | 2–10 min plus build | Fill leases before expiry and check numeric limits, refusal reasons and pagination. |
| reload-matrix | Full settings matrix, mixed and invalid edits | 5–15 min | Check each documented reload class against live state. |
| reflector-features | One seed per scenario | 2–5 min | Check cluster hierarchies, replay, rotation and traffic with negative controls. |
| exchange-filters | Ten exchanges and two eleven-feature cycles | 2–6 min | Compare rendered filters with an independent reference and live BIRD tables. |
| session-options | One history per profile | 3–10 min | Observe socket replacement and reconnects across option changes. |
| monitoring | Two instances, fault sequence and replay | 3–10 min | Query dashboards and check alert firing and recovery. Leave million-route timing to scale runs. |
| host-and-network-trouble | 27 histories | 5–25 min | Check recovery from resource, link, storage and clock faults. |
| stop-at-every-write | Default points in all 20 cases | 1–5 min | Interrupt file operations and boot the ordinary daemon on each recovered image. |
| RTR TCP MD5 | Three cache cases | 1 min | Check authenticated cache sync and refusal without a matching key. |
| library-crates | All eight wire feature sets | 3–10 min | Compile an external MSRV consumer against unpacked packages. |
| rrtransport smoke | Two sessions, 100 routes | 1–5 min | Match staged and decoded route sets in one update group. |

## Separate checks

Sizes and times below describe a useful separate run, not extra candidate coverage. Numbered labs already in the [interop workflow](../../.github/workflows/interop.yml), [kernel workflow](../../.github/workflows/kernel-dataplane.yml) or checklist stay there. Images, fixtures, result readers and driver self-tests are not standalone daemon labs.

| Lab | Size | Estimate | Why separate |
|---|---|---|---|
| api-clients | Four generated clients | 10–25 min | Requires the Go, TypeScript, Java and C++ client toolchains. |
| import-behavior | Three cases per source | 1–3 min | Records semantic differences for review; a successful import does not establish equivalent behavior. |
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
