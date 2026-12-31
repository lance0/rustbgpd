# How to Rerun the Route-Server Matrix, and How to Report a Different Result

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Run the IXP route-server benchmark matrix on your own Linux host, with rustbgpd, BIRD, OpenBGPD,
and GoBGP at pinned versions.

The published matrix numbers come from this project, on this project's host. An independent run is
better evidence, whatever it shows. So is a correction to how another daemon is configured.

## Run it

```bash
git clone https://github.com/lance0/rustbgpd && cd rustbgpd
rustup toolchain install 1.100.0 --profile minimal
bash bench/scale/matrix/rerun.sh ~/ixp-rerun
```

The command checks the host, builds the pinned versions, runs every daemon twice in rotated order,
and writes `RESULTS.md` in the output directory. It never changes a sysctl, a limit, or the
network: if the host does not fit, it names what to set and stops. Add `--preflight-only` to run
only that check. After an interruption, run the same command again; it keeps the legs that already
have a result, including the ones that did not finish. An interrupted or `INVALID` leg runs again,
and its first attempt moves to `set-aside`.
Wait for cleanup before restarting. If Docker stops responding, the runner
bounds the cleanup calls but cannot confirm removal. Once Docker answers,
check `docker ps -a` for the reported run prefix before retrying.

One output directory holds one campaign. `manifest.txt` records the source tree, including local
edits, the settings (including `RUSTBGPD_WORKER_THREADS`), the number of runs, the daemons, and
every `GEN_*` and `RELOADSTALL_*` input; `builds.txt` records the binaries and images. If either no
longer matches, the command stops before the next leg and shows the difference. Restore what
changed, or use a new output directory. That includes a run with more or fewer daemons or runs.

Keep both files and each leg's `provenance.json` with the logs. On resume the runner checks the
saved passes against the current binaries, images and workload. Only scheduled cells contribute to
the table. If a passing leg lacks a measurement round, restore its complete log or start a new
campaign. A failed extraction does not update `RESULTS.md`.

Check the pipeline first with the smoke mode, which fits a laptop:

```bash
bash bench/scale/matrix/rerun.sh --smoke ~/ixp-smoke
```

> **The smoke mode is not a measurement.** It uses 50 clients and 20,000 routes and does not wait
> for a quiet host. Do not compare its numbers with the published ones, or the daemons with each
> other.

### What the host needs

| | Full (700 clients × 400,400 routes) | Smoke (50 × 20,000) |
| --- | --- | --- |
| CPU | x86_64, 32 or more hardware threads | x86_64, 4 or more |
| Memory available | 64 GiB | 8 GiB |
| Free disk | 20 GiB | 20 GiB |
| Kernel | Linux 6.5 or later, cgroup v2 | the same |
| CPU frequency governor | `performance`, readable through cpufreq | any |
| Time | plan for a day; a leg may use its whole 2-hour limit | under an hour, mostly builds |

The published runs used 64 hardware threads and 125 GiB of memory. The harness and the daemon share
the CPUs, so a smaller host changes the result.

Both modes also need Docker with buildx, `git`, `jq`, `python3`, `protoc`, a C compiler, `make`,
`ss`, `flock`, and Rust 1.100.0; a hard open-file limit of 65,536; `net.core.somaxconn` of at least
1,024; an IPv4 default route; and free TCP ports 1790 and 9179. Leave the host alone during a full
run: each leg waits for a one-minute load average below 2.0.

The containers use host networking so that every daemon serves the same loopback path. They listen
on 127.0.0.1 only. The containers and run directories have names of their own for each run
(`rbgp-rerun-PID-*`) and are removed at the end. The images (`localhost/rustbgpd-rerun/*` and the
OpenBGPD one) stay until you remove them, and a resumed run needs them.

The builds take the shared host lock that this repository's benchmarks and soak tests use. A full
run's legs take the exclusive host lock, so a second measurement on the same host is refused with
exit code 75. Smoke mode takes only the shared lock for its builds and legs, so it can run beside
ordinary host-lock jobs and never blocks them.

The matrix ports and run names have a separate exclusive reservation. A second matrix run, whether
smoke or direct `run-matrix.sh`, is refused with exit code 75 before it touches the first run's
containers, directories or ports; a smoke matrix run and a full run's builds still coexist with
unrelated shared-lock jobs.

## What it runs

The [July 2026 receipt](../perf/ixp-matrix-2026-07.md) describes the method and the metrics. Each
client announces its own prefixes and receives everyone else's. Each run has two legs per daemon:

- **s2** starts cold, loads the full table, then reloads the policy under churn.
- **s3** starts cold, loads the full table, then repeatedly drops and restores a group of clients.

The harness measures at the receiving clients, not from daemon logs. One script,
[`run-matrix.sh`](../../bench/scale/matrix/run-matrix.sh), runs every leg.

### "Did not finish"

A leg that fails stays in the results as `DID NOT FINISH`, with the limit it reached and the last
milestone before that. It is not retried. The limits are:

- the time limit for the leg: 7,200 seconds, or 600 in smoke mode (`HARNESS_TIMEOUT_SECS`);
- the daemon's memory: 60% of available memory, at most 100 GiB (`RSS_LIMIT_GIB`);
- the harness watchdogs: 120 seconds to connect or without any progress, and 600 seconds until the
  first routes arrive after the initial load or a reload.

A result of this kind describes this shape, this configuration, and these limits. If you raise a
limit, say so with the result.

`INVALID` is different: the harness fell behind its own send schedule, so its timings would describe
the host and not the daemon. This happens on a busy or small host.

## How each daemon is configured

The generators in [`bench/scale/reloadstall`](../../bench/scale/reloadstall/README.md) write all
four configurations. Each output directory keeps the exact files under
`legs/LEG/DAEMON/scenario`. Every daemon gets the same policy: an import filter that rejects one
prefix nobody announces, and an export filter that adds one community. A reload changes both. All
four use passive sessions, a 180-second hold time, and transparent AS_PATH and NEXT_HOP.

### rustbgpd

Built from your checkout with `cargo build --release`. License: MIT or Apache-2.0.

- No tuning settings. The policy sits in global import and export chains.
- Reload: replace `member.rpol`, then send `SIGHUP`. The daemon rereads both `config.toml` and
  the policy file.

### BIRD 3.4.1

Built from the [upstream archive](https://bird.nic.cz/download/bird-3.4.1.tar.gz), pinned by
SHA-256, with [`Dockerfile.bird3`](../../tests/interop/Dockerfile.bird3). License: GPL-2.0-or-later.

| Setting | Why |
| --- | --- |
| `threads 8` | The default is 1. The documentation says the best count [must be determined by testing](https://bird.nic.cz/doc/bird-3.4.1.html#thread-group-threads). Eight came from a sweep on BIRD 3.3.1 at 200 clients, where 32 threads completed sooner and stalled longer. It has not been swept again on 3.4.1 or at 700 clients. Change it with `BIRD_THREADS`. |
| [`rs client`](https://bird.nic.cz/doc/bird-3.4.1.html#bgp-rs-client), `next hop keep` | Route-server transparency. |
| `multihop`, [`gateway recursive`](https://bird.nic.cz/doc/bird-3.4.1.html#bgp-gateway) | The clients are loopback addresses with synthetic next hops, so BIRD resolves them through a static route. A route server on a shared LAN normally uses `gateway direct`. |

Reload: replace the filter file, then `birdc configure`.

Two documented settings are at their defaults and could change the reload result:

- [`route refresh export settle time`](https://bird.nic.cz/doc/bird-3.4.1.html#rtable-route-refresh-export-settle-time)
  (100 ms to 3 s) bundles exports while any channel refreshes its routes.
- [`import table`](https://bird.nic.cz/doc/bird-3.4.1.html#bgp-import-table) (off) keeps received
  routes, so a changed import filter does not need a route refresh from every client. It uses more
  memory.

You can try both without editing the generator:

```bash
GEN_BIRD_TABLE_OPTIONS='route refresh export settle time 1 ms 100 ms;' \
GEN_BIRD_CHANNEL_OPTIONS='import table on;' \
DAEMONS=bird bash bench/scale/matrix/rerun.sh ~/ixp-rerun-bird-tuned
```

### OpenBGPD 9.3

The project's `openbgpd/openbgpd` container image, pinned by digest. License: ISC. The settings
are described in [bgpd.conf(5)](https://man.openbsd.org/bgpd.conf).

| Setting | Why |
| --- | --- |
| `transparent-as yes`, `set nexthop no-modify` | Route-server transparency. |
| `fib-update no` | A route server does not forward traffic. |
| `nexthop qualify via default` | The synthetic next hops exist nowhere, and `bgpd` checks them against the kernel routing table. |

Reload: replace the filter file, then [`bgpctl reload`](https://man.openbsd.org/bgpctl).

### GoBGP 4.12.0

The upstream release archive for linux/amd64, pinned by SHA-256. License: Apache-2.0.

| Setting | Why |
| --- | --- |
| [`route-server-client = true`, `passive-mode = true`](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/route-server.md) | The documented route-server setup. |
| [Policy attached to each neighbor](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/policy.md) | Route-server clients take import and export policy per neighbor, not from the global policy. |
| gRPC API on a socket inside the container, profiling listener off | Nothing but BGP listens on the host. |

`--cpus` stays at its default, which uses every CPU.

Reload: replace the configuration file (GoBGP has no include directive), send
[`SIGHUP`](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/getting-started.md), wait until
`gobgp policy statement` shows the new policy, then run
[`gobgp neighbor all softresetout`](https://github.com/osrg/gobgp/blob/v4.12.0/docs/sources/cli-operations.md).
In 4.12.0, `SIGHUP` alone re-evaluates received routes. A changed export policy then sends no
updates, so the reload would never complete. The measured time covers all of these steps.

GoBGP has no row in the published matrix yet.

## Known limits of the method

- The clients announce disjoint prefixes, and every client has the same export policy. A real
  exchange has overlapping prefixes and per-member policy. Daemons that share work between clients
  with equal policy, rustbgpd among them, gain most from this shape.
- OpenBGPD and GoBGP send no End-of-RIB to clients without graceful restart, and the harness clients
  do not offer it. For those two, a returning client in the s3 leg is complete when it has every
  route. For rustbgpd and BIRD it must also have received End-of-RIB.
- This project wrote the harness, and it uses rustbgpd's own BGP message library.
- Cold-start times include session setup. The harness retries a refused connection every 500 ms,
  so a daemon's session-setup pacing counts toward its time to the full table.
- rustbgpd runs as a host process and gets a direct signal. The others run in containers, and their
  reload command starts through `docker exec`, which adds its startup time to each reload.
- The harness and the daemon compete for the same CPUs without pinning.

## Report a different result

Results that disagree with the published ones are welcome, and so are results where rustbgpd does
worse. [Open an issue](https://github.com/lance0/rustbgpd/issues/new) with:

1. `RESULTS.md`, which includes the CPU, memory, kernel, and version details;
2. `manifest.txt`, `builds.txt`, and any setting you changed;
3. an archive of the `legs` directory, if you can share it. Read it first: the logs and
   configurations contain no addresses beyond loopback and test ranges, but the provenance files
   record local paths.

**Tuning corrections are the most useful report.** If you run or maintain one of these daemons and
the configuration above is not what you would deploy, say what should change and link the
documentation, even without a run. A correction that holds up goes into the generator, and the next
published matrix uses it for that daemon.
