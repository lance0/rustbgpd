# Host and network trouble

Run a release daemon through faults on an isolated Docker bridge. Two route-server
clients and two reflector clients change IPv4 routes while an operator changes an
unused dynamic range. Each seed selects a fault and route edits. Every seventeenth
seed kills the daemon under the fault and restarts it after repair.

From the repository root on Linux with Docker, cgroup v2, `netem`, a C compiler,
`protoc` and `grpc_python_plugin`:

```sh
cargo build --locked --release --bin rustbgpd --bin rbgp
lab=tests/interop/host-and-network-trouble/run.sh
bash "$lab"                            # 27 histories
bash "$lab" --count 500
bash "$lab" --start 4 --count 1 --duration 120  # link down
bash "$lab" --start 8 --count 1 --duration 60   # SIGSTOP
bash "$lab" --start 22 --count 1 --kill         # pending transaction
bash "$lab" --cold --count 0                    # first scrape at the task limit
bash "$lab" --fallback --start 13 --count 1     # doctor must fall back to temp
```

`BIN` selects a directory with both binaries. `LANE=N` selects an unused
`10.74.N.0/24`. No ports are published. The daemon runs unprivileged. Its
supervisor changes only that container's interfaces and the child's limits.
A host helper accepts numeric resource limits for that container only. The
controller has its own network namespace and shares the Unix socket volume.
Replay the same start and count to preserve preceding edits. `--fault NAME`
repeats one fault; `--kill` forces a crash. Packet loss and scheduling vary.

## What a pass means

- Each prefix has one source. Every announcement must have a known source,
  prefix, next hop, path and reflection attributes and must not return to its
  source. In-flight withdrawals can lag. After repair all four wire tables,
  received, best and advertised routes, prefix counts, session states, VRPs
  and saved and running configuration must agree. The lab checks the saved
  bytes before making another change. A crash during a trial edit must also count
  one [boot revert](../../../docs/reference/operations.md) in the new process.
- BGP egress sees 1–20% loss, delay with reordering or duplication. Separate
  filters silently drop packets over 600 bytes or cut one direction. Check
  filter traffic, not an exact loss fraction. Reset halfway through 256 routes.
  On link or address loss, directly connected external routes are
  [“withdrawn, not held under Graceful Restart”](../../../docs/reference/operations.md#a-directly-connected-link-fails-fast-external-failover).
  Clients time out after nine seconds without input. Short pauses must not
  lose unrelated sessions. There is no service manager or watchdog here.
- A daemon-only preload shifts libc `CLOCK_REALTIME`, `time` and `gettimeofday`
  by ±5 seconds, ±1 hour and ±1 day. It leaves monotonic time, kernel timers,
  direct syscalls and clients alone. Check fresh client certificates, event IDs
  versus wall timestamps, history order, three-second rollback and five-second
  [leases](../../../docs/reference/api.md) on the “daemon's monotonic clock.”
  Test a two-second [restart cap](../../../docs/reference/configuration.md)
  and “exactly one restart attempt after the hold-down” for a prefix breach.
  This is not the [BMP Loc-RIB reconnect case](../../../docs/reference/known-issues.md).
- Stop and continue, cap CPU at 0.1, leave 8 MiB above current memory, exhaust
  the soft descriptor limit or cap tasks at current use. These are not OOM
  tests. Probe `GetHealth` on the existing socket and `/metrics` over TCP.
  Neither can answer during a stop. New TCP scrapes also fail without the link,
  address or a free descriptor. A render thread can be unavailable at the task
  cap; `--cold` checks HTTP and RPC recovery without a restart.
- Fill the 8 MiB state and config tmpfs or remove directory write permission
  (not a read-only remount). Writes must fail with [“FAILED_PRECONDITION”](../../../docs/reference/configuration.md).
  Delay sync calls by 75 ms or move the MRT directory away and back. Check
  dump failure and retry. Doctor normally writes in a writable working
  directory. `--fallback` gives it a read-only working directory and a full
  state directory. The [settlement watchdog](../../../docs/how-to/settlement-watchdog.md)
  is not a disk latency target.
- Hold an RTR reply or restart the cache with a new session ID. Validation
  keeps the “last accepted VRPs and ASPAs until replacement, expiry or flush”
  (one VRP here, queried during and after the fault). The daemon must then report the
  new session and serial as accepted. Stop reading BMP or leave a [watch](../../../docs/reference/api.md)
  unread: “Slow live-stream consumers do not block the daemon.” Check resumed
  monitoring and watch release, not queue overflow. Both collector addresses
  must be numeric; the planner rejects DNS names before resolution.

Compare descriptors per history, allowing for config publication: the daemon
keeps [superseded files](../../../docs/reference/reload-matrix.md) open. A
rollback can hold one prior file past eviction. Before and after the run, fill
that history, abort a trial edit and scrape so the thread pools see the same
work. Require identical descriptor and task counts at those two points.

`begin` identifies the seed. `end` includes seconds, before and after samples
(descriptors, OS tasks, resident bytes), log bytes, doctor warnings and selected
messages. Doctor can time out and cannot fork at the task cap. The small tmpfs
already trips the disk threshold. Neither doctor nor the log identifies every
packet fault. The log bounds (1 MiB per history, fewer than 100 + 4 per second
copies of a message) and 16 MiB RSS allowance are lab checks, not service limits.
