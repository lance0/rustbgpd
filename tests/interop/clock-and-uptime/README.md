# Clock changes and long uptime

Run on Linux with Docker, a C compiler, OpenSSL and Python 3.11 or later.
The host must reach its Docker bridges. Each case uses a private internal
network, an ephemeral config and the local debug binaries. Nothing changes
the host clock or publishes a port. Run from the repository root:

```sh
cargo build --locked -p rustbgpd -p rustbgpctl --bins
python3 -m venv .venv
. .venv/bin/activate
python -m pip install grpcio-tools
bindings=$(mktemp -d)
python -m grpc_tools.protoc -Iproto --python_out="$bindings" --grpc_python_out="$bindings" proto/rustbgpd.proto
export PYTHONPATH="$bindings"
python -B tests/interop/clock-and-uptime/lab.py
```

The default run compares zero with both directions of one hour, one day
and ten Julian years. Only the daemon loads the clock shim. Each case
checks a live route, keepalive and hold timers, GR and LLGR retention,
reconnect backoff, max-prefix restart, planned restart, commit-confirm,
lease and RTR expiry, MRT retention, warm checkpoint publication, event
order, logs, metrics, CLI output and credential rotation. The cache sends
one VRP, then disconnects. The five-second local expiry cap avoids a
600-second wait. A fresh client certificate outside its validity interval
must fail authentication. The same credentials must work after correction.
Expect TLS alert diagnostics for those cases.

The default also advances the daemon's monotonic reads by 5, 100 and
1,000 seconds in separate containers. This models overdue deadlines, not
kernel suspend or a jump in kernel timers. To stop the entire daemon for
those intervals instead, add `--pause` (about 17 minutes in parallel).
The peer stays silent. The lab checks lease expiration, the wire response
and session recovery, without assuming an order among simultaneous timers.
See [clock changes and pauses](../../../docs/reference/operations.md#clock-changes-and-pauses).
