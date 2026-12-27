# Compare FlowSpec controller intent with received rules

Run from the repository root on Linux with Python 3.11 or newer:

```sh
cargo build --locked --bin rustbgpd --bin rbgp
python3 -m venv .venv
. .venv/bin/activate
pip install grpcio-tools googleapis-common-protos
driver=tests/interop/flowspec-controller/run.py
python "$driver"                         # ten seeded histories
python "$driver" --seed 42 --count 1 --keep
python "$driver" --replay "$dir/steps.json"
python "$driver" --vendors
```

Use `--bin-dir` for binaries outside `target/debug`. Before the first history,
a separate daemon with no connected peers fills each injection and watch
limit and checks the status, reason, and limit metadata. Each history starts an
isolated daemon with a private API socket and two loopback BGP receivers.
The driver checks settled tables, not latency. It compares actual UPDATE
bytes, selected, local and committed listings, export dispositions, a rotating
CLI family view, session events and metrics. FlowSpec has no per-rule event
stream. Only unicast has outbound prefix limits: lowering one must leave
FlowSpec alone. A replacement larger than an ordinary UPDATE must withdraw
the prior rule from both receivers. VPN checks are outside the stable contract.
Packet-match priority (RFC 8955 and 8956) differs from API cursor order.

On failure the driver prints the seed and keeps the executed prefix, daemon
log and UPDATEs. Set `dir` to that directory and remove steps from a copy of
`steps.json` to reduce a failure. Concurrent calls can finish in either order.

`--vendors` runs a separate destination-prefix and rate history with the
same checks and live router RIB reads. Load `quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`
and [build the GoBGP 4.12.0 image](../m104-arouteserver-current-rs-differential/README.md)
or set `GOBGP_IMAGE` to its local tag. The containers use a temporary Docker
bridge. No forwarding or installation check runs.
