# Compare two daemons during maintenance

Run from the repository root on Linux with Python 3.11 or newer. Use fresh
output directories under a private directory. The rollout needs a separate
0.90.4 release executable. Both builds can report the same version, so the
lab prints the binary digests and rejects identical files.

```sh
cargo build --locked --bin rustbgpd --bin rbgp
lab=tests/interop/redundant-pair
out=$(mktemp -d)
python3 -B "$lab/rollout.py" "$out/rollout" "$RELEASE_BINARY"
python3 -B "$lab/histories.py" --out "$out/histories" --seed 1000 --count 300
python3 -B "$lab/validation.py" --output "$out/validation"
python3 -B "$lab/unicast.py" --out "$out/unicast"
python3 -B "$lab/flow.py" --output "$out/flow"
```

The last three commands need Docker. Leave `10.231.141.0/24`,
`10.231.142.0/24`, `10.231.144.0/24`, `2001:db8:141::/64` and
`2001:db8:142::/64` free. The vendor labs use the
[older-neighbor adapters](../older-neighbors/) for FRR 10.7.1, BIRD 3.4.1,
GoBGP 4.12.0 and OpenBGPD 9.3. The first run may fetch or build images.

- `rollout.py` upgrades one reflector at a time. It reverses arrival order,
  changes an export policy, checks a refused apply and rolls back one side.
  A post-policy BMP capture tests the [empty member case](../../../docs/cookbook/paired-route-servers.md#inter-rs-consistency-rbgp-diff-advertised).
- `histories.py` feeds four members' updates, withdrawals, refreshes and
  reconnects to two route servers. A clean pair gets only the final inputs.
  Compare received routes, winners and client wire tables at convergence.
  Replay one history with `--seed N --count 1`.
- `validation.py` queries both route servers through a loopback HTTP looking
  glass. Two StayRTR caches start with equal counts and different records.
  Check `result.json` for the validation and export changes after they agree.
- `unicast.py` tests independent route servers and all four combinations
  of shared or distinct cluster IDs with or without an inter-reflector
  session. `flow.py` tests two controllers adding and withdrawing the same
  IPv4 and IPv6 rules, including replay after process loss.
  For OpenBGPD the controller lab counts matching announcements on the
  receiver's interface, clearing the count at controller stop or a new OPEN.
  This measures wire delivery, not the receiver's retained table.

Read zero-, one- and two-path durations as sampled control-plane observations.
A retained path may be stale. A zero-length gap in the report does not rule
out a shorter interruption between samples or establish forwarding behavior.
