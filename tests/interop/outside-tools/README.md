# Compare operator views during routing changes

The [speakers](../daemon-comparison/README.md) send dual-stack routes to a route server and a reflector. One member connects over IPv4, one over IPv6. After each change, compare all rows in each projection below with the sent paths, policy and lowest-MED winner. The receiver supplies an independent advertised table.

## Run from the repository root

Use Linux, Python 3.11+, Docker and loopback IPv6. Put these binaries on `PATH`:

- `rustbgpd`, `rbgp` and `birdwatcher-adapter` from `cargo build --locked --profile ci --bin rustbgpd --bin rbgp --bin birdwatcher-adapter` (`target/ci`).
- `alice-lg` 6.2.0 from [the compatibility build](../../compat/ixp-manager-birdseye/Dockerfile.alice), revision `e9fa175d00eb192cb09fe1b460bb53a54398fc34`, `ALICE_VERSION=6.2.0`.
- [gnmic 0.50.0](https://github.com/openconfig/gnmic/releases/tag/v0.50.0), `bgpdump` 1.6.2 and [bgpkit-parser 0.26.0](https://github.com/bgpkit/bgpkit-parser/releases/tag/v0.26.0). Install `mrtparse==2.2.0` in the Python environment. Docker pulls the two digests in [bmp.py](bmp.py) on first use. Each run creates an internal bridge without published ports.

```sh
lab=tests/interop/outside-tools/run.py
python3 "$lab"                             # one history per role
python3 "$lab" --reverse                   # reject a missing row, changed MED or wrong session state
python3 "$lab" --role rs --large --slow    # 1,100 extra routes, lookup cache and periodic stats
python3 "$lab" --add-path --seed 1000 --count 150
```

`--count` applies per role. Replay one printed seed with `--role rs` or `--role rr` and `--seed N`. The reflector always receives Add-Path. Use `--readers glass bmp mrt gnmi` to select a subset; the CLI and receiver always run. The default skips the minute-scale refreshes. No check requires a particular order of transient notifications.

| View | Compared fields and limits |
|---|---|
| CLI and receiver | Neighbor set and establishment; pre-policy, received, rejected, selected and advertised prefixes, path IDs where present, MED and rejection details. The receiver checks GSHUT and supplies origin, AS path, next hop, MED and local preference for `rbgp diff advertised`. |
| Looking glass | Peer identity, state, counts, accepted, filtered, exported and suppressed networks, primary count, reasons and exact lookups. The adapter exposes numeric MED on retained routes. Alice-LG shows one received row per network and reads numeric MED as zero. Check every page, including the empty page beyond the end. `--large --slow` also checks cached prefix searches. |
| BMP | Peer transitions, direction, policy flag, prefix, path ID and MED. Both collectors see pre-policy input and post-policy output. GoBMP and a late, reconnecting decoder see Loc-RIB. Post-policy input is a gauge, not a route feed. `--large --slow` checks totals and per-family gauges, including omissions with `--add-path`. |
| MRT | Gzip rotation, peer index, unicast prefix, path ID, MED, peer and timestamps. `--large` overlaps a dump request with a replacement. The **speaker**, not the daemon, wraps UPDATEs in BGP4MP_ET. Compare microseconds, peer, announcement and withdrawal keys in all three readers. |
| gNMI | Get global AS and router ID, neighbor addresses, ASNs, enablement and session state. Check ON_CHANGE (including reconnect and deletion) and unsuppressed SAMPLE against Get and CLI. Message counters are range checks, not exact packet totals. |

After the reflector histories, check VPN and labeled IPv4/IPv6, EVPN types 1–5 and BGP-LS with and without a VPN RD in CLI JSON before and after withdrawal. The archive readers do not return EVPN routes at these pins. Compare the generic entries directly with the speaker NLRI and attributes. The unicast comparisons do not establish equivalent family support in every reader.
