# Other speakers interop lab

This lab checks rustbgpd against six BGP implementations that the
[older-neighbors lab](../older-neighbors/run.py) does not cover, and repeats
ExaBGP 4.2.25. It is run by hand, not in CI. The combined results are in
[Older BGP neighbors](../../../docs/reference/older-neighbors.md).

## Run a case

Use Linux x86-64, Docker with IPv6 and Python 3.10 or newer. Build the debug
binaries first, or set `BIN_DIR` to a directory that holds `rustbgpd` and
`rbgp`. The first run pulls images by digest or builds them from release
archives with fixed checksums.

```sh
cargo build --locked --bin rustbgpd --bin rbgp
sh tests/interop/other-speakers/run.sh exa5.0.15 --role rs --direction peer --changes
sh tests/interop/other-speakers/run.sh bio0.1.10 --role rr --direction peer --ipv6-session
sh tests/interop/other-speakers/run.sh --raw
```

The first argument is `exa5.0.15`, `exa4.2.25`, `holo0.9.0`, `bio0.1.10`,
`freertr23`, `yabgp1.0.0` or `bng1.3.0`. A case prints a `step` line for each
check that passed and exits nonzero on the first failure.

| Option | Effect |
|---|---|
| `--role rs` (default), `rr`, `plain` | The peer is a route-server member, a route-reflector client or an ordinary eBGP neighbor |
| `--direction rust` (default), `peer` | Which side opens the session; YABGP always opens it itself |
| `--ipv6-session` | IPv6 transport and IPv6 unicast only |
| `--changes` | Also change the export policy, request a refresh, and disable and enable the session |
| `--password KEY`, `--gtsm` | TCP MD5, GTSM |
| `--limit N` | Set a prefix limit of N and expect Cease 6/1 |
| `--gr` | Kill the first peer and check whether its routes are kept |
| `--no-gr` | rustbgpd does not offer graceful restart |

## Results (2026-12-29)

RS is the route server, RR the route reflector and "eBGP" the `plain` role.
"Either side" means that both directions were tested.

| Release | Roles and directions | Families | Checks | Limits |
|---|---|---|---|---|
| ExaBGP 5.0.15 | RS, RR, eBGP; either side | IPv4, IPv6 | OPEN, reload, refresh, session loss, prefix limit, MD5, GTSM, GR and no-GR | VPN, EVPN and FlowSpec not rerun; 5.0.9 covers them |
| ExaBGP 4.2.25 | RS, RR, eBGP; either side | IPv4, IPv6 | Basic role and direction cases | Same as in the older-neighbors lab |
| Holo 0.9.0 | RS, RR, eBGP; either side; RR over IPv6 | IPv4, IPv6 | OPEN, RR and eBGP tables, RR reload/refresh/session loss, prefix limit, MD5, GTSM, loss without GR | RS routes compared on the wire, because Holo rejects a first AS other than the neighbor's; no Add-Path, GR, extended messages or enhanced refresh |
| bio-rd 0.1.10 | RS, RR, eBGP; either side; RR over IPv6 | IPv4, IPv6 | OPEN, ExaBGP-fed source, reload, refresh-out, RS session loss, prefix limit, MD5, loss without GR | No refresh or GR; IPv6 compared on the wire |
| freeRtr 23.10.11 | RS, RR, eBGP; either side; RR over IPv6 | IPv4, IPv6 | OPEN, reload, refresh, session loss, prefix limit, MD5, GTSM | No extended messages, GR, role or enhanced refresh |
| YABGP 1.0.0 | RS, RR, eBGP; YABGP opens; RR over IPv6 | IPv4, IPv6 | OPEN, REST injection, communities, large communities, reload as eBGP neighbor, refresh, prefix limit | Add-Path not exercised; IPv6 compared on the wire; MD5 and GTSM not configured |
| BNG Blaster 1.3.0 | RS, RR, eBGP; either side; RR over IPv6 | IPv4, IPv6 | OPEN, raw-update generator with communities, extended/large communities and unknown transitive attribute, reload as eBGP neighbor, refresh-out, prefix limit, MD5 | One client per case, two over IPv6; no refresh, Add-Path, extended messages, GR or GTSM |

OpenBGPD portable 9.3 and GoBGP v4.12.0 were the latest releases when
checked and were not rerun. A VyOS 2026.11 container booted with FRR 10.7.1;
its BGP was not tested separately. TCP-AO was not tested.

## Raw peer checks

`run.sh --raw` connects a scripted peer that sends repeated and unknown OPEN
capabilities, many and unusual attributes, malformed and duplicate attributes,
End-of-RIB markers and an unsupported address family. It prints what a second
peer received and what rustbgpd logged; it does not judge the output. Compare it
with the [recorded results](../../../docs/reference/older-neighbors.md#unusual-messages-from-a-test-peer).
