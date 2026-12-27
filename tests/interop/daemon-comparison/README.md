# Compare client routing tables

Sources `a`, `b` and `c` send the same BGP events to each daemon. After each
quiet interval, compare what receivers `x`, `y` and `z` hold. In unicast
reflection, `c` and `y` are non-clients. `z` joins after `x` and `y`.

## Run from the repository root

On Linux with Docker and Python 3.11+, pass `--binary PATH` or build with
`cargo build --locked --release --bin rustbgpd`. Load `ubuntu:24.04`,
`python:3.12-slim` and the references in [compare.py](compare.py) first.
Use fresh directories. The internal dual-stack bridge publishes no ports.

With images and binary ready, the first run takes under two minutes on an
idle host. The other two cover a full role: 200 histories of 60 events per mode.

```sh
lab=tests/interop/daemon-comparison/compare.py
python3 "$lab" rr rr-check --daemons rust frr --strict
python3 "$lab" rr rr-tables --seed 41001 --count 200 --strict
python3 "$lab" rr rr-sessions --sessions --seed 52000 --count 200 --strict
```

To check ASPA revalidation across a cache restart, run
`python3 "$lab" rpki-rs aspa-check --daemons rust --strict --events tests/interop/daemon-comparison/aspa-boundary.json`
with the default network prefix. One provider moves between customers, but the
concatenated list of providers stays the same. The old route must disappear,
a fresh copy must fail admission, and an unrelated route must remain.

All daemons cover IPv4 and IPv6 reflection (`rr`), transparent route serving
(`rs`) and bidirectional Add-Path reflection (`add`). For `vpn`, rustbgpd and
GoBGP cover VPNv4, RTC and EVPN types 2, 3 and 5. FRR omits RTC; BIRD skips
`vpn`. Session histories cover GR, LLGR, plain and enhanced refresh (GoBGP:
plain only), reconnects, paused reads, export reloads and daemon restarts.

## Check what the clients should receive

These roles compare each receiver's table against the inputs in both modes.
Use the same commands as above, substituting the role. Add `--daemons rust`
to run without references. The speaker supplies the routes, cache records
and topology; it never reads the daemon's local RIB.

| Role | What changes |
|---|---|
| `rpki-rs` | A route server rejects invalid origins and upstream paths. The RTR cache changes VRPs and ASPAs, restarts with a new session ID, goes offline and returns. |
| `rpki-rr` | The same cache serves a reflector with one external feed and two internal sources. ASPA verification applies only to the external feed. |
| `pcb` | Each route-server client gets its best eligible path. A policy, a control community or an OTC check can rule out the global winner. |
| `orr` | Two clients rank exits by shortest path through a BGP-LS graph. A third uses ordinary reflection. Links change cost, disappear and return. |
| `mp` | BGP-LS, BGP-LS VPN, VPNv6 and IPv4 and IPv6 labeled unicast share a session. Labels belong to the path; distinct RDs identify distinct destinations. |
| `evpn` | Ethernet A-D per ES and per EVI (type 1) and Ethernet Segment (type 4) share the table with types 2, 3 and 5. Session histories pair types 1 and 4 with VPNv4 to check independent End-of-RIB markers. |

The validation roles use local revalidation in table mode and inbound Route
Refresh with `--sessions`. BIRD uses RTR v2 and FRR uses v1 (IPv4 origins
only). rustbgpd starts with v2; `--rtr-version 1` makes the cache reject
v2 so rustbgpd reconnects with v1 and receives only VRPs.
The cache advertises a 600-second expiry.
rustbgpd caps it at four seconds so a short outage exercises expiry; a
reference that keeps the longer timer should still use the old records.
The ORR role compares against the graph alone. FRR 10.7.1 has no equivalent
per-client vantage setting.

## Read a difference

Each numbered directory holds configs, logs and `tables.jsonl`. `begin` lists
inputs. Each `new` row gives daemon, receiver, family, key and two path lists:
**expected then received** for the six roles above and all `--sessions`
runs, otherwise rustbgpd then reference.
`[]` means no route. `gone` means agreement returned. Path IDs apply within one
session. The comparison preserves duplicates but ignores packing and order.
`known` maps zero-based `new` indexes to [labels and RFC sections](known.py).
A known difference that outlives its condition appears in `new` again.
`known_violations` lists indexes of missing replays already accounted for
by a known withdrawal. `--strict` fails on any unlisted difference or violation, even if it
clears later. Other runs collect evidence. `frames.gz` keeps differing or
interrupted histories. Replay with the same seed and `--only 1,2` or `--events`
plus a JSON event list. Silence can miss late updates. This is not a scale test.

Run `python3 tests/interop/daemon-comparison/check_clear_f.py OUTPUT` to
check that a returning OPEN with F clear removes the retained Ethernet A-D
route before End-of-RIB (RFC 4724 §4.2).

## Known observations
- FRR 10.7.1 withdraws IPv4 and IPv6 labeled routes at session loss
  despite GR (RFC 4724 §4.2). On VRP changes it can keep the previous
  import decision, including when a rejected route becomes eligible again
  (RFC 6811 §4).
- BIRD 3.4.1 with `secondary on` can withdraw the winner or advertise an
  alternate after refresh or export filter reload (RFC 2918 §4, RFC 4271 §9.1.3).
- BIRD 2.20.1 and 3.4.1 omit a learned route via its recipient (RFC 4271
  §5.1.3). BIRD 3 also omits the route with unknown non-transitive attribute
  242, where rustbgpd omits the attribute (RFC 4271 §5, RFC 7606 §3(c)).
- On RS sessions all four references relay NO_ADVERTISE; rustbgpd withholds
  it (RFC 1997, RFC 7947 §2.2.4).
- GoBGP 4.12.0 passes AS_SET (RFC 9774 §3). On RS sessions it leaves Partial
  clear on 241 and relays 242 (RFC 4271 §§5, 9). RTC next hops are local.
  GoBGP reflects default interest and echoes the sender's membership; rustbgpd
  originates a default and skips that echo (RFC 4684 §§3.2, 4).
- FRR 10.7.1 sends RT-tagged routes without RTC interest (RFC 4684 §§5–6),
  selects the lower next hop for competing zero-ESI type 2 routes (RFC 7432
  §15) and sends ORIGINATOR_ID 0.0.0.0 at LLGR promotion (RFC 4456 §8).
