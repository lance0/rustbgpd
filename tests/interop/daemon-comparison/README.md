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

All daemons cover IPv4 and IPv6 reflection (`rr`), transparent route serving
(`rs`) and bidirectional Add-Path reflection (`add`). For `vpn`, rustbgpd and
GoBGP cover VPNv4, RTC and EVPN types 2, 3 and 5. FRR omits RTC; BIRD skips
`vpn`. Session histories cover GR, LLGR, plain and enhanced refresh (GoBGP:
plain only), reconnects, paused reads, export reloads and daemon restarts.

## Read a difference

Each numbered directory holds configs, logs and `tables.jsonl`. `begin` lists
inputs. Each `new` row gives daemon, receiver, family, key and two path lists:
rustbgpd then reference, or **expected then received** with `--sessions`.
`[]` means no route. `gone` means agreement returned. Path IDs apply within one
session. The comparison preserves duplicates but ignores packing and order.
`known` maps zero-based `new` indexes to [labels and RFC sections](known.py).
A known difference that outlives its condition appears in `new` again.
`--strict` fails on any unlisted difference or `violations` entry, even if it
clears later. Other runs collect evidence. `frames.gz` keeps differing or
interrupted histories. Replay with the same seed and `--only 1,2` or `--events`
plus a JSON event list. Silence can miss late updates. This is not a scale test.

## Known observations

- rustbgpd 0.90.4 keeps unreplayed paths after a returning OPEN clears F,
  until family EOR or expiry (RFC 4724 §4.2, RFC 9494 §4.2).
- BIRD 2.19.3 and 3.3.3 omit a learned route via its recipient (RFC 4271
  §5.1.3). BIRD 3 also omits the route with unknown non-transitive attribute
  242, where rustbgpd omits the attribute (RFC 4271 §5, RFC 7606 §3(c)).
- On RS sessions all four references relay NO_ADVERTISE; rustbgpd withholds
  it (RFC 1997, RFC 7947 §2.2.4).
- GoBGP 4.11.0 retains a client path at `y` when a non-client wins (RFC 4456
  §6) and a prior Add-Path export after a denied replacement (RFC 4271 §9.2,
  RFC 7911 §5). It passes AS_SET (RFC 9774 §3), leaves Partial clear on 241
  and relays 242 on RS sessions (RFC 4271 §§5, 9). RTC next hops are local.
  GoBGP reflects default interest and echoes the sender's membership; rustbgpd
  originates a default and skips that echo (RFC 4684 §§3.2, 4).
- FRR 10.7.1 sends RT-tagged routes without RTC interest (RFC 4684 §§5–6),
  selects the lower next hop for competing zero-ESI type 2 routes (RFC 7432
  §15) and sends ORIGINATOR_ID 0.0.0.0 at LLGR promotion (RFC 4456 §8).
