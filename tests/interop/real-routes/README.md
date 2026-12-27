# Replay a public routing table and its updates

Compare what iBGP receivers learn from rustbgpd, BIRD 2, FRR and GoBGP
using the same routes from RouteViews SFMIX or RIPE RIS RRC23. The window
starts at 16:00 UTC on October 4, 2021, before the Facebook outage, and
ends at 19:00 UTC. [SHA256SUMS](SHA256SUMS) pins the two tables and 48
update files. Keep the downloads and output outside the checkout.

## Run

Use Linux, Python 3.11+, Docker, a built daemon and the images in
[daemon-comparison](../daemon-comparison/README.md). Run one lab at a time.
The internal bridge needs `10.213.44.0/24` and `fd42:213:44::/64` free.
It publishes no ports. Use a fresh output directory for each run.

```sh
lab=tests/interop/real-routes/run.py
python3 "$lab" ../route-data ../route-smoke
python3 "$lab" ../route-data ../sfmix --full
python3 "$lab" ../route-data ../rrc23 --collector gz --full
```

The default checks the first 2,000 RouteViews RIB records and 500 records
from the first update file. Pass `--binary PATH` to override
`target/release/rustbgpd`. The first run downloads the inputs over HTTPS.
Full runs need several GB of disk and memory for the receiver tables.

## Interpret the output

Each peer gets a passive eBGP neighbor on the daemon. The speaker replaces
next hops with directly connected lab addresses. For table rows it takes the
prefix from the outer record, even when a collector repeats a whole UPDATE's
NLRI in MP_REACH. It keeps the other attribute bytes. Seven RRC23 rows use
the opposite address family from their transport. They get separate channels
with their original ASNs. The replay sends UPDATEs in archive order, without
recreating collector connection events or the time between packets.

The first pass permits all routes. The second permits IPv4 /8 through /24
and IPv6 /16 through /48. Protocol checks apply in both passes. AS63055
feeds use the local route-server-client role on rustbgpd, BIRD and FRR:
the first AS can be a member and a missing OTC becomes AS63055 (attribute
35). The pinned GoBGP configuration has no equivalent role.

After the table and each five-minute window, each source sends a marker
prefix tagged with the checkpoint number. The speaker waits for both
receivers to see every marker and then for silence (`--quiet` seconds).
It excludes the markers from the comparison. A late export can still
cross this boundary. `counts` records
checkpoint, cumulative input UPDATEs and receiver UPDATEs. `received` stores
the frames for [differences.py](differences.py). Recompare a four-daemon run
with `python3 tests/interop/real-routes/differences.py OUTPUT`.

Each line compares rustbgpd with one reference. The two totals count
(receiver, prefix) keys. Each difference counts once per key at that cut:
`best` for ordinary export, `all` for Add-Path. The comparison ignores
packing, path ID assignment, attribute order, community order and length
encoding. It retains duplicate paths, Partial flags and opaque payloads.
`different next hop` means that nothing else differs. Every peer has its own
next hop, so code 3 or 14 in an attribute list usually means that the daemons
selected paths from different peers.
A difference is an observation, not a failed assertion. Check policy and
selection before drawing conclusions. An Add-Path receiver sees eligible
exports, not private rejected routes or paths withheld from all receivers.

These are collector snapshots, not advertised-route captures. Do not label
them `adj-rib-out-capture` for [ribdiff](../../../docs/how-to/ribdiff.md).
Both archives include NLRI after the next hop in IPv6 RIB entries. The
snapshot reader refuses that form; the lab extracts the outer prefix for
replay without changing the snapshot reader's acceptance rules.
