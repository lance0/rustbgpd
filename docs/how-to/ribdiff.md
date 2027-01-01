# Compare advertised routes

> **Document class: CURRENT.**

Compare advertised routes from route servers or route reflectors.

Compares what rustbgpd is advertising to each peer (the live Adj-RIB-Out,
read over gRPC) against a snapshot of what an incumbent route server
advertises to the same peers, and reports semantic divergence. Built for
the route-server shadow trial: run both stacks against the same members,
export the incumbent's advertised view, and prove the views match before
cutover ([cookbook/route-server-migration.md](../cookbook/route-server-migration.md)).

`diff advertised` needs read access to `ListNeighbors`, `GetGlobal` and
`ListAdvertisedRoutes`. It uses the local ASN from `GetGlobal` to decide
how to compare `LOCAL_PREF`. `diff snapshots` compares two
offline captures without connecting to a daemon. Both are fail-closed: **equality is never asserted
from incomplete, truncated, over-limit, or malformed input.**

```console
$ rbgp diff advertised --neighbor 192.0.2.1 --against incumbent.ndjson
$ echo $?
0
```

## Compare two wire captures

Use `rbgp diff snapshots INCUMBENT RUSTBGPD` when both sides must include
encode-time attributes, especially reflection's ORIGINATOR_ID, CLUSTER_LIST,
and unchanged NEXT_HOP. For VPN or EVPN, use the
[client session](#compare-vpn-and-evpn-reflection) instead. For unicast, use
`diff snapshot from-bmp` with **post-policy Adj-RIB-Out** captures toward the
same observer address and ASN. Capture the same settled routing scenario on
both daemons and stamp the same capture-round generation:

```bash
rbgp diff snapshot from-bmp incumbent.bmp --neighbor 192.0.2.30 \
    --generation 7 > incumbent.ndjson
rbgp diff snapshot from-bmp rustbgpd.bmp --neighbor 192.0.2.30 \
    --generation 7 > rustbgpd.ndjson
rbgp diff snapshots incumbent.ndjson rustbgpd.ndjson --json
```

Only compare after **both conversions exit 0**. Missing End-of-RIB refuses
conversion; a missing or mismatched counted trailer refuses comparison.
The union of peers in the two files is compared, so a peer present on only
one side reports one-sided routes. Conflicting ASNs for the same address,
including conflicts across files, refuse comparison. Different header
generations yield `incomparable` (exit 2). Generation and source labels are
producer attestations; equal labels do not establish synchronized capture,
provenance, or freshness. A valid empty snapshot contains no peer inventory;
use the producer's `--neighbor` to require the intended observer's presence.

All attributes are compared using the existing `rbgp-ribdiff/1` rules.
Reflection attributes appear as `unknown` deltas: type code **9** is
ORIGINATOR_ID, **10** is CLUSTER_LIST. Reports show their flags and complete
value bytes; order within CLUSTER_LIST is significant. NEXT_HOP is compared
as its IP address. A new cluster ID, originator or next-hop policy may
explain a difference. Check it against the design before cutover.
`diff snapshots` never ignores those differences.
The report omits the live gRPC source notes because neither input uses gRPC.

For an eBGP route sent to an iBGP reflector client, GoBGP 4.12.0 and
OpenBGPD 9.3 can add `ORIGINATOR_ID` and `CLUSTER_LIST` where FRR 10.7.1
and rustbgpd send neither; check the source session before changing the
cluster ID.
The snapshot schema's flat AS_PATH representation remains a limitation;
this command does not recover AS_SET structure lost by a producer.

Use `--family vpnv4`, `--family vpnv6` or `--family evpn` to require
coverage of that family in both captures, even for empty tables.
Other options are `--max-routes` (4,000,000 per input), `--max-input-bytes`
(1 GiB per input), `--detail` (20 human difference rows), and `--json`.
Both route sets are held in memory within those bounds; lower the limits for
smaller capture hosts. The [RR comparison prerequisites](../cookbook/route-server-migration.md#route-reflector-snapshot-comparison)
explain cluster-ID alignment and complete capture boundaries. Comparisons against
[vJunos-router 25.4R1.12](../artifacts/interop/rr-vjunos-bmp-20261205T210759Z/README.md)
and [cJunos Evolved 25.2R1.8-EVO](../artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md)
are recorded, each scoped to its route set. The pinned FRR 10.7.1 and GoBGP 4.12.0
exporters lack the required Adj-RIB-Out BMP view.

## Compare VPN and EVPN reflection

For FRR, GoBGP or rustbgpd, compare what each reflector sends to the same
client. Do not reset a working client for this. Add a temporary iBGP
client to both reflectors, with the export policy of the clients you will
move, and let it announce nothing. The two reflectors need the same
sources and cluster ID.

1. Enable graceful restart between the temporary client and each
   reflector. The comparison needs End-of-RIB for every family. GoBGP
   sends it only with graceful restart enabled for the neighbor and for
   each family.
2. Start one capture per reflector, then start the client's sessions. The
   capture can run on the client or on the reflector. It must include both
   OPENs:

   ```bash
   tcpdump -i eth0 -s 0 -w old.pcap 'host 192.0.2.10 and tcp port 179'
   ```

3. Wait until the routes settle, then stop both captures.
4. Save this as `compare.sh`. Set `client` to the client's address, keep
   the families you use, and run it with `bash compare.sh` next to
   `old.pcap` and `new.pcap`:

   ```bash
   set -euo pipefail
   client=192.0.2.30
   for side in old new; do
       tshark -r "$side.pcap" -Y 'tcp.len > 0' -T fields \
           -e tcp.stream -e ip.src -e ip.dst -e tcp.seq -e tcp.payload |
           sort -t $'\t' -k 4,4n > "$side.tsv"
   done
   status=0
   for family in vpnv4 vpnv6 evpn; do
       for side in old new; do
           rbgp diff snapshot from-bgp "$side.tsv" --neighbor "$client" \
               --family "$family" --generation 7 > "$side.$family.ndjson"
       done
       rbgp diff snapshots "old.$family.ndjson" "new.$family.ndjson" \
           --family "$family" || {
               status=$?
               if (( status != 1 )); then exit "$status"; fi
           }
   done
   exit "$status"
   ```

Exit 0 means that every family matched. Exit 1 lists differences. Exit 2
refuses the comparison. Each report names the reflector and the number of
routes on both sides. Check that they are the two reflectors and the
table size you expect: two empty tables also match.

For a session over IPv6, use `ipv6.src` and `ipv6.dst`. If the capture
holds more than one connection, for example after a connection collision,
add `&& tcp.stream == N` to the filter. The sort puts reordered segments
in place and identical retransmissions are accepted. Capture again after
a gap, a NOTIFICATION or a route refresh.

VPN routes match on RD and prefix, EVPN types 1–5 on the EVPN route key.
A `labels` change means a new VPN label stack or different raw 24-bit
EVPN label or VNI fields. Route targets are under `extended_communities`.
The reflection rules above apply. Attributes without a name of their own,
such as PMSI tunnel (22), AIGP (26) and Prefix-SID (40), appear under
`unknown` with their type code. rustbgpd does not pass on AIGP, so an
old reflector that does shows a difference. A community attribute whose
Partial flag differs appears there too, with type code 8, 16 or 32 and an
empty value.

FRR's advertised-routes view can list a path learned from the client even
when it sends only a competing best path. Only sent UPDATEs count. If the
reflector sends a route back with the client's own ORIGINATOR_ID, the
report says so. The client should discard that route, but it still counts
as a difference.

The converter refuses EVPN Add-Path, AS_SET, dual next hops, malformed
UPDATEs and input over 1 GiB. For EVPN comparisons it accepts only types
1–5. A VPN comparison ignores decoded EVPN routes, including type 6, but
an unrecognized EVPN route type stops conversion even when comparing VPN
routes from the same session. The converter cannot see UPDATEs
sent after the capture ends. The live command, vendor JSON helpers and
labeled unicast cannot supply this comparison. A table of one million
VPNv4 routes took about 400 MB to convert and 3.3 GB to compare.

`from-bgp` writes `rbgp-ribsnap/3`: a `capture` in the header names
`peer`, `peer_asn`, `family` and `eor: true`. Each route carries one
`nlri` as hex digits instead of `prefix`, without a path ID in those
bytes. The remaining fields and counted trailer follow version 2. Both
files must cover the same client, ASN and family. `--family` also rejects
two unicast files, which carry no evidence of that family.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Both inputs complete, no semantic differences |
| 1 | Both inputs complete, differences found (listed in the report) |
| 2 | Incomplete / malformed / stale / mixed-generation / unsupported / over-limit input, or an operational error — equality refused |
| 64 | Parser or usage error, including an invalid `--family` for `diff snapshots` or `from-bgp`, or an invalid `--neighbor` for `from-bgp`. `diff advertised`, `from-mrt` and `from-bmp` check neighbor addresses after parsing and exit `2` for invalid addresses. |

## Live comparison flags

| Flag | Default | Meaning |
|------|---------|---------|
| `--neighbor <IP>` | peers with route records in the snapshot | Peer to compare; repeat for every [intended member](../cookbook/paired-route-servers.md#inter-rs-consistency-rbgp-diff-advertised) to include peers with empty exports |
| `--against <PATH>` | required | Incumbent `rbgp-ribsnap/2` NDJSON snapshot |
| `--family <F>` | ipv4\_unicast + ipv6\_unicast | Family filter; repeatable |
| `--ignore-attribute <A>` | none | Exclude an attribute from comparison on both sides; repeatable (`origin`, `as_path`, `next_hop`, `med`, `local_pref`, `communities`, `extended_communities`, `large_communities`, `unknown`) |
| `--max-routes <N>` | 4,000,000 | Maximum retained routes per side; exceeding refuses the comparison |
| `--max-input-bytes <N>` | 1 GiB | Maximum snapshot bytes read; exceeding refuses the comparison |
| `--detail <N>` | 20 | Maximum difference rows in human output (`--json` is always complete) |
| `--deadline <SECS>` | 120 | Aggregate live-query budget after local snapshot parsing, shared by neighbor discovery, the local ASN lookup and every advertised-route page; expiry refuses the comparison |
| `--json` | off | Full machine-readable report (`rbgp-ribdiff/1` schema) |

When exactly one family is selected, the live request sends that concrete
`AddressFamily` so the daemon can narrow its walk. The default and an explicit
two-family selection send `ADDRESS_FAMILY_UNSPECIFIED`; the client still
validates every returned route against the requested family set.

Ignored-attribute choices and the live-source normalization notes are
emitted in both the human and JSON reports, so a report is always
self-describing about what it did not compare.

## What is compared

Routes are compared as a **multiset of semantic paths per (peer, family,
NLRI)**. RFC 7911 path identifiers are locally assigned and never
compared (they are retained for diagnostics). Communities are compared
order-insensitively; duplicate identical paths are a multiplicity
difference, not equality. Divergence classes: `incumbent_only`,
`rustbgpd_only`, `attribute_changed`, `multiplicity_changed`.
MED uses the presence-aware `med_attr` field: absent and explicit zero are
distinct; the deprecated bare integer is never a presence fallback.

Live-source limitations (also printed in every `diff advertised` report):

- **AS_PATH**: compared as a single flattened `AS_SEQUENCE` on both sides
  (the proto exposes a flat ASN list); `AS_SET` structure is not compared.
- **Unknown attributes**: path attributes outside the typed set are not
  visible over gRPC and are not compared. The same applies to the Partial
  flag of a community attribute.
- **LOCAL_PREF**: the advertised view holds the stored value, for example one
  set by import policy, but no UPDATE to an eBGP neighbor carries it. It is
  left out on both sides for eBGP neighbors. Every UPDATE to an iBGP neighbor
  carries it, so there an absent value counts as 100 on both sides and other
  differences are reported.
- **Encode-time attributes**: the transport finalizes each UPDATE after the
  advertised view is computed. The eBGP local-ASN prepend and
  remove-private-as (both skipped for route-server clients), the eBGP
  next-hop rewrite to the local address (the default for peers that are
  not route-server clients, or an export `set next-hop self`), and the
  `GRACEFUL_SHUTDOWN` community added by
  `rbgp gshut` are attached on the wire only. A BMP `rib_out_post` capture
  carries them; the live side does not. An export `set next-hop <ip>` is
  applied to the stored route and is visible. For ordinary eBGP, the live
  view can show a learned MED and non-transitive extended communities that
  the encoder removes. It sends a MED set by export policy and keeps those
  communities if `send_non_transitive_extended_communities = true`.
- **Update groups**: a peer sharing an update group has no stored per-peer
  Adj-RIB-Out. Its live view is synthesized from the group table minus its
  own-sourced routes, exact-export rejections, and outbound prefix-limit
  exclusions.
- **Aggregation**: `AGGREGATOR` and `ATOMIC_AGGREGATE` are exposed over gRPC
  but `rbgp-ribsnap/2` has no field for them, so the live side drops them.
  A from-bmp snapshot keeps them in `unknown_attrs`, which diverges unless
  `--ignore-attribute unknown` is passed.
- **Generation**: `ListRoutesResponse.page_version` exposes an opaque
  process-local `{epoch, generation}` consistency fence, not a numeric RIB
  snapshot generation. The adapter pins the complete pair across every live
  page and peer walk and refuses a change. It never compares or substitutes
  `page_version.generation` with the producer-local `rbgp-ribsnap/2` header
  generation. The header value remains the report's live-side generation only
  to preserve the `rbgp-ribdiff/1` report schema; it does not validate the live
  capture. Every page must carry `page_version`; a missing value refuses the
  comparison with daemon-upgrade guidance. Opaque continuation tokens still
  bind the RPC scope and canonical filters and abort on a mid-walk mutation,
  while per-page `total_count` checks remain defense in depth.

## Fail-closed behaviors

- Snapshot completeness is explicit: a missing completion trailer means
  the file may be truncated — **EOF alone is never completeness** (exit 2).
- The trailer's `routes` count must equal the number of route records in
  the file (exit 2 on mismatch).
- Unknown fields in snapshot records are malformed (a misspelled
  attribute must not silently compare as absent), as are blank lines,
  records after the trailer, and conflicting ASNs for one peer (exit 2).
- Live pagination refuses repeated or non-advancing page tokens (the same
  page twice), a missing or changed `page_version`,
  `total_count` drift between pages, and a fetched count that differs from the
  server's `total_count` (exit 2). A daemon that omits the version is too old
  for a consistency-fenced diff; upgrade rustbgpd to v0.63.0 or newer.
- Exceeding either limit stops the comparison (exit 2). `--max-routes`
  counts all rows returned across all requested peers, including rows from
  a family the daemon should have filtered. `--max-input-bytes` bounds the
  bytes read from each snapshot. In a live comparison it also limits the
  estimated size of retained routes on each side per peer, not the total
  bytes transferred over gRPC.
- `--deadline` starts only after the bounded local snapshot parse completes.
  One absolute cutoff then covers `ListNeighbors`, `GetGlobal` and every
  `ListAdvertisedRoutes` page across all requested peers; time spent in an
  earlier RPC or page reduces what remains for every later one. Expiry, zero
  budget, or a value outside the monotonic clock's range exits 2 without
  rendering a partial equality verdict.
- An LLGR-stale route to an iBGP neighbor makes that neighbor `incomparable`
  (exit 2), unless both `local_pref` and `communities` are ignored. If the
  neighbor did not negotiate LLGR, rustbgpd sends the route with `LOCAL_PREF` 0
  and `NO_EXPORT`, and the API does not report that capability. Retry when the
  source of the route has recovered, or compare two BMP captures.
- The aggregate equal verdict is refused when **any** requested peer or
  family is unavailable: a peer missing from the daemon, a snapshot/daemon
  ASN mismatch, or an explicitly requested family the peer does not
  negotiate all make the comparison `incomparable` (exit 2). With `--family`,
  a down session or a daemon that does not report negotiated families also
  gives exit 2. Configuring a family does not prove it negotiated.
  Without `--family`, two empty tables count as equal only if the daemon
  reports at least one negotiated unicast family for that peer.

The client reads the snapshot before fetching live routes. It builds one
peer's live route set at a time and releases that peer's input after the
comparison. It retains the remaining snapshot and **all differences** until
it prints the report. `--detail` limits only the human output. JSON also
needs space to build and format the complete report. For a large comparison,
select fewer peers and lower `--max-routes`; the input limits are not memory
limits.

## Snapshot format: `rbgp-ribsnap/2`

One JSON object per line (NDJSON). Three record kinds:

`rbgp-ribsnap/2` differs from `rbgp-ribsnap/1` only in extended communities:
version 2 accepts the string form and the adapters write it. A snapshot with an
`rbgp-ribsnap/1` header is still accepted, with extended communities as
integers only.

**Header** — must be the first line:

```json
{"record":"header","schema":"rbgp-ribsnap/2","source":"bird-rs1","generation":1}
```

- `source`: free-form provenance label, echoed in reports.
- `generation`: capture round. Snapshots you intend to compare against
  the same live capture session share one generation value; any u64 works.

**Route** — one per advertised path (repeat the line for Add-Path
duplicates; multiplicity is compared):

```json
{"record":"route","peer":"192.0.2.1","peer_asn":64501,"prefix":"203.0.113.0/24","origin":0,"as_path":[64500,65010],"next_hop":"192.0.2.254","local_pref":100,"communities":["64500:100",3356622],"extended_communities":["RT:64500:7","0x030c000000000008"],"large_communities":["64500:1:100"],"med":5,"path_id":2}
```

- `peer` / `peer_asn`: the member the route is advertised **to** (must
  match the daemon's configured neighbor and ASN for a live comparison).
  A neighbor configured with `remote_asn = "external"` or `"internal"` is
  compared against the AS its session negotiated, and is incomparable while
  that session is down. For an interface-only neighbor, put the learned
  link-local address without a zone (`fe80::2`) in the snapshot. Until the
  session learns that address, the result is incomparable. A unique live
  match supplies the interface automatically.
  When more than one peer uses the same address, select one interface with
  `--neighbor fe80::2%swp1`. A bare address or an omitted selector gives
  exit 2 and lists the matching peers. Compare each interface separately.
- `prefix`: `addr/len`; the family is inferred from the address.
- `origin`: 0 = IGP, 1 = EGP, 2 = INCOMPLETE. Omit when absent.
- `as_path`: flat ASN list (compared as one `AS_SEQUENCE`). Omit or `[]`
  for an empty path.
- `med`, `local_pref`: omit an absent attribute. Offline comparisons
  distinguish absence from zero. Live comparisons ignore eBGP `local_pref`
  and treat an absent iBGP `local_pref` as 100.
- `communities`: `"ASN:value"` strings (well-known aliases like
  `NO_EXPORT` accepted) or raw u32 values.
- `extended_communities`: strings in the
  [extended-community form](../../crates/cli/README.md#extended-communities-in-json)
  that every `rbgp` JSON output uses (`RT:64500:7`, `OV_VALID`, or `0x` and
  16 hex digits for other values), or the raw 8-octet value as an unsigned
  integer (big-endian wire order). The adapters write strings, because many
  values exceed what common JSON decoders hold exactly.
- `large_communities`: `"global:data1:data2"` strings.
- `unknown_attrs`: optional; attributes outside the typed set, preserved
  as `{"type_code":N,"flags":N,"value":"<hex>"}` wire triples (the
  from-bmp adapter emits them; e.g. ORIGINATOR_ID or OTC). Type 8, 16 or 32
  with an empty `value` means that the Partial flag was set on the communities,
  extended communities or large communities listed above. `diff snapshots`
  compares it; `diff advertised` does not. Other entries are compared
  byte-exact by the engine — but the live gRPC side cannot see unknown
  attributes, so a snapshot carrying them diverges against a live
  comparison unless `--ignore-attribute unknown` is passed (an explicit
  operator decision, never a silent drop). `AGGREGATOR` and
  `ATOMIC_AGGREGATE` land here too: the from-bmp adapter preserves them as
  wire triples, while the live conversion drops them because the schema
  has no typed field for them.
- `path_id`: optional; diagnostics only, never compared.

Unknown fields are rejected (typo protection). All fields except
`record`, `peer`, `peer_asn`, and `prefix` are optional.

**Trailer** — must be the last line; declares the route-record count:

```json
{"record":"trailer","routes":42}
```

### Producing a snapshot

Bundled adapters cover MRT `TABLE_DUMP_V2` dumps and the three common
incumbent stacks — see [Snapshot adapters](#snapshot-adapters) below.
Beyond those, any process that can list the incumbent's per-member
advertised routes can produce the format. Python sketch (adapt
`export_routes()` to your incumbent — `birdc show route export`,
`vtysh -c "show ip bgp neighbor X advertised-routes json"`, an API,
etc.):

```python
import json, sys

def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")

emit({"record": "header", "schema": "rbgp-ribsnap/2",
      "source": "incumbent-rs1", "generation": 1})
count = 0
for member, routes in export_routes():          # your incumbent's export
    for r in routes:
        rec = {"record": "route", "peer": member.ip, "peer_asn": member.asn,
               "prefix": r.prefix, "origin": r.origin, "as_path": r.as_path,
               "next_hop": r.next_hop, "communities": r.communities}
        if r.med is not None:
            rec["med"] = r.med                   # preserve explicit zero
        if r.local_pref is not None:
            rec["local_pref"] = r.local_pref
        emit(rec)
        count += 1
emit({"record": "trailer", "routes": count})
```

Or with `jq`, from a JSON export shaped like
`[{"peer":..., "peer_asn":..., "routes":[...]}, ...]`:

```bash
{
  jq -nc '{record:"header",schema:"rbgp-ribsnap/2",source:"incumbent-rs1",generation:1}'
  jq -c '.[] as $m | $m.routes[] | {record:"route",peer:$m.peer,peer_asn:$m.peer_asn}
         + (with_entries(select(.value != null)))' export.json
  jq -nc --argjson n "$(jq '[.[].routes | length] | add' export.json)" \
     '{record:"trailer",routes:$n}'
} > incumbent.ndjson
```

### From another rustbgpd

`rbgp --json rib advertised <peer>` (without `--limit`, which nests the
bounded form under `routes`) prints a JSON array of route objects whose
field names are close to the snapshot's. The operator supplies `peer` and
`peer_asn`; `origin` is a string; `med` is already the presence-aware
value (`null` when the attribute is absent). Two fields must not be passed
through: `local_pref` is the effective, defaulted value (100 on an eBGP
export that carries no attribute), and copying it fabricates attribute
presence — only `local_pref_attr`, present just when the attribute exists,
may become the snapshot's `local_pref`; `peer_address` is the route's
source peer, not the member it is advertised to.

```bash
PEER=192.0.2.1; PEER_ASN=64501
rbgp --json rib advertised "$PEER" > advertised.json
{
  jq -nc '{record:"header",schema:"rbgp-ribsnap/2",source:"rustbgpd-rs1",generation:1}'
  jq -c --arg peer "$PEER" --argjson peer_asn "$PEER_ASN" '
    .[] | {record:"route", peer:$peer, peer_asn:$peer_asn,
           prefix, next_hop, as_path, med, communities, extended_communities,
           large_communities, path_id,
           origin: {igp:0, egp:1, incomplete:2}[.origin],
           local_pref: .local_pref_attr}   # never .local_pref: that is the effective default
    | with_entries(select(.value != null))' advertised.json
  jq -nc --argjson n "$(jq length advertised.json)" '{record:"trailer",routes:$n}'
} > rustbgpd.ndjson
```

Community strings come out as `ASN:value` or a well-known alias
(`NO_EXPORT`, `GRACEFUL_SHUTDOWN`, ...), both accepted by the snapshot
parser, and extended communities are already in the snapshot's string form. This source has the same
blind spots as the live side above — no unknown attributes, no
encode-time attributes, no aggregation attributes — so it is a snapshot of
what the daemon's RIB would advertise, not of what reached the wire. For a
wire-true record of a rustbgpd export, capture its own BMP `rib_out_post`
feed and convert it with `rbgp diff snapshot from-bmp`.

## Snapshot adapters

The unicast adapters turn an incumbent's own output into `rbgp-ribsnap/2`
NDJSON. Each is a versioned contract: the header's `source` field is
`<adapter>/<contract-version> view=adj-rib-out-capture [label]`, with
`view=adj-rib-out-post-policy` for `from-bmp`, so a report always names which
adapter (and which of its revisions) produced the incumbent side. Common rules:

- **Completeness** is the counted trailer, written only after the whole
  input converts; any parse failure exits 2 with nothing on stdout, so a
  half-converted snapshot with a valid trailer cannot exist.
- **No fabrication**: an attribute the source view does not expose is
  omitted, never defaulted. Attribute kinds a source renders only
  symbolically (BIRD/FRR/GoBGP extended communities) are skipped with a
  note on stderr — compare with `--ignore-attribute extended_communities`.
- **Single next hop:** when BIRD export text, MRT or BMP lists a global
  IPv6 address followed by a link-local address, the adapter records only
  the first. An `in_sync` result cannot tell you whether both servers sent
  the link-local address. Check the member's received route or the UPDATE. See the
  [BIRD capture procedure](../cookbook/route-server-migration.md#bird-23-verified-2012-and-331)
  before ignoring attributes.
- **MED presence:** BIRD, GoBGP, and MRT inputs distinguish absence from an
  explicit zero and preserve both. FRR's detail JSON emits `metric: 0` for
  both cases, so that adapter alone omits zero rather than invent presence.

| Adapter | Capture command (verified against) | Form |
|---------|-------------------------------------|------|
| `from-mrt/1` | `rbgp diff snapshot from-mrt <file> --view adj-rib-out-capture --neighbor <ip> --neighbor-asn <asn>` (RFC 6396 `TABLE_DUMP_V2`, RFC 8050 Add-Path subtypes) | in-binary subcommand |
| `from-bmp/1` | `rbgp diff snapshot from-bmp <capture> [--neighbor <ip>]` (RFC 7854 BMP v3 byte stream carrying the RFC 8671 post-policy Adj-RIB-Out view, O=1/L=1) | in-binary subcommand |
| `bird2-export/1` | `birdc show route export <member-proto> all` (BIRD 2.0.12); `birdc show route export table <channel> all` (BIRD 3.3.1) | [`scripts/ribsnap/bird2-export-to-ribsnap.py`](../../scripts/ribsnap/bird2-export-to-ribsnap.py) |
| `frr-advertised/1` | `vtysh -c "show ip bgp neighbor <ip> advertised-routes detail json"` (FRR 10.3.1) | [`scripts/ribsnap/frr-advertised-to-ribsnap.py`](../../scripts/ribsnap/frr-advertised-to-ribsnap.py) |
| `gobgp-adjout/1` | `gobgp neighbor <ip> adj-out -j` (GoBGP 3.37.0, 4.7.0) | [`scripts/ribsnap/gobgp-adjout-to-ribsnap.py`](../../scripts/ribsnap/gobgp-adjout-to-ribsnap.py) |

Run the Python adapters from `/usr/share/rustbgpd/ribsnap/` with a `.deb`
or `.rpm`, `share/ribsnap/` in the extracted release archive, or
`scripts/ribsnap/` in a checkout. For a container deployment, use the
matching release archive on the host. The image doesn't include the scripts.

`bird2-export/1` remains the stable legacy source identifier for both BIRD
versions. The converters are stdlib-only Python 3; all take
`--peer <ip> --peer-asn <asn> [--source <label>] [--generation <n>]` and
read the capture from a file argument or stdin. Exit codes: 0 snapshot
on stdout, 2 refused. Per-incumbent capture prerequisites, view
limitations, and worked examples live in the
[route-server migration cookbook](../cookbook/route-server-migration.md#capturing-the-incumbents-advertised-view).

<a id="rbgp-diff-snapshot-from-mrt-and-the---view-contract"></a>
### MRT snapshot view contract

RFC 6396 `TABLE_DUMP_V2` is, by default, a **collector RIB view** — best
paths as seen by a collector, not what any client was sent after export
policy. The required `--view` flag is the producer's attestation of what
the dump actually is:

- `adj-rib-out-capture` — the dump was produced by capturing one
  client's post-policy advertised routes (e.g. a shadow session feeding
  a dump tool). Accepted; this is the only view comparable against an
  Adj-RIB-Out.
- `loc-rib` / `adj-rib-in` — refused (exit 2, nothing emitted). A
  Loc-RIB or pre-policy view compared against an Adj-RIB-Out would
  report every export-policy effect as divergence — or worse, mask a
  real divergence as an expected one. The adapter labels the input
  non-comparable instead of pretending.

Use a unicast-only dump. An unsupported RIB subtype, including
`RIB_GENERIC`, refuses the entire conversion.

Wire handling: AS_PATH is decoded as 4-octet (mandatory in
`TABLE_DUMP_V2`). A RIB entry's `MP_REACH_NLRI` is decoded by the same
`rustbgpd-wire` decoder the daemon's warm-checkpoint reader uses, so a
dump that converts here also reads back there: both the §4.3.4 reduced
form (next-hop length, next hop) and the full RFC 4760 form some
collectors emit (AFI, SAFI, next-hop length, next hop, optional reserved
octet) are accepted — a leading zero octet can only be an AFI high byte,
which disambiguates — while a next-hop length other than 4, 16, or 32, a
truncated next hop, an AFI that disagrees with the next-hop length, or
octets trailing the next hop refuse the dump (exit 2). RFC 8050 Add-Path
entries carry their path identifier through as `path_id`. Extended and
large communities are emitted from the raw attribute bytes.

The dump is read once, one record at a time, and the snapshot is rendered
into a private unlinked temporary file that is copied to stdout only after
the whole dump converted. Memory stays near one record whatever the file
size; temporary disk use is the size of the snapshot. A record longer than
16 MiB or a snapshot longer than 4 GiB refuses the dump (exit 2, nothing
emitted), and so do a read error and a dump that ends mid-record. stdout
holds exactly what was validated, but the adapter cannot tell that the
source was stable: a file cut on a record boundary, or rewritten with other
valid records while it is read, still converts. Convert a finished capture,
not one still being written. The input may be a pipe.

<a id="rbgp-diff-snapshot-from-bmp--rfc-8671-post-policy-bmp-captures"></a>
### BMP post-policy snapshots

`rbgp diff snapshot from-bmp` consumes RFC 8671 post-policy BMP captures.

If the incumbent exports BMP with the RFC 8671 post-policy Adj-RIB-Out
view enabled, its own BMP feed is a wire-true source of what it sent
each member — including attributes no CLI view renders. Capture the
feed's raw bytes **from the start of the BMP session** (the adapter is
offline; streaming-socket ingestion is out of scope), then convert:

```bash
# Stand in as the incumbent's BMP station and capture the raw stream;
# stop once every peer's dump has completed (End-of-RIB seen).
nc -l 11019 > incumbent.bmp        # or: socat TCP-LISTEN:11019 - > incumbent.bmp
rbgp diff snapshot from-bmp incumbent.bmp > incumbent.ndjson
```

The capture must begin at session start because the Peer Up messages
carry the negotiated OPENs — without them the adapter cannot know the
per-family Add-Path state (RFC 7911: path IDs appear in the incumbent's
UPDATEs toward a member iff the incumbent advertised *send* and the
member advertised *receive*) and refuses rather than misparse NLRI.

View selection is per Route Monitoring message, from its per-peer
header flags (O/L flags on Peer Up/Down select nothing):

- **O=1, L=1** (post-policy Adj-RIB-Out) — the comparison source; folded
  into the snapshot.
- **O=0** (pre-policy Adj-RIB-In, the RFC 7854 default most feeds also
  carry) — skipped with a stderr note, never folded.
- **O=1, L=0** (pre-policy Adj-RIB-Out) — refused (exit 2): a
  pre-policy view compared against a post-policy Adj-RIB-Out would
  report every export-policy effect as divergence, or mask a real one.

State is kept per (connection generation, peer, family, NLRI, source
path ID); a later update supersedes an earlier one, so live updates
interleaved with the initial dump fold correctly. A reconnect (new
Initiation) invalidates everything; a Peer Up resets its peer; a Peer
Down discards it. **A peer/family is complete only after its End-of-RIB
in the current generation** — a capture cut before End-of-RIB is
refused (exit 2, nothing emitted), because `rbgp-ribsnap/2`'s counted
trailer would otherwise present a truncated view as complete and the
downstream diff could assert a false "in sync". Use `--neighbor`
to emit a complete subset when an uninteresting peer never finished. RFC 8671
stat types 15/17 arriving after End-of-RIB are cross-checked against the folded
counts for selected peers (a mismatch means a decode gap and refuses);
count mismatches from peers outside `--neighbor` are ignored; malformed
messages are still refused. Completeness never requires them.

Scope and bounds: BMP version 3 streams; global-instance peers
(RD/local-instance peers are skipped with a note); IPv4/IPv6 unicast
NLRI only. A selected peer without a common unicast family makes the
conversion fail. For a link-local next hop sent alone, check that both
OPENs advertise Link-Local Next Hop. For IPv4 unicast with that IPv6 next
hop, both must also advertise Extended Next Hop for IPv4 unicast over
IPv6. A VPNv4 entry does not cover unicast. The converter rejects an
invalid next hop rather than comparing it. For a 32-byte IPv6 next hop
(global followed by link-local), the converter accepts the route and
records only the first (global) address in `next_hop`; the link-local
companion is not stored, and an `in_sync` result cannot see it.

If a peer also carries other families, the header's
`source`, a note and the comparison report say `unicast only for` that
peer: equality there covers its unicast routes and nothing else. The
per-peer-header A flag selects the ordinary AS width. On an A=0 legacy stream, type 2/17 and type
7/18 pairs normalize to one four-octet logical path and one canonical
eight-byte type 7 record in `unknown_attrs`; compatibility types 17/18 are
not re-emitted. ORIGINATOR_ID, CLUSTER_LIST, OTC, AIGP and other attributes the
decoder leaves untyped retain their value bytes and semantic flags in
`unknown_attrs`; the Extended Length bit is cleared because it is an encoding
artifact. Use `diff snapshots` to compare these values on both sides. A live
comparison requires `--ignore-attribute unknown` if accepting that gRPC
cannot verify them.
Hard limits (not flags) bound input bytes (1 GiB), per-message length
(1 MiB), peers (4096), routes (4M), paths per NLRI (64), and snapshot
output (4 GiB); exceeding any refuses the conversion. The capture is read
one message at a time, and the routes of one UPDATE share one copy of its
attributes, so memory follows the retained routes rather than the rendered
output; the snapshot is measured before it is written.

### Golden fixtures

Each converter is pinned by golden tests in `cargo test -p rustbgpctl`
(`commands::diff::tests::adapters`): a raw capture taken from a real
container must convert byte-for-byte to its checked-in
`.expected.ndjson`, parse as a complete snapshot, and diff clean against
the same capture's wire-truth values. An upstream output-format change
breaks these tests first. The checked-in M83 converter fixtures cover BIRD
2.0.12, FRR 10.3.1, and GoBGP 3.37.0. Refreshing the live M83 interop members
does not recapture these fixtures. The separate BIRD 3.3.1 recipe uses its upstream tag at
commit `695c7b74`: source AS64501 (`10.92.6.11`) advertises
`203.0.113.0/24` with MED 120, community `64501:111`, and large community
`64501:92:6` through the RS fixture
[`bird3.conf`](../../crates/cli/tests/fixtures/import/bird3.conf) (AS65500,
`10.92.6.12`) to target AS64502 (`10.92.6.13`). After both protocols are
Established, capture `show route export table target_member.ipv4 all`.
The full commands and fixture-refresh arguments are in the test module.
The from-bmp golden is built synthetically instead,
framed by the daemon's own RFC-pinned BMP encoder (an M83 capture would
carry rustbgpd's own view, not an incumbent's), and its end-to-end
tests prove capture → canonical records → in-sync, divergent, and
incomplete verdicts.

## JSON report

`--json` emits the versioned `rbgp-ribdiff/1` report: verdict,
per-(peer, family) summaries, every diverging NLRI with both sides'
paths and field-level deltas, and the normalization profile. The
`ignored_attributes` command-level extension records `--ignore-attribute`
choices for `diff advertised` and is empty for `diff snapshots`. Only
`diff advertised` includes `live_source_notes` (the limitations listed above).

| JSON field | Meaning |
|---|---|
| `incomparable_reasons` | Diagnostic strings, not reason codes. `[]` for `in_sync` or `divergent`; nonempty for `incomparable`, even if other peers yielded differences. Different snapshot generations are one reason. Live reasons include an ambiguous or missing peer, unknown or mismatched ASN, a requested family not negotiated, or two empty tables without negotiation data. Input or RPC errors may stop the command without a JSON report. |
| `entries[].incumbent_paths` | Paths for this peer, family and NLRI in the incumbent snapshot (first file for `diff snapshots`); `[]` for `rustbgpd_only`. |
| `entries[].rustbgpd_paths` | Paths for the same key in the live advertised view or the second snapshot (the CLI does not verify its producer); `[]` for `incumbent_only`. |

The report writes communities as [the other JSON views](../../crates/cli/README.md#extended-communities-in-json) do: `65000:1` or a well-known name, and `65000:1:1` for a large community. Both path arrays group identical normalized `attrs`. Each group's `count` includes every occurrence; `path_ids` lists only observed IDs, sorted and local to that source. Missing IDs do not reduce `count`, and different IDs alone do not create a diff entry.

Output is deterministic — byte-identical across runs over identical inputs.
