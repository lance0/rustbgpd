#!/usr/bin/env python3
"""gobgp-adjout/1 — convert GoBGP `gobgp neighbor <X> adj-out -j` output
into an `rbgp-ribsnap/2` NDJSON snapshot for `rbgp diff advertised`.

Capture (on the incumbent GoBGP route server, one run per member):

    gobgp neighbor <member-ip> adj-out -j > gobgp-<member>.json
    gobgp-adjout-to-ribsnap.py --peer <member-ip> --peer-asn <member-asn> \
        gobgp-<member>.json > gobgp-<member>.ndjson

Verified against GoBGP 3.37.0 and 4.7.0. adj-out is GoBGP's computed
post-export view (not retained sent-state): normal eBGP prepends and
route-server transparency are already reflected, so no AS_PATH or next-hop
ignore is needed. Extended communities still require the documented ignore.

Honesty notes (see docs/how-to/ribdiff.md for the adapter matrix):
  - Add-Path: when Add-Path send is negotiated, adj-out -j emits one
    entry per path but exposes NO path identifier (verified on 3.37.0);
    duplicates are emitted as repeated route records (the snapshot
    format compares multiplicity, and path IDs are never compared).
  - Extended communities (attr type 16) are rendered structurally and
    cannot be reconstructed into raw 8-octet values without guessing;
    they are skipped with a note on stderr.
  - The type-4 MED attribute is presence-aware; an explicit 0 is preserved.

Exit codes: 0 snapshot on stdout; 2 refused (unexpected structure or
malformed JSON), nothing on stdout.
"""

import argparse
import ipaddress
import json
import sys

SCHEMA = "rbgp-ribsnap/2"
ADAPTER = "gobgp-adjout/1"

ORIGIN_ATTR = 1
AS_PATH_ATTR = 2
NEXT_HOP_ATTR = 3
MED_ATTR = 4
LOCAL_PREF_ATTR = 5
COMMUNITIES_ATTR = 8
MP_REACH_ATTR = 14
EXT_COMMUNITIES_ATTR = 16
LARGE_COMMUNITIES_ATTR = 32


def fail(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(2)


def note(msg):
    print(f"note: {msg}", file=sys.stderr)


def require_unicast_prefix(prefix):
    try:
        if not isinstance(prefix, str) or "/" not in prefix:
            raise ValueError
        ipaddress.ip_network(prefix, strict=True)
    except ValueError:
        fail(f"{prefix!r}: not plain IPv4/IPv6 unicast prefix; refusing VPN/EVPN/labeled")


def require_plain_nlri(prefix, nlri):
    if not isinstance(nlri, dict) or set(nlri) != {"prefix"}:
        fail(f"{prefix}: structured NLRI is not plain unicast; refusing VPN/EVPN/labeled")
    require_unicast_prefix(nlri["prefix"])


def convert_entry(prefix, entry, args):
    if not isinstance(entry, dict) or any(
        entry.get(k) is not None for k in ("rd", "labels", "label", "vni")
    ):
        fail(f"{prefix}: route carries a route distinguisher or label; refused")
    if entry.get("nlri") is not None:
        require_plain_nlri(prefix, entry["nlri"])
    route = {
        "record": "route",
        "peer": args.peer,
        "peer_asn": args.peer_asn,
        "prefix": prefix,
    }
    for attr in entry.get("attrs", []):
        kind = attr.get("type")
        if kind == ORIGIN_ATTR:
            route["origin"] = attr["value"]
        elif kind == AS_PATH_ATTR:
            flattened = []
            for segment in attr.get("as_paths") or []:
                # AS_SET segments are flattened too (the snapshot format
                # compares a flattened AS_SEQUENCE — documented consumer
                # limitation).
                flattened.extend(segment.get("asns", []))
            if flattened:
                route["as_path"] = flattened
        elif kind == NEXT_HOP_ATTR:
            route["next_hop"] = attr["nexthop"]
        elif kind == MED_ATTR:
            route["med"] = attr["metric"]
        elif kind == LOCAL_PREF_ATTR:
            route["local_pref"] = attr["value"]
        elif kind == COMMUNITIES_ATTR:
            route["communities"] = attr["communities"]
        elif kind == MP_REACH_ATTR:
            if attr.get("safi") != 1 or attr.get("afi") not in (1, 2):
                fail(f"{prefix}: MP_REACH is not IPv4/IPv6 unicast; non-unicast SAFI refused")
            for item in attr.get("value") or []:
                if isinstance(item, dict) and item.get("NLRI") is not None:
                    require_plain_nlri(prefix, item["NLRI"])
            route["next_hop"] = attr["nexthop"]
        elif kind == EXT_COMMUNITIES_ATTR:
            note(
                f"{prefix}: extended communities are rendered structurally "
                "by gobgp and cannot be reconstructed into raw values; "
                "skipped (compare with --ignore-attribute "
                "extended_communities)"
            )
        elif kind == LARGE_COMMUNITIES_ATTR:
            route["large_communities"] = [
                f"{lc['ASN']}:{lc['LocalData1']}:{lc['LocalData2']}"
                for lc in attr["value"]
            ]
        else:
            note(f"{prefix}: path attribute type {kind} has no snapshot "
                 "representation; skipped")
    return route


def convert(doc, args):
    if not isinstance(doc, dict):
        fail("top-level JSON is not an object: is this "
             "'gobgp neighbor <X> adj-out -j' output?")
    routes = []
    for prefix, entries in doc.items():
        require_unicast_prefix(prefix)
        if not isinstance(entries, list):
            fail(f"{prefix}: expected a list of paths")
        # Multiple entries per prefix = Add-Path duplicates; GoBGP
        # 3.37.0 exposes no path identifier in adj-out -j, so they stay
        # repeated records without path_id (multiplicity is compared).
        for entry in entries:
            try:
                routes.append(convert_entry(prefix, entry, args))
            except (KeyError, TypeError) as e:
                fail(f"{prefix}: unexpected attribute shape ({e})")
    return routes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--peer", required=True,
                        help="member address the routes are advertised to")
    parser.add_argument("--peer-asn", required=True, type=int)
    parser.add_argument("--source", default="",
                        help="free-form provenance label for the header")
    parser.add_argument("--generation", default=1, type=int)
    parser.add_argument("input", nargs="?", default="-",
                        help="capture file (default: stdin)")
    args = parser.parse_args()

    try:
        if args.input == "-":
            doc = json.load(sys.stdin)
        else:
            with open(args.input) as f:
                doc = json.load(f)
    except json.JSONDecodeError as e:
        fail(f"invalid JSON: {e}")

    routes = convert(doc, args)
    source = f"{ADAPTER} view=adj-rib-out-capture"
    if args.source:
        source += f" {args.source}"
    out = [{"record": "header", "schema": SCHEMA, "source": source,
            "generation": args.generation}]
    out.extend(routes)
    out.append({"record": "trailer", "routes": len(routes)})
    # Buffered emit: the counted trailer only ever follows a fully
    # converted snapshot (any earlier failure exits 2 with no stdout).
    sys.stdout.write("".join(json.dumps(rec, separators=(",", ":")) + "\n"
                             for rec in out))


if __name__ == "__main__":
    main()
