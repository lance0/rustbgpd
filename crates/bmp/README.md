# rustbgpd-bmp

BMP exporter implementing RFC 7854, with RFC 8671 (post-policy
Adj-RIB-Out) and RFC 9069 (Loc-RIB) route monitoring and BMPv4
per-collector TLV framing.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

## Features

- Six BMP message types: Initiation, Peer Up, Peer Down, Route
  Monitoring, Stats Report, Termination (Route Mirroring is out of
  scope)
- Per-collector async TCP client with automatic reconnect and backoff
- Fan-out manager distributes events to all connected collectors
- Peer Up replay on collector reconnect, followed by the retained pre-policy
  IPv4 and IPv6 unicast table for neighbors with `retain_pre_policy`
- Periodic Stats Reports for each peer carry the pre-policy Adj-RIB-In route
  count only when it is exact: RFC 9972 type 19 per negotiated IPv4/IPv6
  unicast family, plus the RFC 7854 total (type 7) and its RFC 9972 twin
  (type 18) when no other family is negotiated. Exact means rejected-route
  retention is enabled with no eviction or max-prefix `Block` withholding
  since the session reset and no unicast Add-Path receive; otherwise types
  7/18/19 are omitted rather than approximated. When available, reports also
  carry the RFC 8671 post-policy Adj-RIB-Out total (type 15) and per-(AFI,
  SAFI) counts (type 17); types 15/17 are omitted when unavailable rather than
  reported as false zero. RFC 9972 post-policy Adj-RIB-In family gauges (types
  21/23) cover negotiated IPv4/IPv6 unicast and are omitted when effective
  unicast Add-Path receive is active. The global type 20 total is included
  only when every negotiated family is IPv4/IPv6 unicast and effective unicast
  Add-Path receive is inactive; otherwise it is omitted rather than
  undercounting other families. Type 22 reports exact retained policy
  rejections for those negotiated families, including under Add-Path; it is
  omitted when rejected-route retention is disabled or a capacity eviction
  makes the retained set incomplete. Types 35/36/37 report exact post-policy
  RPKI Invalid, Valid, and NotFound path counts per negotiated
  IPv4/IPv6-unicast family, including Add-Path identities; they are omitted
  until a VRP table is authoritative.
- RFC 7854 post-policy Adj-RIB-In route monitoring (L=1/O=0) for
  IPv4/IPv6 unicast and VPNv4/VPNv6, with per-neighbor table dump on
  connect and Peer Up
- RFC 8671 post-policy Adj-RIB-Out route monitoring (O=1/L=1)
- RFC 9069 Loc-RIB route monitoring + Loc-RIB Stats Report (peer type 3),
  with a resumable cursor-based Loc-RIB dump
- BMPv4 per-collector TLV framing (draft-ietf-grow-bmp-tlv-21). Path Marking
  is temporarily unavailable until its draft receives a non-colliding type.
- Per-collector monitoring-scope selection (pre/post-policy Adj-RIB-In /
  Adj-RIB-Out / Loc-RIB)
- Coordinated Termination on daemon shutdown

## Architecture

`BmpManager` receives every `BmpEvent` variant through an `mpsc` channel:
`PeerUp`, `PeerDown`, `RouteMonitoring`, `StatsReport`,
`LocRibRouteMonitoring`, `LocRibStats`, `RibInPostRouteMonitoring`, `OutboundReplayBegin`,
`OutboundReplayReset`, and `OutboundReplayComplete`.

`BmpManager` encodes events and distributes to per-collector `BmpClient`
tasks. Explicit outbound replay retains only bounded operation metadata,
without a historical route inventory.

## License

MIT OR Apache-2.0
