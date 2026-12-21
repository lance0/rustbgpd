# rustbgpd-transport

TCP connection management and BGP session runtime for rustbgpd.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

## Architecture

Two tokio tasks per peer (ADR-0051): a session task, and a dedicated
outbound writer task that owns the TCP write half plus a bounded bulk /
unbounded priority queue, so TCP back-pressure cannot park the session
loop. The session task's `tokio::select!` multiplexes TCP reads,
hold/connect-retry/reconnect timers, inbound commands, outbound route
updates from the RIB, and outbound-connect completion. The KEEPALIVE
cadence is owned by the writer task (ADR-0078), so it keeps running
while the session task is parked on a blocking RIB delivery.

When inbound messages wait for RIB mailbox capacity, the session continues
serving snapshots, Route Refresh, validation scheduling, and terminal commands.
Policy, runtime-config, and TCP-AO mutations, new explicit replay requests, and
a conditional retirement that would end the session return explicit refusal
before changing state. An export-policy update or IPv6 export unlock that
finds the mailbox full is held like peer input and acknowledged once the RIB
admits it.

Bulk route input also waits for the daemon-wide ingest bound shared by every
session (ADR-0078, 2026-11-28 amendment). A session held only for that bound,
with mailbox room, is pacing rather than overloaded: it still applies
import-policy, export-policy, graceful-shutdown and runtime-config changes,
sends an export-policy update or IPv6 unlock ahead of its own held route
input, and its hold expiries follow the ingest-gate rule. TCP-AO mutations,
new replay requests and conditional retirements are refused as above. An accepted start uses the existing reconnect timer until held RIB
messages are admitted; a later Stop or BFD-down cancels it. Held messages keep
their original order ahead of any session end.

Grouped unicast output services session-state and import-counter queries
between encoding slices, between bounded chunk batches, and while waiting for
shared chunks. Other commands read meanwhile wait in a small FIFO queue (eight
commands) and run, in order, once the envelope finishes, so a queued mutation
keeps its place before later reads. An encoding member stops publishing at the
next slice when a queued command is a Stop, BFD-down or other session close,
or when the queue fills; the group then falls back to per-member encoding.
A fast-external-failover link check is judged when it arrives. With the
session's interface up it does nothing and takes no queue slot. With the
interface down it counts as a session close. When it would only purge routes
retained from an earlier connection, it waits in the queue like a routine
command. One held check covers later ones, and it reads the current link
state, so it becomes a close if the session's own interface goes down.
A graceful-restart close, sent when the peer opens a new connection, counts as
a session close when it would end the session, unless its caller has already
stopped waiting for it.
An encode inside a close's own drain reads no commands: those queued behind the
close wait for it, and the drain's 250 ms budget bounds the encode.
This does not impose a wall-clock bound on initial sorting, an individual
encoding slice, or other session work.
Abandoned read-only snapshots are discarded, including deferred diagnostics
whose callers leave while shared chunks are pending. Losing a mutation's
acknowledgement receiver does not cancel that mutation or let later reads pass it.

Explicit outbound replay scheduling also services state and import-counter
snapshots while waiting for BMP queue admission, collector enrollment, or RIB
queue admission. Other commands join the same queue; a queued session close,
or a full queue, ends the replay with a retryable refusal so the commands run
at once. These waits share one five-second replay deadline; the session
resumes general input and timer handling after admission finishes or is
canceled.

An inbound ORF ROUTE-REFRESH that finds the RIB mailbox full is held like peer
input instead of waiting for capacity. One the mailbox takes at once waits at
most 500 ms for the RIB's reply. When the outcome is unknown or a failure, an
update with an IMMEDIATE or unrecognised When-to-refresh is followed by a
plain refresh request; a DEFER update never is (RFC 5291), so
re-advertisement still waits for the peer's own refresh.

The transport layer intercepts UPDATEs (parse, validate, apply policy)
before forwarding to the RIB — the FSM sees only payloadless events.

## Features

- **Inbound + outbound peering** — accepts incoming TCP and initiates
  outbound connections; passive mode supported
- **TCP MD5 signatures** (RFC 2385) and **GTSM** (RFC 5082) via raw
  socket options
- **TCP-AO** (RFC 5925) — ordered static-neighbor and direct dynamic-prefix
  keyrings are installed on active-open and accept sockets, with fail-closed
  inspection and `GlobalService.GetGlobal` / `rbgp global` capability status;
  SIGHUP can append nonpreferred successor keys, later observation-gate
  selection/deprecation, and later delete deprecated MKTs that are neither
  Current nor RNext; key edits/reordering and protected-owner changes remain
  restart-required
- **Import/export policy** — policy chains evaluated inline during
  UPDATE processing
- **Import-decision explain** (ADR-0073) — a bounded per-session LRU
  cache of import-policy decisions (permit and deny) backing
  `PolicyService.ExplainImportPolicy` / `rbgp policy explain`;
  diagnostic state only, resets on session reset / restart. **Opt-in:**
  `TransportConfig::explain_enabled` defaults to `false` (daemon knob
  `[policy.explain] enabled`), because the cache is per session and its
  cost multiplies by session count. Embedders that want the surface set
  the field explicitly after `TransportConfig::new`.
- **Rejected-route retention** — a bounded per-session store of
  import-rejected routes with canonical reject reasons, backing
  `PolicyService.ListRejectedRoutes` / `rbgp rib received <peer>
  --rejected` (`[policy.reject_retention]`). **On by default:**
  `TransportConfig::reject_retention_enabled` defaults to `true`, unlike the
  opt-in import-explain cache above. The `ListRejectedRoutes` reply reports
  `retention_enabled`, `capacity`, and `evictions_since_reset`;
  `retention_enabled = false` makes an empty result a configuration fact,
  zero evictions proves no retained rejection was displaced by capacity
  since the session reset, and a nonzero count means the bounded listing
  may be incomplete. Entries and the eviction
  count are diagnostic state and reset with the session. The session snapshot
  exposes exact IPv4/IPv6-unicast policy-reject counts for RFC 9972 BMP type 22
  while retention is enabled and no eviction has occurred; otherwise the
  counts are absent rather than partial.
- **Private AS removal** — strip/replace private ASNs before eBGP export
- **Route server transparency** — preserve original NEXT_HOP and skip
  local ASN prepend for route-server clients
- **BMP hooks** — raw PDU capture and event emission for Peer Up,
  Peer Down, and Route Monitoring. A closing session never waits for BMP
  queue room. A Peer Down that finds the queue full is sent once the queue
  drains: after the session's earlier messages for the peer, and before its
  next Peer Up. The session task ends only after the Peer Down is queued, so
  a successor started after the old session is joined comes after it, and so
  does daemon shutdown's BMP drain. If the session is aborted first, or its
  shutdown budget runs out, the Peer Down is abandoned and counted in
  `bmp_source_drops_total{reason="channel_full"}`
- **Extended messages** (RFC 8654) — dynamic buffer sizing up to 65535 bytes
- **Add-Path** (RFC 7911) — per-family path ID encode/decode
- **Extended next hop** (RFC 8950) — IPv4 unicast and VPNv4 NLRI over
  IPv6 next hops; VPNv4 reflection preserves the received encoding and gates
  export on the recipient's VPNv4 receive capability
- **Link-local next hop** (experimental, draft-ietf-idr-linklocal-capability-06) —
  opt-in capability 77 negotiation on interface-bound IPv6 link-local
  sessions. A unicast route whose outbound next hop is link-local is exported
  only to an interface-bound peer on the interface it was learned on, unless
  the next hop is rewritten to a local address
- **Graceful Restart + LLGR** (RFC 4724, RFC 9494) — stale-route retention
  across peer restart, with long-lived retention via `llgr_stale_time`
- **BGP Roles + Only-to-Customer** (RFC 9234) — OPEN-time role-mismatch
  NOTIFICATION 2/11 plus the OTC ingress/egress leak gates
- **Outbound route filtering** (RFC 5291/5292) — inbound ORF ROUTE-REFRESH
  handling applied to the peer's Adj-RIB-Out
- **Enhanced route refresh** (RFC 7313) — BoRR/EoRR demarcation accounting
  per inbound refresh window
- **Slow-peer detection** — outbound-backlog episodes flagged via
  `slow_peer_threshold_pct` / `slow_peer_duration`, with opt-in isolation
  (`slow_peer_isolation`, default off — detection alone is observational)

## License

MIT OR Apache-2.0
