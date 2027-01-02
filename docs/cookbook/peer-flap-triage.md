# Runbook: a peer is flapping

> **Document class: CURRENT.**

Diagnose a BGP session that keeps flapping.

**When this is you:** A session keeps cycling in and out of Established.
The `BgpSessionFlapping` alert fired, or a client noticed churn. Work top
to bottom; each step narrows the cause.

## 1. Confirm and size the flap

```bash
rbgp neighbor --wide
```

`Flaps`, `MsgRcvd` and `MsgSent` survive session reconfiguration but
reset on neighbor deletion and re-add or daemon restart. `PfxRcd` shows the
received prefix count when Established and `-` otherwise. An Established peer whose
message counters stay still for longer than its keepalive interval is
stuck, not flapping. Check its negotiated timers first: with a hold time
of 0, neither side sends keepalives. The shipped alert pack
([`examples/prometheus/rustbgpd-alerts.yml`](../../examples/prometheus/rustbgpd-alerts.yml))
fires `BgpSessionFlapping` on
`round(increase(bgp_session_flaps_total[15m])) > 5`; check the peer's
`bgp_session_flaps_total` and `bgp_max_prefix_exceeded_total{peer, family,
stage}` series in `rbgp metrics` output for the same signal without Prometheus.

## 2. Read the session event history

```bash
rbgp events sessions --neighbor 10.0.0.2
rbgp events watch --category session --type established,lost   # live tail
```

Each `lost` row ends with the teardown cause the session recorded when
it left Established:

```text
[2026-10-10T03:12:07Z] lost session lost for peer 10.0.0.2: established -> idle; received NOTIFICATION 6/2 (Administrative Shutdown): "maintenance window"
[2026-10-10T03:20:41Z] lost session lost for peer 10.0.0.2: established -> idle; sent NOTIFICATION 4/0 (Hold Timer Expired)
[2026-10-10T03:31:02Z] lost session lost for peer 10.0.0.2: established -> idle; closed without NOTIFICATION
```

The cause is one of:

- `sent NOTIFICATION` or `received NOTIFICATION`, followed by
  `code/subcode (description)`, for example hold-timer expiry
  (`sent ... 4/0`), a max-prefix cease (`sent ... 6/1`, or `6/9 (Hard
  Reset: Maximum Number of Prefixes Reached)` when Notification GR was
  negotiated), an operator shutdown on either side (`6/2`), a removed
  neighbor (`6/3`) or a session rebuilt for changed settings (`6/6`). With
  Notification GR, a disable or removal shows as `6/9` with the inner
  reason in the description. A valid RFC 9003 shutdown communication
  follows in quotes, with control and non-ASCII characters escaped.
- A transport cause, such as `TCP reader I/O failure (ConnectionReset)`
  or `send hold timer expired after 180s (RFC 9687, 8/0)`.
- `closed without NOTIFICATION` when the TCP connection closed with no
  NOTIFICATION in either direction.

The row keeps the cause that ended that session. `Last Error` in
`rbgp neighbor 10.0.0.2` holds one value and can be newer: a failed
reconnect replaces it. An operator stop or reset on this side leaves the
previous error in place, and so does a close before Established if that error
is a NOTIFICATION. The history is an in-memory ring shared by all
peers (4096 events), so a daemon restart clears it. The `session down` log
line has the same words in its `cause` field. Regular spacing at the hold time
(default 90 s) points at a keepalive path problem; irregular spacing
points at the transport or the peer.

## 3. Match the teardown reason

- **Cease / Maximum Number of Prefixes Reached** — the peer breached an
  inbound limit: the aggregate `max_prefixes`, a per-family
  `max_prefixes_<family>`, or a pre-policy
  `max_prefixes_received_ipv4_unicast` or
  `max_prefixes_received_ipv6_unicast`. Inspect `rbgp neighbor 10.0.0.2`
  before enabling it: an armed opt-in restart shows
  `Max-Prefix Action: shutdown`, `Max-Prefix Restart: ...s configured` and a live
  `Max-Prefix Hold-Down` countdown (JSON reports the effective disposition as
  `max_prefix_action: "restart"` while that attempt is armed). Without
  `max_prefix_restart_seconds` the default is an indefinite, fail-closed
  latch. Failure to deliver the timed session `Start` command consumes its one
  chance, returns the effective action to `shutdown`, and puts the manual
  recovery in `Last Error`; successful delivery clears the latch and returns
  the session to ordinary TCP/OPEN retry. Fix the peer or raise the ceiling (a
  hot-applied edit), then run `rbgp neighbor 10.0.0.2 enable` when an
  immediate manual retry is intended (subject to strict BFD withholding).
- **Hold-timer expiry** — keepalives aren't arriving: congestion, an
  overloaded peer, or an MTU/blackhole on large UPDATE bursts.
- **Send-hold expiry (RFC 9687)** — the *peer* stopped draining its
  socket; the problem is on their side.
- **TCP resets with no BGP NOTIFICATION** (`closed without NOTIFICATION`
  or a `TCP reader I/O failure`) — MD5/TCP-AO key mismatch or a
  middlebox; see "Debugging a session that won't establish" in
  [`operations.md`](../reference/operations.md).
- **BFD down events** — if the neighbor has BFD, check
  `rbgp bfd` and the `bfd_session_flaps_total{peer}` counter before
  blaming BGP.

## 4. Turn up logging for just this peer

Set `log_level` to add detail for this peer without resetting its session.
It cannot suppress messages enabled by `RUST_LOG`:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
log_level = "debug"
```

Apply with SIGHUP, then follow the daemon log
(`journalctl -u rustbgpd -f | grep 10.0.0.2`). Look for NOTIFICATION
codes, capability mismatches, and hold-timer lines around each flap.

## 5. If routes (not the session) are churning

A stable session with route churn is a policy or upstream problem, not
a flap:

```bash
rbgp events --limit 50                                  # recent route events
rbgp policy explain --neighbor 10.0.0.2 --prefix 203.0.113.0/24 --direction import
                                                        # opt-in: needs
                                                        # [policy.explain]
rbgp rib --prefix 203.0.113.0/24 --explain              # why this best path
```

## 6. Contain while you investigate

```bash
rbgp neighbor 10.0.0.2 disable --reason "flap triage $(date -u +%F)"
```

Disabling keeps the neighbor's config, counters, and history; `enable`
brings it back. A dynamic neighbor is removed on `enable`, with its counters,
and returns when it connects again. For planned drains prefer `rbgp gshut --neighbor 10.0.0.2`
(RFC 8326). Verify traffic has moved before disabling the session.
