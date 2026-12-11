# Changelog

All notable changes to rustbgpd will be documented in this file.

For releases before 0.68.0, see the [older release history](docs/project/changelog/older-releases.md).

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.87.0] — 2026-12-11

### Security

- Config diagnostics no longer print secret values in more cases. A type
  error on `md5_password`, such as `md5_password = 12345678`, kept the source
  line masked but repeated the value in the caret label; the label now keeps
  only the error kind and the expected type, for example
  `invalid type: expected a string`. The masked-line check now also covers a
  secret key that is not the first key on its line (a TCP-AO keyring entry
  with a missing comma), misspelled keys such as `md5_passwd` or `md5sig`, a
  `password "..."` line pasted from another daemon's config, and an error
  inside an open multi-line secret string even when the value contains the
  other string delimiter. A one-line `"""` secret that is already closed no
  longer masks unrelated errors on later lines. These diagnostics appear in
  `--check` output, startup and SIGHUP reload errors, and gRPC
  candidate-config validation errors. `rbgp config import` of a GoBGP file
  with a TOML syntax error now reports the line number and message without
  echoing the source line.
- `DiffRuntimeConfig`, `PlanConfigTransaction` and
  `StreamPlanConfigTransaction` (`rbgp config diff` and `rbgp config plan`)
  are now `operator_only`. They compare caller-supplied candidate TOML with
  the live config, which holds raw `md5_password` and `tcp_ao.key` values,
  and report whether each field changed. An observer or automation caller
  could replace a `<redacted>` value from `GetEffectiveConfig` with a guess
  and learn from one call whether the guess matched. Weak session passwords
  could be confirmed this way; the comparison also drives restart flags and
  plan tokens, so masking secrets for lower tiers was not an option. The
  authorization layer refuses every caller below `operator_only`; on a
  read-only listener (`sensitive_read` or lower) the handler also refuses
  these methods. `GetEffectiveConfig` and `PreviewConfigRollback`
  (`rbgp config diff --history N`) stay `sensitive_read`. See the
  [gRPC method inventory](docs/reference/grpc-method-inventory.md).
- The native gRPC mTLS listener and the `rbgp` TLS client negotiate TLS 1.3
  with the post-quantum hybrid key exchange `X25519MLKEM768`, falling back
  only to P-384. Sessions where the client actually negotiates the hybrid
  (`rbgp` does; a client that offers both groups but sends a P-384 share
  negotiates P-384) are no longer protected by a classical key exchange
  alone. Signatures, certificates, both groups and the cipher suites
  come from rustls with the aws-lc-rs provider, the rustls default crypto
  stack (one BoringSSL-derived C and assembly codebase, compiled everywhere
  TLS is used). See
  [TLS protocol and key exchange](docs/reference/security.md#grpc-tls-protocol-and-key-exchange).
- Inbound GTSM (`ttl_security = true`, RFC 5082) sessions now hold their TCP
  read arm closed until Linux `TCP_INFO.tcpi_bytes_acked` (Linux >= 4.2)
  advances across the daemon's outbound `OPEN`. Previously, because
  `IP_MINTTL` / `IPV6_MINHOPCOUNT` is installed on the accepted child socket
  after `accept()`, a peer beyond `ttl_security_hops` that pipelined
  `OPEN + KEEPALIVE + UPDATE` into the kernel accept queue before `setsockopt()`
  could reach `Established` and import routes before the hop-count filter took
  effect. With the OPEN-ACK gate, zero pipelined bytes are read or parsed until
  an ACK from the peer passes the child socket's hop-count floor, and stalled
  unverified connections are torn down by the existing `OpenSent` Hold timer
  without probing unread input.

### Added

- `bgp_fib_consecutive_planning_failures` and the example Prometheus alert
  `BgpFibPlanningStalled` warn after three consecutive general FIB planning
  failures. Withdrawn routes can remain installed until planning recovers.
  The alert does not change forwarding or `/dp-readyz`.
- `NeighborService.ListNeighbors`, `NeighborService.ListDynamicNeighbors`,
  `PeerGroupService.ListPeerGroups`, and `PolicyService.ListRejectedRoutes`
  now support additive keyset pagination via `page_size`, `page_token`,
  `next_page_token`, and `total_count`: `page_size = 0` preserves the
  whole-view response (requiring an empty `page_token`), and `page_size > 0`
  returns at most `page_size` rows (clamped to 1,000 and trimmed to ~3 MiB
  encoded size, always keeping at least one row) in canonical order with an
  opaque process-local signed continuation token (`INVALID_ARGUMENT` on
  malformed, cross-RPC, or cross-peer tokens). Keyset pagination has no
  snapshot generation and no `ABORTED` path: a row whose key does not change
  appears exactly once, while a row whose key changes mid-walk (for example,
  an unnumbered neighbor that binds to an address) can be missed.
  `ListRejectedRoutes` selects each page in O(N) inside the session without
  sorting or cloning the rest of the store. `rbgp` CLI, TUI, Birdwatcher
  adapter, and MCP callers now page until `next_page_token` is empty with
  unchanged output.

### Changed

- `rbgp show` and `rbgp monitor` now suggest commands for inspecting peers,
  routes, and events. Human RIB listings with more than 100,000 matching routes
  print one hint on stderr about streaming with `--json-lines` or paging with
  `--limit`.
- Linux EVPN checks live FDB entries for the affected MAC instead of reading
  the entire host FDB before each remote-MAC or peer-sync update. On kernels
  that lack the required FDB or VLAN lookup, it retains the full-dump check.
- Linux EVPN skips L3 ownership dumps after startup discovery when no Type 5 routes are desired and no receipts need cleanup. IP-VRF readiness probes continue.
- When an export-policy reload prepares a group that already serves peers,
  the RIB can build the policy-transition inventory before the commit instead
  of walking the whole table during the commit. Canceling preparation leaves
  those peers on their existing table.
- The gNMI dial-out, MCP, and `rs-config-render` TLS clients now prefer the `X25519MLKEM768` post-quantum hybrid key exchange where the server offers it while keeping classical and TLS 1.2 compatibility for external peers. `rs-config-render` also configures its `rustls` crypto provider explicitly on its HTTP client rather than relying on a process-default provider.
- Upgrade [`rustbgpd-wire` 0.29.0](crates/wire/CHANGELOG.md),
  [`rustbgpd-fsm` 0.16.0](crates/fsm/CHANGELOG.md), and
  [`rustbgpd-rpki` 0.11.0](crates/rpki/CHANGELOG.md) together when sharing wire
  types. VPN FlowSpec callers now pass the address family explicitly. RTR
  clients and the VRP manager now exchange updates through the cache inventory
  attachment.
- While an export-policy reload pre-stages a destination or retires the old
  group table, the RIB applies queued UPDATEs and their route chunks back to
  back and yields once its flush budget is spent, instead of yielding after
  every message or chunk. The budget is the one the ordinary receive path
  uses, but chunks are spaced more loosely: that path still yields after
  every route chunk, while this one runs chunks back to back within the
  budget. Reads are still served between units, and the bound on primary
  work between staging and retirement pages is unchanged. In a 700-member
  route-server reload benchmark, the worst wait for an unrelated update
  during a policy reload fell from 298–371 ms to 216–234 ms in the first
  reload (ratio about 0.65) and varied more in the second, with no change
  in reload completion or peak memory.

### Fixed

- A reload that only clears `admin_down` no longer releases a max-prefix or
  session-crash latch, or resets a peer's crash history. The in-place reload
  path used to enable the peer through the explicit-enable path, dropping both
  latches and the crash record, while a reload that also rebuilt the session
  kept them. A clear on a peer under a dampening capacity block failed the
  reload. Both paths now record the cleared key and leave a held peer
  disabled, with its latch and error in `rbgp neighbor`, until
  `rbgp neighbor <addr> enable`; the reload logs a warning naming that
  command. See
  [Administrative state](docs/reference/reload-matrix.md#administrative-state).
- A BFD handshake that times out before reaching Up no longer tears down a non-strict BGP session. Losing a BFD session that was Up still stops BGP.
- BFD now services every receive socket fairly. A sustained UDP flood to one
  BFD receive socket (single-hop IPv4 or IPv6, or multihop) could starve the
  others, so their healthy BFD sessions hit Detect timeouts and took their BGP
  sessions down with them. Shutdown, reload, configuration changes and timers
  still take priority over received packets.
- A BFD Down that stops BGP in Idle, Connect or Active now withdraws routes retained from the previous session under Graceful Restart or Long-Lived Graceful Restart. Previously those routes could remain selected until the stale timer expired.
- Re-enabling a BFD-coupled peer advances its BFD membership revision so a delayed local `AdminDown` from the prior disable can no longer stop and hold the re-enabled non-strict BGP session (including at a reload policy-walk seam), or leak into a strict peer's new session. Because disabling and re-enabling (even rapidly) now restarts the BFD session under the new revision, strict BFD peers wait for the restarted BFD session to reach `Up` before re-establishing BGP.
- The BLACKHOLE discard worker bounds every kernel route request. If an
  install is not acknowledged, the worker keeps its ownership receipt until a
  fresh route dump establishes the outcome; an unacknowledged delete keeps
  ownership, and an unanswered dump retires the request socket without
  touching owned routes.
- The periodic BMP Loc-RIB statistics query (RFC 9069 stat types 8/10,
  reported once per 60-second tick per `loc_rib`-monitoring collector) is
  built from the Loc-RIB's maintained per-family counts instead of
  walking the entire best-route and VPN tables on every tick. The reply
  is unchanged: the same per-AFI/SAFI counts, field order and zero
  handling as the walk produced.
- With BMP enabled, the periodic per-peer statistics no longer walk every
  advertised route of peers outside update groups. Stat types 15 and 17
  (post-policy Adj-RIB-Out routes, in total and per AFI/SAFI) now come from
  maintained per-family counters, so a large ungrouped Adj-RIB-Out can no
  longer stall route processing once a minute. When that walk outran the
  RIB query deadline, the tick's statistics reports went out without stat
  types 15 and 17 and without the per-family RPKI validation counts.
- `rbgp rib` now rejects malformed `--large-community` values and
  `--origin-asn 0` instead of returning no matches or the whole table.
  Export explanations point to the per-peer best-path command. Root help
  documents the exit codes for lint checks and snapshot diffs, and command
  suggestions point to neighbor and route reads.
- `rbgp policy list` and `get` describe their named TOML policy scope.
  `policy chain show --neighbor` distinguishes an empty assignment from a
  neighbor with no effective policy.
- A closed drain (the peer closes or TCP fails with input left unread)
  miscounted a drained UPDATE that arrived behind a held Enhanced Route
  Refresh boundary pair: the boundaries' local bookkeeping — the `BoRR`'s
  window snapshot and the `EoRR`'s sweep — had not applied, so the UPDATE
  counted against the unswept identities and, near the max-prefix limit,
  tripped a Cease that turned a GR-retentive TCP failure into a latched
  max-prefix teardown. The end could also land on the old window instead
  of the one the held `BoRR` opened. The drain now applies held
  boundaries' local effects in stream order — a `BoRR` before the `EoRR`
  that ends the window it opened — and applies a refresh timeout that
  comes due inside the drain the same way, before counting anything
  decoded behind it; the RIB still receives every boundary message
  unchanged, in stream order. This closes the drain-side gap the live-path fix
  left (only `Admit::All` bypasses the past-hold guard).
- A peer whose Enhanced Route Refresh timed out (Beginning-of-RIB-Refresh
  with no End-of-RIB-Refresh) and whose connection then closed without a
  NOTIFICATION, while its received routes were still waiting for the RIB, no
  longer trips a false max-prefix shutdown. The UPDATEs read from the closed
  connection were counted before the timed-out refresh dropped the prefixes
  the peer had not re-announced, so a peer inside its limit could exceed it.
  The false breach latched the peer down until an explicit enable and sent a
  Cease, so a restarting peer's routes were flushed instead of retained
  through graceful restart. The timed-out refresh is now applied before those
  UPDATEs are counted; a peer still over the limit trips as before.
- A new Beginning-of-RIB-Refresh that is still waiting for the RIB is no
  longer ended by the timeout of the refresh it replaces. Past the
  daemon-wide ingest bound, the old refresh's timeout could be queued behind
  it, and the RIB then ended the new refresh at once and removed the peer's
  routes it had not yet re-announced.
- During a connection collision, a candidate that times out before the peer
  manager finishes promotion now closes instead of establishing alongside the
  current session. A promoted candidate can still establish if its activation
  command is lost.
- Rejected configs now name the checked file even without a line span; a
  mistyped `families`/`required_families` entry names the neighbor or peer
  group and field with the offending line, not `invalid policy entry`.
- `--migrate-config` now resolves relative `rpol_files`, `rpol_roots` and
  dataset paths from the directory of the spelled config path, the same
  lexical base boot uses, instead of the canonicalized target's directory.
  A config reached through a symlink with its policy files beside the
  symlink migrates instead of failing source validation, and a layout that
  only resolves beside the target is refused as boot refuses it. The write
  side is unchanged: the migrated file still replaces the real target and
  the symlink is preserved.
- Static IPv6 link-local neighbors whose configured `interface` does not exist
  yet at daemon startup are now deferred with a warning instead of exiting the
  daemon, allowing numbered and resolvable peers to come up while the deferred
  peer retries and follows the interface by name once it appears (preserving
  opt-in Capability 77, rebuilding next-hop scope and the export encoder
  profile on activation, and surviving hot updates while absent). Link-local
  neighbors with BFD enabled still require their interface at startup, and
  SIGHUP / `AddNeighbor` continue to require a resolvable interface for new or
  replaced sessions
  ([scoped neighbor identity](docs/reference/configuration.md#scoped-neighbor-identity)).
- `rbgp doctor` now reads the daemon's config path past the value of
  `--runtime-state-dir`, `--diff` and `--init-config`. With the packaged
  systemd unit, `daemon.config_freshness` compared the runtime state directory
  with the config marker, so the check stayed yellow on every packaged install
  and could hide a real unapplied edit.
- `rbgp doctor` skips the `state_dir.*` checks and the `crashes.recent` sweep
  for a remote TCP daemon instead of inspecting the CLI host's disk. Human
  output prints one `skip` line and the JSON report records
  `sections.crashes` as skipped; run doctor on the daemon host for those
  checks. Doctor's state-dir text no longer says MRT dumps write there; they
  go to `[mrt] output_dir`.
- `rbgp doctor` checks what the daemon will actually use. With the daemon
  down, `bgp.listener` test-binds each `[global].listen_addresses` entry
  instead of only `0.0.0.0`, so an address not assigned on the host is red
  rather than green while the daemon exits at startup.
  `state_dir.writable` applies the daemon's startup rule for the runtime
  state directory (a directory, not a symlink, owned by the daemon user, not
  writable by group or others) for the verified local daemon's user, plus
  owner read, write and search permission, instead of asking whether the
  invoking user can write it; run as root or as the daemon user, it no
  longer passes a directory the daemon refuses. A regular file or a dangling
  symlink at the path is red rather than reported as not yet created. A
  read-only mount is red, a relative path resolves against
  the daemon's working directory, and a daemon under another root directory
  skips the state-dir and crash checks with "run doctor inside the daemon's
  mount namespace".
- `rbgp doctor` names a max-prefix or session-crash latch holding an unbound
  interface-only neighbor down as `interface_only.<if>.session`, with
  `rbgp neighbor <if> enable`, instead of saying the session starts when the
  link comes up. A max-prefix restart countdown stays a yellow timed hold.
- A failed doctor collection RPC is now a `collect.<source>` check naming the
  RPC and the missing evidence, so the JSON `ok` field no longer reads `true`
  beside a partial report. See
  [Support bundles](docs/reference/operations.md#support-bundles-and-triage-checks-rbgp-doctor).
- Configuration validation now rejects a dynamic neighbor range or an explicitly
  IPv4-unicast-only peer group when `disable_ipv4_unicast = true` leaves no
  family to negotiate. Previously the configuration passed `--check` but peers
  using that empty family set could not establish a session. The
  `AddDynamicNeighbor` RPC now refuses such a range too.
- `SetNeighborImportChain` and `SetNeighborExportChain` now reject an empty
  `policy_names` with `INVALID_ARGUMENT` and change nothing. Previously the
  call returned OK, persisted the change, and also deleted the neighbor's
  inline import or export policy, so the neighbor fell back to its peer-group
  or global chain, or to no policy. `rbgp` already refused an empty list.
- An eBGP session over IPv4 transport that negotiates Extended Next Hop for
  IPv4 unicast, with no `local_ipv6_nexthop`, now advertises IPv4 unicast
  routes with the local IPv4 address as the classic `NEXT_HOP` instead of
  withholding every one of them for lack of an IPv6 next hop. rustbgpd
  advertises Extended Next Hop whenever both unicast families are configured,
  so two dual-family rustbgpd peers hit this by default. Scoped link-local
  sessions still need a usable IPv6 next hop.
- Cut peak transient memory during bulk EVPN runtime redefines by making
  `DecomposedPlan` materialize step candidates lazily one at a time instead of
  holding all R full-model candidate clones in memory simultaneously (end-to-end
  apply still materializes and diffs one candidate per step).
- Compared unchanged Ethernet Segments by ESI rather than declaration order in
  the EVPN runtime plan decomposer so bulk redefines with unchanged segments
  declared in non-ascending ESI order succeed instead of failing on a spurious
  trailing no-op step.
- Linux EVPN bounds request waits for single-destination, peer-sync and flood
  FDB entries. After a lost write acknowledgement, the reconciler checks a
  complete FDB dump before issuing dependent writes. If only the VXLAN
  forwarding leg was repaired, confirming it does not claim the bridge
  entries. Replacing the request socket leaves multicast observations
  connected. L3, FDB nexthop-group programming and raw nexthop requests
  are unchanged.
- An `[[evpn_ip_vrfs]]` `table_id` equal to a `[[fib_tables]]`
  `table_id` is now rejected at config load and by runtime
  `SetFibTable` staging, with the same diagnostic style as the
  existing managed-VRF collision check. Previously an unmanaged
  EVPN IP-VRF could share a kernel table with a FIB table: both
  writers install routes with `RTPROT_BGP` and metric 0, so
  whichever side installed first kept the row while the other
  silently withheld, and a dump-to-apply race could overwrite rows.
- EVPN Type 5 origination and `ListIpVrfs` / `GetIpVrf` readiness reporting now validate `IpVrfStatus::Ready` against the active IP-VRF's `table_id`, `local_vtep_ip`, and `router_mac`, preventing a stale `Ready` verdict from authorizing premature Type 5 advertisement after a live `router_mac` or `local_vtep_ip` redefinition while RD/RT-only redefinitions continue replaying immediately.
- Linux EVPN no longer withdraws owned forwarding entries when the link
  inventory for the L2 readiness probe cannot be read. A successful probe
  that finds the configured device missing still triggers cleanup.
- Linux EVPN now limits IP-VRF probes, route observations and L3 adoption
  dumps to 30 seconds each. An incomplete dump does not publish a partial
  inventory. If a readiness probe fails, the daemon leaves installed L3
  routes, neighbors and FDB entries in place until it can check the VRF
  again. Replacing the request socket leaves multicast observers connected.
- Linux EVPN now withdraws stale Type 5 resolution rows after a table move followed by a VRF rekey. It also retires unused nexthop groups when a route changes router MAC or an adopted FDB row is replaced, without deleting the replacement.
- Linux EVPN L3 cleanup remembers which IP-VRF installed a neighbor after
  the last route using it is withdrawn. Retries and shutdown leave a
  replacement row alone rather than deleting it using the old address or
  interface index. Moving a VRF to a new route table no longer makes
  forwarding wait for cleanup of the old table. If the daemon cannot
  verify the original device, it leaves the rows untouched, including
  at shutdown. A complete link inventory that confirms the device is gone
  retires its receipts without sending deletes. Editing a VRF's router
  MAC or local VTEP no longer strands cleanup of rows installed under the
  previous values: the delete is authorized by the device's unchanged
  table, VNI and VRF association, while readiness still reports the
  mismatch until the kernel is reprogrammed.
- Withdrawing an all-active route leaves its L3 nexthop group in place
  while the route still depends on it. Cleanup checks the observed group
  ID before removing an FDB row and leaves replacement rows alone.
- Linux EVPN adoption dumps retain the observed neighbor MAC and the remote
  VTEP address of single-destination L3VXLAN FDB entries. The rules for
  adopting or removing entries are unchanged.
- An EVPN ROUTE-REFRESH could reset the requesting session with a Cease
  (Administrative Reset). This happened when, with `slow_peer_isolation`
  enabled, the peer was flagged slow and then rejoined its update group while
  a whole-table update was still queued, and the refresh arrived after that
  update drained but before the next resync. A refresh that arrived while an
  initial EVPN End-of-RIB was still owed was deferred and not affected. The
  refresh is now answered from the group's table.
- An explicit `match_evpn_route_type` outside the supported range
  1-6 (including 0) is now rejected at load: `SetPolicy` returns
  `INVALID_ARGUMENT` naming the field and value, and TOML config
  returns `InvalidPolicyEntry`. Previously such a term compiled to a
  condition that could never match, silently disabling the policy
  term. Unset still means no route-type condition.
- Linux EVPN keeps the Router-MAC forwarding entry when a Type 5 route
  changes from one remote VTEP to an all-active nexthop group.
- Export `set_next_hop` / `.rpol` `set next-hop` now rejects bindings reaching
  EVPN (`l2vpn_evpn`, for both `"self"` and explicit IP addresses) and rejects
  `set_next_hop = "self"` where it can reach RTC (`rtc`) or BGP-LS (`linkstate`,
  `linkstate_vpn`) at startup, reload and API commit, while keeping explicit IP
  overrides working on RTC and BGP-LS. Policy evaluation and explain share the
  same per-family rule, so EVPN never rewrites a route's VNI/label-bound next
  hop and explain no longer reports an inapplicable `"self"` action on EVPN,
  RTC or BGP-LS routes
  ([configuration reference](docs/reference/configuration.md#route-modifications-set-actions)).
- The Linux `[[fib_tables]]` worker no longer waits indefinitely for a kernel
  reply or reports an unacknowledged route change as successful. It checks
  the kernel table on a new connection before retrying.
- `ListFibRoutes` page tokens now bind every request filter, not just a
  scoped peer selector: resuming a paged listing with a changed
  `table_name`, `state`, `reason`, prefix, peer address or peer
  interface filter returns `INVALID_ARGUMENT` instead of silently
  returning rows at the previous query's offset. Tokens also carry the
  process-local integrity tag the other paged RIB reads use, so a
  forged or pre-restart token is rejected. The FIB status snapshot has
  no generation to fence, so a snapshot change between pages is still
  not detected.
- FlowSpec wire decoding now rejects multi-octet DSCP (type 11) and IPv4 fragment (type 12) operands as malformed (RFC 8955 §4.2.2.11, §4.2.2.12), masks unused DSCP upper bits (`& 0x3f`) and IPv4 fragment reserved bits (`& 0x0f`) on decode, and always encodes types 11 and 12 as single-octet operands with reserved bits cleared.
- Bounded per-stream queued output on gNMI `Subscribe` (`POLL`, `STREAM SAMPLE`,
  and `STREAM ON_CHANGE` heartbeats, including dial-out) by pausing renders
  once queued output reaches 1 MiB of encoded protobuf bytes or fills the
  16-message channel. A render starts while queued bytes are below 1 MiB and
  the channel has space (bounding queued output to just under 1 MiB plus one
  full render), and missed periodic ticks coalesce into one fresh render on
  recovery instead of pinning up to 17 rendered snapshots per stalled stream.
- After a graceful restart, rejecting a re-announcement now withdraws the
  matching stale route before End-of-RIB. Previously, a route rejected by
  import policy or protocol checks could remain selected until End-of-RIB or
  stale-route expiry. Retained routes still do not count against the new
  session's max-prefix limits.
- A Graceful Restart peer that reconnects while its old session still looks
  Established is no longer refused until the old session times out. When the
  old session negotiated Graceful Restart and the new connection's OPEN
  carries the capability, the old connection is closed without a
  NOTIFICATION, its routes are kept stale as for a lost connection, and the
  new session takes over, as RFC 4724 §4.2 requires. This affects peers that
  restart without closing their TCP connection (a fast reboot, a VM restart,
  or a lost RST), especially with TCP-AO, where the old session previously
  lasted until its hold time expired. Other reconnects to an Established
  session, including any from a `[[dynamic_neighbors]]` member, are still
  refused. See
  [RFC implementation notes](docs/reference/rfc-notes.md#42--procedures-for-the-receiving-speaker).
- Count mTLS as authentication and transport encryption when selecting the
  non-loopback gRPC TCP startup warning and startup summary label (`(mTLS)` /
  `(mTLS + token auth)`), so mTLS listeners no longer log "without
  authentication" or "no transport encryption".
- Allow `BGP_EVENT_TYPE_STREAM_LAGGED` with `EVENT_CATEGORY_POLICY` in
  `EventService.WatchEvents` and `rbgp events watch` filter validation to match
  the in-band lag signals emitted by policy and dataplane-summary streams.
- During graceful-restart selection deferral, a batched export-policy change no longer assumes a reconnected peer received its group's old routes when the peer's admission proof was refused. The peer recovers against its own admitted routes instead of sending spurious withdrawals or retaining a stale advertised-route count.
- A frame admitted past a fleet-wide RIB ingest hold while an Enhanced
  Route Refresh boundary was still held for the RIB could miscount
  max-prefix on the live path: with a `BoRR` held, the UPDATE's
  identities landed behind the boundary's RIB snapshot, so the local
  sweep forgot what the RIB kept and undercounted; with an `EoRR`
  held, the UPDATE counted identities the sweep was about to remove
  and could trip max-prefix that in stream order would not trip. The
  past-hold guard now holds back non-liveness frames while any same
  session refresh boundary (BoRR, EoRR or a timed-out window's
  correction) is queued, so a boundary's local bookkeeping applies in
  RIB stream order before the frame is counted.
- On Linux, sessions that negotiate zero hold time use TCP keepalive to
  detect a lost idle path in about 120 seconds. Stalled writes remain subject
  to `send_hold_time`. Non-zero hold times and `min_hold_time` are unchanged.
- On an ordinary close, rustbgpd stops draining queued updates after 250 ms
  and sends the closing NOTIFICATION. A write still pending after 450 ms is
  abandoned without appending to a possibly partial frame, even when
  `send_hold_time = 0`.
- After an import policy change commits, a disconnect no longer keeps routes
  under GR or LLGR if the peer still owes a replay under the new policy. This
  includes a refresh queued but not yet completed, and one deferred after a
  state query timed out. For a peer without Enhanced Route Refresh, a drop
  within five minutes of sending the refresh withdraws all its routes; after
  that, retention resumes unless the peer sent no UPDATE for a family with
  routes during its window. This applies to catalog and named-set edits that
  change the peer's import policy. Basic refresh assumes replay finished;
  Enhanced Route Refresh sweeps routes the peer did not resend.
  If a collision failback requests the same family while a basic import
  refresh is already queued, the peer receives one request.
  `bgp_messages_sent_total{type="route_refresh"}` counts it once at admission.
  See the [reload matrix](docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
- If a peer accepts an import policy change and disconnects before the change
  commits, commit withdraws the connection’s Graceful Restart routes when any
  required Route Refresh request still awaits dispatch. Rolling back the
  change leaves those routes in place.
- The injection API now refuses inputs it used to accept but could not
  advertise as sent, with `INVALID_ARGUMENT` before any change.
  `AddFlowSpec`, `AddLeasedFlowSpec` and `AddGuardedFlowSpec` refuse a
  negative or NaN traffic rate, typed or raw (previously encoded as 0,
  which discards all matching traffic), a second `traffic_rate`,
  `traffic_rate_packets`, `traffic_action` or `traffic_marking`, and an
  identical action given twice; distinct `redirect` and `redirect_ip`
  values may still repeat. A FlowSpec component value wider than its field
  (for example `ip_protocol` above 255, a port above 65535, DSCP above 63,
  or an IPv4 fragment value with bits outside `0x0f`) is refused by those
  adds and also by `DeleteFlowSpec`, `DeleteGuardedFlowSpec` and
  `ListFlowSpecExportDispositions`, and gives an error entry in
  `BatchListFlowSpecExportDispositions`. `AddPath` and `AddLeasedPath`
  refuse AS 0 in `as_path` (RFC 7607). Every add RPC, leased and guarded
  forms included, and `AddEvpnRoute` refuse a route whose complete UPDATE
  exceeds 65535 octets, measured with 4-octet AS encoding and without
  Add-Path; such routes were previously stored but never advertised. A
  2-octet-AS or Add-Path peer, and what export adds per peer such as a
  prepended AS or LOCAL_PREF, remain per-peer export results. `rbgp flowspec add` now refuses a repeated `--action`
  of the same type other than `redirect`.
- An IPv4 unicast route that needs the session's own IPv4 next hop (the eBGP
  rewrite, next-hop self, or an injected next-hop-self route) is no longer
  sent with the router ID as `NEXT_HOP` on an IPv6-transport session without
  Extended Next Hop, where the session has no local IPv4 address. The route
  is withheld from that peer, a copy already advertised is withdrawn, and the
  refusal is counted in
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}`, a new
  reason value. Routes with an export-policy IPv4 `set_next_hop`, and routes
  that keep a third-party IPv4 next hop (iBGP, route-server clients), are
  still sent. `rustbgpd --check` warns about eBGP neighbors on IPv6 transport
  that carry `ipv4_unicast`. See the
  [configuration reference](docs/reference/configuration.md).
- With Extended Next Hop negotiated, next-hop self and injected
  next-hop-self IPv4 routes now use `local_ipv6_nexthop` when it is set, as
  the eBGP rewrite already did, instead of the session's socket address.
- Unrecognized optional attributes and the BGP-LS Attribute are now
  propagated with the four low flag bits cleared, as RFC 4271 §4.3 requires,
  even when the upstream set them.
- An export policy that sets an IPv6 next hop (`set_next_hop` or `.rpol`
  `set next-hop`) on an IPv4 unicast route toward an ordinary eBGP peer
  without Extended Next Hop now sends the local address as `NEXT_HOP`, the
  default for that peer. It sent the route's received next hop instead, which
  is usually not reachable from that peer, while the export warning said the
  default was used. iBGP and route-server-client peers still keep the stored
  next hop, and with Extended Next Hop the IPv6 value is still sent in
  `MP_REACH_NLRI`.
- Refuse dynamic neighbor ranges and neighbor addresses whose authentication
  a plaintext or MD5 listener cannot honor. IPv4-mapped IPv6 neighbor
  addresses and `[[dynamic_neighbors]]` prefixes are rejected (`IPv4-mapped
  IPv6 prefix "::ffff:192.0.2.0/120" is not usable; use the IPv4 form
  192.0.2.0/24`), a host-length range equal to a static neighbor's address is
  rejected because its kernel key would shadow the neighbor, and an MD5 or
  TCP-AO range that intersects `fe80::/10` is rejected when an interface-only
  neighbor exists, since that neighbor's unsigned inbound SYNs would be
  dropped without a log.
- A peer whose OPEN carries a structurally malformed ORF capability
  (RFC 5291 per-family blocks that end inside a header or overrun
  their ORF-Type/role count), or a non-empty value in a capability
  that is defined with a zero-length one (Route Refresh, Enhanced
  Route Refresh, Extended Messages, Link-Local Next Hop), now gets an
  OPEN Message Error / Unspecific NOTIFICATION instead of a session
  that silently ignores the capability. Previously the malformed ORF
  negotiated nothing, so the peer's later ORF ROUTE-REFRESH fell back
  to sending it the unfiltered table.
- If the RIB refuses a peer's entire first IMMEDIATE outbound route filter
  for exceeding the 4096-entry limit, the family stays gated. Previously
  the peer received the unfiltered table. It now gets only End-of-RIB (at
  PeerUp, or at the 60-second cap for a GR restarter or stale-holding helper).
  A plain ROUTE-REFRESH or an accepted IMMEDIATE filter within the limit
  releases the routes. Look for the entry-limit warning and
  `bgp_orf_capacity_rejections_total`.
- Added `--runtime-state-dir /var/lib/rustbgpd/%i` and
  `ExecStopPost=-... --release-core-isolation --runtime-state-dir /var/lib/rustbgpd/%i`
  to `examples/systemd/rustbgpd@.service` so templated instances release EVPN
  core-isolation links on exit just like `rustbgpd.service`.
- Prefixed the core-isolation `ExecStopPost=-` hook in both `rustbgpd.service`
  and `rustbgpd@.service` so a helper failure after a clean `rbgp shutdown`
  (or external `SIGTERM`/`SIGINT`) is recorded in the journal and retained in
  the receipt instead of triggering `Restart=on-failure` on the stopped daemon.
- Changed `/etc/rustbgpd` in native `.deb` and `.rpm` packages from
  `0750 root:rustbgpd` to `0750 rustbgpd:rustbgpd` (owned by the service user,
  with no group or other write) so both runtime config-mutating RPCs and
  commit-confirmed v3 journal writes (`Directory::validate_private()`) work out
  of the box without manual `chown` and survive `dnf upgrade` / `apt-get
  upgrade`.
- `SetPeerGroup` and `rbgp peer-group set --from-file` no longer turn omitted
  or empty `families` into an explicit IPv4-only list. Editing another group
  setting preserves IPv6 unicast for IPv6 members that inherit their families.
- A `SetPeerGroup` edit applied to members in place no longer fences runtime
  recovery, which ends in exit 70, when a member refuses the change before it
  takes effect. A refusal by the first member returns `FAILED_PRECONDITION`
  with no effect; a refusal by a later member, after every earlier member was
  restored, returns `FAILED_PRECONDITION` with the
  [fully-compensated marker](docs/reference/api.md#error-taxonomy). Only a
  failed restore, or a member failure that may have partly applied, still
  fences.
- A rolled-back in-place `SetPeerGroup` edit or reload now puts back a restored
  member's max-prefix restart countdown with its original deadline. Before, a
  rolled-back edit that removed `max_prefix_restart_seconds` left a latched
  member with no automatic restart, and one that changed the duration
  restarted the countdown from the rollback.
- With `honor_blackhole` on, a `BLACKHOLE` community added by EBGP import
  policy (for example, `set_community_add = ["BLACKHOLE"]` translating a
  customer's blackhole community) now gets the implicit tail's
  `NO_ADVERTISE`. The tail previously matched only received communities, so
  such a route could install a local discard and still be exported to every
  peer with `BLACKHOLE` and no scope. `honor_graceful_shutdown` likewise now
  sets `LOCAL_PREF` to 0 on a policy-added `GRACEFUL_SHUTDOWN`. Both tails
  read the received communities plus earlier import policy's adds; an add
  that a later policy removes does not count, and an operator remove still
  cannot hide a received marker. `rbgp policy explain` and policy dry runs
  follow the same rule. See
  [`honor_blackhole`](docs/reference/configuration.md#honor_blackhole--rfc-7999-receiver-scoping).
- During RFC 4724 selection deferral, a new host RTBH route could wait for
  the release before reaching a peer in update-group recovery fallback with
  a `peer_limit` or `daemon_limit` cause, after that peer reconnected and
  this daemon withdrew an earlier RTBH route from it. The withdrawal left
  the peer's admitted-route count one too high, so the daemon could no
  longer prove the new route absent. Withdrawing a route this daemon
  originated now updates the count exactly. Any other change the daemon
  cannot count exactly marks the count unknown, and a new RTBH route then
  waits for the release, as before.
- Close four read/control gRPC contract gaps: `RibService.ListBestRoutes` now
  rejects a non-empty `neighbor_address` with `INVALID_ARGUMENT` instead of
  silently returning global best routes; `EventService.ListEvpnEvents` bounds
  `limit = 0` and larger limits to 256 events and a 3 MiB encoded byte budget
  per page (always returning at least one event) with additive signed,
  process-local `page_token` / `next_page_token` paging (`rbgp events evpn
  --all` pages to completion in chronological order so wide route-target lists
  stay below the 4 MiB gRPC message limit); `docs/reference/api.md` and
  `proto/rustbgpd.proto` document that `EventService.WatchEvents` rejects
  non-unicast `afi_safi` values (EVPN, BGP-LS, FlowSpec) with
  `INVALID_ARGUMENT`; and `ControlService.TriggerMrtDump` enforces a 30-minute
  server-side deadline (`DEADLINE_EXCEEDED`) that cancels unfinished queued or
  in-flight dumps while leaving already-published files committed.
- A neighbor re-added under its existing RIB peer by a reconfigure, a config
  transaction or its replay, a SIGHUP reload, a reload generation or a
  rollback restore now names the session it replaces and waits for that
  session's end. When the old session's shutdown ran out its bound behind a
  full RIB mailbox and was aborted, the new session's `PeerUp` could reach
  the RIB before the old session's `PeerDown`. The RIB then kept the dead
  session live beside the new one, could keep its routes during graceful
  restart retention, and could fail the new session's registration over to
  it when the new session ended.
- Reloading a session-reset setting or changing the import chain of a disconnected neighbor withdraws the routes still held for its previous session under Graceful Restart or LLGR. An unchanged reload leaves retention in place. A reload while the neighbor is Established keeps the routes its own graceful stop retains; reloading again before it reconnects withdraws them.
- Retained dynamic neighbors and interface-only (unnumbered) neighbors no
  longer lose graceful-restart retention when a previous session's restart
  end was still waiting for the daemon-wide ingest bound. Previously, the
  retention check could reach the RIB before that held restart end and find
  no retained routes: for a retained dynamic neighbor that went idle, this
  allowed early eviction at `dynamic_neighbor_limit` or deletion when the
  local hold lapsed; for an interface-only neighbor whose reconnect failed
  its handshake before router-advertisement expiry, this released its
  link-local binding and purged routes graceful restart would have kept.
  Both retention checks now wait, within their existing bound, for the
  earlier session's held messages to reach the RIB; a check that runs out
  retries and keeps the retention or binding.
- Grouped RT-Constrain peers now gate VPNv4/VPNv6 advertisement, explain, and membership-change deltas on each route's received (pre-policy) Route Targets, matching private peers so export policies that add or strip Route Targets no longer flip a peer's advertised set across regrouping or slow-peer isolation.
- RPKI route-origin validation (RFC 6811 §2) now validates iBGP-learned and
  locally injected routes with an absent or empty `AS_PATH` (such as
  iBGP-originated, route-reflector client, and locally injected prefixes)
  against the speaker's own local ASN instead of always returning `NotFound`.
  Empty or absent `AS_PATH` routes received over eBGP (such as from an
  eBGP session exempt from the first-AS check) never map to the local ASN and
  instead validate with origin `NONE` (`Invalid` when covered by any VRP,
  `NotFound` otherwise). Policy `route.origin-as` (`RouteContext.origin_asn`)
  remains unchanged (`None` for absent or empty paths).
- `max_records_per_cache` above the 4,000,000-record default now raises
  the RTR client's per-transaction record cap with it, instead of being
  silently capped at the default: a cache configured for 5,000,000
  records previously had a 4,000,001-record transaction refused with
  `TransactionLimit`. The wire-byte budget (256 MiB) still backstops
  the raise, and how early it binds depends on the PDU mix: at most
  22M records fit in it (the 12-byte ASPA withdrawal PDU, the
  smallest), and larger PDUs hit it sooner (8.4M of the 32-byte IPv6
  Prefix PDU), so a 9M-record transaction can still fail on bytes
  with a 10M cap.
- Runtime `AddNeighbor` refuses with `FAILED_PRECONDITION` when a
  `[[dynamic_neighbors]]` range whose peer group applies `md5_password` or
  `ttl_security` covers the address. With MD5 the failure changes from
  `INVALID_ARGUMENT` (a config-shape rejection) to `FAILED_PRECONDITION`
  (restart required) with a message naming the covering range; with GTSM the
  add changes from accepted, silently inheriting the range's TTL floor until
  the next reload, to refused. Add the neighbor through the config file and
  SIGHUP instead.
- The per-peer event counters behind the `increase(...) > 0` alerts are
  now seeded at 0, so a series born by its first event still pages:
  `bgp_send_hold_expirations_total` and `bgp_max_prefix_exceeded_total`
  at peer provisioning, and the RIB-written
  `bgp_outbound_route_drops_total` when the RIB binds a session's
  source context. `increase()` cannot see the increment that creates a
  series, so a peer's first send-hold expiry, max-prefix breach, or
  outbound drop previously never paged; only later events did. Seeded
  series are removed with the peer's other metric series when it is
  deleted, and re-seeded for a new session at the same address.
- Apply a peer-group `md5_password` or `ttl_security` change on the SIGHUP
  sequential route instead of settling known-partial at `peer_group.change`
  with the listener already switched. If a later step fails, the reload now
  reconciles the listener's inbound MD5/GTSM inventory with the partial
  runtime it adopts (the pre-reload set unless an earlier applied step moved
  it) before settling; a reconciliation whose acknowledgement is lost fences
  as `known_divergence` rather than claiming a clean rejection.
- Sessions serve queued operator reads and route refresh requests between
  outbound slices. Import-policy explanations and rejected-route listings
  no longer wait for an entire shared export encode to finish.
- On a shared VXLAN device, Linux EVPN uses the port's VLAN-to-VNI mapping to identify the bridge leg of a remote MAC. It preserves a master-only entry unless the kernel reports the BGP protocol stamp, and leaves a MAC untouched if either leg belongs to another writer. Nexthop cleanup preserves groups still referenced by kernel FDB rows and the members of surviving groups.
- If a tracked MAC loses its VXLAN forwarding row, Linux EVPN restores that row without taking ownership of the remaining bridge entries. Withdrawal removes only the restored row.
- The `tcp_ao.algorithm` config error now lists the accepted
  algorithms from the transport parser itself instead of a duplicate
  hardcoded list, so the two can never disagree; if they ever had, the
  daemon would have panicked at load or accept time instead of
  rejecting the config. The rejection message text changed slightly:
  `unknown algorithm "x", expected one of: hmac(sha1), hmac(sha256),
  cmac(aes128)`.
- The `rbgp top` route explorer now pages the live table (`live_paging`), so
  `n` and `p` keep working when the Best, Received or Advertised table changes
  between keypresses. Previously each continuation was fenced on the table
  version, so on a busy route server or reflector the next page returned
  `ABORTED`, the explorer restarted at page 1 once and then showed an error.
  The status line now labels the count `table now` (the table's size when the
  page was served) and the version `version`. Against an older daemon the
  explorer keeps the fenced behavior. See the
  [route explorer](docs/reference/operations.md#live-dashboard) notes.
- A grouped BGP peer that is up to date for IPv6 unicast can receive IPv6 changes during an IPv4 graceful-restart selection hold, even when the RIB cannot reserve its admission proof. The same applies with the families reversed. This applies only to unicast-only updates. A batch carrying VPN, labeled, FlowSpec, EVPN or another route family still marks the peer dirty; further unicast changes then wait for release.
- A peer that advertises Multiprotocol only for families rustbgpd does not
  support no longer gets IPv4 unicast by default. Its OPEN is refused with
  Unsupported Capability, as for any other family mismatch.
- Ignored classic IPv4 body NLRI announcements, body withdrawals, and
  empty-UPDATE End-of-RIB markers on sessions that did not negotiate IPv4
  unicast (such as IPv6-only or `disable_ipv4_unicast = true` sessions),
  emitting a bounded inbound warning without resetting the session and still
  resetting the hold timer on ignored empty UPDATEs.
- Config transactions (`ApplyConfigTransaction` and the gNMI Set bridge) now
  refuse BFD membership additions, edits, removals, and BFD peer-group
  reassignments on interface-only (`interface = "..."`) neighbors, matching
  addressed neighbors. Previously, `bfd_member_attachments_changed` inspected
  addressed neighbors only, so transactions persisted the edit without updating
  or removing the bound BFD session. Apply interface-only BFD changes via
  SIGHUP reload ([reload matrix](docs/reference/reload-matrix.md)).
- An interface-bound IPv6 link-local session now accepts the 32-byte
  `[::, fe80::x]` next hop that BIRD sends by default when no global address
  exists, for IPv6 unicast and for IPv4 unicast over Extended Next Hop,
  without the Link-Local Next Hop capability (BIRD does not implement it).
  Such routes used to be treated as withdrawn and counted as malformed while
  the session stayed up. The route is imported with the link-local next hop
  on the session's interface, and `::` is never exported. A bare `::`, `::`
  with a non-link-local second address, and the same form on a global
  session are still treated as withdrawn. See the
  [RFC 4760 notes](docs/reference/rfc-notes.md#rfc-4760--multiprotocol-extensions-for-bgp-4).
- VPNv6 (`AFI 2 / SAFI 128`) `MP_REACH_NLRI` decoding now rejects a 12-octet RD + IPv4 next hop as malformed (RFC 4659 §3.2.1 requires 24 or 48 octets; RFC 7606 §7.11 resets the session with NOTIFICATION 3/9), while VPNv4 (`AFI 1 / SAFI 128`) continues accepting 12-, 24-, and 48-octet next hops.
- Routed `EventService.WatchEvents` session and policy subscription admission
  through the peer manager's operator-read lane (`SubscribeSessionEvents` and
  `SubscribePolicyEvents`) instead of the ordinary command queue, preventing
  2 s `DEADLINE_EXCEEDED` admission failures while a long reload or policy step
  occupies the ordinary lane.
- A SIGHUP whose TCP-AO edit is pinned to the live startup snapshot no longer
  silently reverts unrelated hot-applied changes. `[global]`
  `dynamic_neighbor_limit` changes now apply on the same reload. A pinned
  neighbor keeps every co-edited field (admin state, description, prefix
  limits, GTSM, `bfd`, ...) and a pinned dynamic range keeps its description,
  peer group, remote ASN and `bfd`, while only `tcp_ao` and the neighbor's
  `md5_password`/`peer_group` authentication boundary stay at their live
  values. Previously the whole `[global]`, neighbor or range record was
  restored to the running snapshot, so an operator who changed the dynamic
  admission cap during accept churn was ignored with only a TCP-AO restart
  notice.

### Documentation

- The stale-route retention guide in `operations.md` now names every
  path that delivers a BFD Down while BGP is pre-OPEN — a BFD failure
  on any coupled peer, plus the strict-only configuration paths: an
  unacknowledged BFD reload, a link-local BFD scope move, and a peer
  newly made strict while BFD is not Up — and states that the resulting
  retention withdrawal is owner-checked: if a newer session has taken
  over the retention, the end is discarded and the newer session's rows
  stay.
- The [`--check` warning list](docs/reference/operations.md#config-validation)
  now includes the warning for `ipv4_unicast` toward eBGP neighbors on IPv6
  transport. The best-path module documentation no longer says that
  unconditional MED comparison matches GoBGP's default; GoBGP compares MED
  that way only with `always-compare-med` set.
- The settlement watchdog guide now gives the correct `rbgp config diff`
  exit codes for lost-reply recovery (1 means differences remain, 2 means
  the diff failed) and states which state a sequential known-partial
  reload leaves where: the runtime snapshot and gNMI dial-out targets take
  the partial runtime, while the config bridge, persister and per-peer
  `log_level` take the candidate file. The
  [reload matrix](docs/reference/reload-matrix.md) now says an over-limit
  `max_prefixes_out_*` edit on the sequential route settles a known-partial
  receipt instead of abandoning the reload.
- [Known issues](docs/reference/known-issues.md#open-issues) now
  states that a receiver resynced inside a post-restart EVPN selection
  hold continues to have later resyncs, operator soft refreshes and peer
  route refreshes served for its other families while its EVPN rebuild
  waits for the release; only a receiver evicted by the owed-row cap or
  cursor overflow stays unserved for every family for the rest of the
  hold.
- Aligned the shipped examples, lab, and alert guidance with actual
  behavior: the systemd container unit bounds its best-effort image pull
  with `timeout 60` inside an explicit `TimeoutStartSec=2min` (a stalled
  registry previously failed the whole start under systemd's default
  timeout despite the `-` prefix); the deployment preflight shows the
  `--cap-add=NET_RAW` it needs when interface-only neighbor discovery is
  configured (its raw-socket probe exits 1 under `--cap-drop=ALL`
  otherwise); the `BgpMaxPrefixNearLimit` alert now states the
  consequence by the peer's configured max-prefix action (only Shutdown
  sends Cease; Block and Warning keep the session up); the `labs/rr`
  route-reflector config declares an explicit epoch-1 RFC 8212 posture
  so `--check --strict` exits 0; and the ddos-mitigation example comment
  no longer claims a next-hop match its import chain does not make.
- During RFC 4724 selection deferral in an IPv4 or IPv6 unicast family, a
  new RTBH route can wait for the release before it reaches a peer in
  update-group recovery fallback with a `peer_limit`, `daemon_limit` or
  `allocation_failure` cause, after this daemon has advertised that peer
  routes learned from other neighbors in the family: a non-host RTBH route
  waits, and so does a host RTBH route when one of those routes is a host
  route. The route arrives late, never wrong. `rbgp doctor` now names this
  case on the peer's `outbound_resync` check when the deferred family is one
  the peer negotiated, and
  [operations](docs/reference/operations.md#update-group-recovery-fallback)
  and [known issues](docs/reference/known-issues.md) document it.
- The hosting-provider example config and its
  [use-case guide](docs/explanation/use-cases.md) no longer claim that
  `[rpki]` stops rustbgpd from announcing prefixes it cannot prove it holds.
  RTR caches only mark each route's origin validation state; an import or
  export policy that matches `route.rpki` decides what is rejected. The
  [rpol language reference](docs/reference/rpol-language.md) now says `;`
  is accepted only after a `let` binding, an `apply` call, a `default-action`
  or an action, and that a test without `peer { local-as }` pins
  `prepend as self` as `error absent-prepend-operand`, not `reject`.
- The `evpn_ip_vrf_origination_suppressed_total` documentation, metric help
  text, and operations reference now list all three emitted reasons —
  `not_ready`, `family_mismatch`, and `invalid_overlay_index` — which the
  daemon already emits when an ESI overlay index is required but missing.
- Corrected operator reference claims that disagreed with the code. The
  [`[managed_netdevs]`](docs/reference/configuration.md#managed_netdevs)
  example now passes `rustbgpd --check`: it includes the `[[evpn_instances]]`
  row that SVD VXLAN and VLAN upper rows need and uses distinct L2 and L3
  VNIs. The
  [policy resolution order](docs/reference/configuration.md#policy-resolution-order)
  now includes the peer-group level, which replaces the global chain for
  group members. `sticky_macs` is described as marking locally learned and
  SVI MACs, not as originating listed MACs. The RA discovery drop reason is
  `unspecified_source_with_lladdr`. Known issues now list IPv4/IPv6 VPN
  FlowSpec as opt-in controller origination and no longer list the RFC 4684
  §6 End-of-RIB hold as deferred. Dynamic neighbors document that idle
  members kept for graceful restart retention hold their
  `dynamic_neighbor_limit` slot, and the `--check` warning list names all
  counted conditions.
- The [known issues](docs/reference/known-issues.md#open-issues) entries
  for policy-reload and bulk-input waits now distinguish the current
  quiet-sender 95 ms policy-reload target from the longer waits of a busy
  sender issuing an UPDATE every 20 ms, while keeping the separate bulk-input
  target unchanged. The historical busy-sender measurements at 700
  route-server clients and 400,400 IPv4 routes (about 300 ms worst wait in
  each reload window and about 470 ms in the bulk window on v0.86.0, up from
  45–60 ms and 131 ms on the v0.85.0 release candidate, with the smaller
  first-window wait after the reload pre-staging change and the two v0.86.0
  fixes behind the rise) remain recorded as history.

### Upgrade notes

- Automation that set and then cleared `admin_down` to acknowledge a
  max-prefix or session-crash incident must now run
  `rbgp neighbor <addr> enable` (or the equivalent gRPC enable) after the
  clear. Clearing the key alone leaves a latched peer disabled.
- `rbgp config diff <candidate>` and `rbgp config plan` (and their gRPC
  methods) now need an operator credential. Monitoring listeners capped at
  `max_tier = "sensitive_read"` and observer or automation principals get
  `PERMISSION_DENIED`; point those callers at an operator listener or map
  their principal to `operator` in `[security.grpc.roles]`.
  `rs-config-render` recovery and `keep-current` run `rbgp config diff`
  through `--rbgp-addr`, so that address needs operator access too; the
  owner-only Unix socket used in its examples already has it. Successful
  calls to these methods now log their `grpc_authz` audit line at WARN, like
  other `operator_only` methods.
- `rbgp doctor` exits 2 when `GetGlobal` or `ListNeighbors` fails, reporting
  `collect.global` or `collect.neighbors` as red, and adds a yellow
  `collect.<source>` check when `GetMetrics`, `GetEffectiveConfig`,
  `GetBfdSessions`, `ListDynamicNeighbors`, `ListSessionEvents` or
  `ListPolicyEvents` fails. Monitoring that runs doctor with a restricted
  token, or against an older daemon without one of these methods, may see
  new red or yellow checks; each names the RPC and the evidence it would
  have provided. Without a verified local daemon process,
  `state_dir.writable` is judged for the invoking user, so a root doctor run
  with the daemon down reports a directory owned by the daemon user as
  yellow.
- API clients that send `SetNeighborImportChain` or `SetNeighborExportChain`
  with an empty `policy_names` now get `INVALID_ARGUMENT`. To remove a
  neighbor's chain, call `ClearNeighborImportChain` or
  `ClearNeighborExportChain`; that keeps the neighbor's inline policy.
- Export policies that set `set_next_hop` (TOML) or `set next-hop` (`.rpol`)
  are now rejected at config load, SIGHUP reload and API policy commit when
  reachable on an EVPN (`l2vpn_evpn`) peer (both `"self"` and explicit IP
  addresses) or when `set_next_hop = "self"` is reachable on an RTC (`rtc`) or
  BGP-LS (`linkstate`, `linkstate_vpn`) peer. Previously, `"self"` was silently
  dropped on export for those families and explicit IP addresses rewrote EVPN
  next hops away from the VNI/label-binding PE/VTEP. To migrate a shared export
  policy, bind it only to unicast peers, guard the term in `.rpol` with
  `route.family == ipv4-unicast` or `route.family == ipv6-unicast`, or use an
  explicit IP address where an RTC or BGP-LS next-hop override is intended
  ([configuration reference](docs/reference/configuration.md#route-modifications-set-actions)).
- The native gRPC mTLS listener and `rbgp`'s `https://` client now negotiate
  TLS 1.3 only. A TLS 1.2-only client is refused during the handshake with a
  `protocol_version` alert; upgrade or reconfigure such clients before
  upgrading the daemon.
- The listener offers exactly two key-exchange groups: the post-quantum
  hybrid `X25519MLKEM768`, then P-384. Plain X25519 and P-256 key exchange are
  gone. A TLS 1.3 client without ML-KEM support that also lists P-384 (Go
  programs built with Go 1.23 or earlier, OpenSSL 3.0, and rustls with the
  ring provider do) is moved to it with one HelloRetryRequest and keeps
  working; a client restricted to X25519 or P-256 fails with a
  `handshake_failure` alert. Refusals are logged and counted in
  `bgp_grpc_tls_handshake_failures_total{reason="tls_error"}`, and the
  `grpc_tls_client_certificate` log event now reports each accepted
  connection's `key_exchange_group`.
- Certificate key types are unchanged: ECDSA P-256 and P-384, Ed25519, and
  RSA from 2048 to 8192 bits still work. For new certificates use ECDSA P-384
  or RSA with at least 3072 bits. See
  [TLS protocol and key exchange](docs/reference/security.md#grpc-tls-protocol-and-key-exchange).
- Configurations that loaded before now refuse some listener-key shapes that
  could never take effect. An IPv4-mapped IPv6 neighbor address, or a mapped
  `[[dynamic_neighbors]]` prefix, fails validation with `IPv4-mapped IPv6
  address ::ffff:192.0.2.1 is not usable as a neighbor; use the IPv4 form
  192.0.2.1` (or the equivalent prefix message); write the IPv4 form instead.
  A `/32` or `/128` `[[dynamic_neighbors]]` range whose address equals a
  static neighbor's is refused because the range can never accept it and its
  key would shadow the neighbor's; widen the range or remove it. An MD5 or
  TCP-AO range that intersects `fe80::/10` is refused while an interface-only
  neighbor is configured; move the range off link-local. There is no
  deprecation period: the daemon refuses these at load and `rustbgpd --check`
  names the entry.
- On an IPv6-transport session that does not negotiate Extended Next Hop,
  IPv4 routes that need next-hop self — as well as IPv4 unicast routes whose
  export policy sets an IPv6 `set_next_hop` toward an ordinary eBGP peer
  without Extended Next Hop — are now withheld (and any already-advertised
  copy withdrawn) instead of being sent with the router ID or received next
  hop as `NEXT_HOP`. A setup that relied on a routed router ID or received
  next hop worked by accident; set an IPv4 next hop with an export policy
  `set_next_hop` for that neighbor, enable Extended Next Hop, or peer over
  IPv4 transport. Watch
  `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}` after
  the upgrade. `rustbgpd --check --strict` now exits 1 for an eBGP neighbor
  on IPv6 transport that carries `ipv4_unicast`, which the default families
  include; to clear it, list the neighbor's `families` without
  `ipv4_unicast`, keep both unicast families so Extended Next Hop can be
  negotiated and accept the conditional warning under plain `--check`, or
  make it a route-server client.
- Clients whose first IMMEDIATE ORF exceeds 4096 entries now get End-of-RIB instead of the unfiltered table. To receive routes, send a plain ROUTE-REFRESH or an IMMEDIATE filter within the limit.
- Native `.rpm` and `.deb` packages now ship `/etc/rustbgpd` as
  `0750 rustbgpd:rustbgpd` (owned by the service user, with no group or other
  write) so runtime config-mutating RPCs and commit-confirmed v3 journal
  transactions work out of the box. On upgrade from earlier releases where
  `/etc/rustbgpd` was `0750 root:rustbgpd`, RPM updates the directory ownership
  directly and the `.deb` `postinstall` script reconciles it to
  `0750 rustbgpd:rustbgpd` (unless a `dpkg-statoverride` entry is set for
  `/etc/rustbgpd`). `/etc/rustbgpd/config.toml` remains `0640 root:rustbgpd`
  (`config|noreplace`) on install/upgrade until a daemon-persisted mutation
  atomically replaces it with a `0600 rustbgpd:rustbgpd` file. SIGHUP-only
  deployments that want `/etc/rustbgpd` kept read-only to the daemon should add
  a systemd drop-in with `ReadOnlyPaths=/etc/rustbgpd`.
- Large neighbor rosters, dynamic-neighbor tables, peer-group inventories, or
  retained rejected-route stores can exceed a client's default 4 MiB gRPC
  message limit when `ListNeighbors`, `ListDynamicNeighbors`,
  `ListPeerGroups`, or `ListRejectedRoutes` returns them whole; set
  `page_size` (up to 1,000; responses also trim to ~3 MiB while keeping at
  least one row) and follow `next_page_token`. `page_size = 0` retains
  whole-view responses for existing unpaged clients, and older daemons ignore
  `page_size` and return an empty token, so paging clients remain
  backward-compatible.
- `NeighborService.ListDynamicNeighbors` now sorts its response by prefix
  (previously config order) for both whole-view and paged calls.
- Peer-group names longer than 1,024 bytes now fail configuration validation
  and `PeerGroupService.SetPeerGroup` validation.
- `RibService.ListBestRoutes` now rejects requests with a non-empty
  `neighbor_address` (`INVALID_ARGUMENT`); callers that previously passed a
  neighbor address to the global best-route view must leave `neighbor_address`
  empty or call `ListReceivedRoutes`.
- `EventService.ListEvpnEvents` now bounds `limit = 0` and larger limits to a
  single page of at most 256 events and a 3 MiB encoded byte budget, returning
  a signed process-local `next_page_token` when older retained events remain.
  Upgrade `rbgp` together with `rustbgpd` (or follow `next_page_token` in
  custom clients) so `rbgp events evpn --all` walks every page instead of
  stopping after the first page.
- `ControlService.TriggerMrtDump` now enforces a 30-minute server-side
  deadline (`DEADLINE_EXCEEDED`) across queueing and dump completion,
  canceling unfinished queued or in-flight dumps on expiry while leaving
  already-published files committed.
- iBGP-learned and locally injected routes with an absent or empty `AS_PATH`
  (locally injected prefixes, iBGP-originated routes, and route-reflector
  client originations) now undergo RFC 6811 §2 RPKI origin validation against
  the daemon's local ASN instead of always receiving `NotFound`; empty-path
  routes received over eBGP validate with origin `NONE` (`Invalid` when covered
  by any VRP, `NotFound` otherwise) rather than mapping to the local ASN. When
  a covering VRP exists, those routes can now evaluate to `Valid` (affecting
  best-path selection and RFC 8097 `OV_*` tagging) or `Invalid` (triggering
  `route.rpki == invalid` / `match_rpki_validation = "invalid"` policy rules).
  Verify ROA coverage for locally originated and iBGP-originated prefixes
  before upgrading if policies reject `Invalid` routes.
- Config transactions (`ApplyConfigTransaction`) that add, edit, or remove
  `bfd` (or change BFD peer-group membership) on an interface-only neighbor are
  now rejected as unsupported instead of committing silently without updating
  the live BFD session. Apply interface-only neighbor BFD changes via SIGHUP
  reload. On SIGHUP, a compound reload that combines an interface-only neighbor
  BFD edit with a TCP-AO keyring rotation or a listener MD5/GTSM change is now
  rejected with the BFD compound-reload reason (matching addressed neighbors)
  and must be reloaded separately
  ([reload matrix](docs/reference/reload-matrix.md)).
- Configs that previously loaded with an `[[evpn_ip_vrfs]]` `table_id` equal
  to a `[[fib_tables]]` `table_id` now fail validation naming the colliding
  IP-VRF and table ID; assign distinct kernel routing table IDs before
  upgrading.
- Configs and `SetPolicy` RPC calls with an explicit `match_evpn_route_type`
  outside 1–6 (for example `0` or `7`) now fail validation with a named error
  instead of compiling to a dead term; remove or correct the invalid term
  before upgrading.
- Injection RPC clients (`AddFlowSpec`, `AddLeasedFlowSpec`,
  `AddGuardedFlowSpec`, `DeleteFlowSpec`, `DeleteGuardedFlowSpec`,
  `ListFlowSpecExportDispositions`, `BatchListFlowSpecExportDispositions`,
  `AddPath`, `AddLeasedPath`, and `AddEvpnRoute`) that sent negative or NaN
  FlowSpec rates, duplicate single-valued FlowSpec actions, out-of-width
  FlowSpec component values, AS 0 in `as_path`, or routes whose encoded UPDATE
  exceeds 65535 octets now receive `INVALID_ARGUMENT` instead of a stored rule
  or route; a rate of `0` remains an explicit discard. See the
  [API reference](docs/reference/api.md).
- Near-limit Enhanced Route Refresh peers under a held RIB channel or
  fleet-wide ingest hold no longer risk spurious max-prefix Cease
  notifications on live traffic or closed drains, and real breaches report at
  full count. As an accepted trade-off matching the existing timed-out refresh
  window rule, while a `BoRR` or `EoRR` boundary is held, a `KEEPALIVE` behind
  a held non-liveness frame is no longer admitted past the hold, so a fleet
  hold outlasting about two parked-hold renewals can end such a session with
  Cease/Out-of-Resources.
- Prometheus `/metrics` now seeds `bgp_send_hold_expirations_total`,
  `bgp_max_prefix_exceeded_total`, and `bgp_outbound_route_drops_total` at `0`
  per provisioned peer so `increase(...) > 0` alerts fire on a peer's first
  event; expect one additional zero-valued series per provisioned peer for
  each counter.

## [0.86.0] — 2026-12-07

### Security

- Update `serde_json` to 1.0.157 for RUSTSEC-2026-0650, where parsing a
  `Value` from untrusted input could overflow the stack, and RUSTSEC-2026-0649,
  where deserializing a `RawValue` from a map skipped JSON validation.

### Added

- `RibService.ListFlowSpecRoutes` pages its selected, received and advertised
  views. `page_size > 0` returns at most that many rules (clamped to 1000) in
  AFI, RD, rule, source and path order, with `next_page_token`,
  `total_count` and `page_version`; the signed token refuses a changed view
  or family with `INVALID_ARGUMENT` and any rule change between pages with
  `ABORTED`, as the family route pages do. FlowSpec walks keep their own
  versions: unicast churn does not end them unless `rfc9117` validation
  re-checks a rule whose destination the change covers, and FlowSpec churn
  does not end unicast or family walks. `page_size = 0` keeps the whole-view answer;
  no default page applies. `rbgp flowspec` now fetches every page and
  restarts a walk that a rule change aborts, at most three walks in all. See
  [Paging FlowSpec listings](docs/reference/api.md#paging-flowspec-listings).
- `ListReceivedRoutes`, `ListBestRoutes` and `ListAdvertisedRoutes` accept
  `live_paging`. With it, a continuation returns the rows after its cursor in
  the table as it is now, so a walk of a busy table finishes instead of
  returning `ABORTED` after any change: a row present for the whole walk
  appears once, a row removed mid-walk stops appearing, and a row added
  behind the cursor is missed. The default stays version-fenced for snapshot
  consumers. The page token records the mode, and continuing it in the other
  mode returns `INVALID_ARGUMENT`. See
  [Pagination](docs/reference/api.md#pagination).

### Changed

- A failed export-policy reload now restores a cohort of two or more members
  through the same bounded clean transition the forward reload commits in,
  including RFC 7947 route-server control communities. A route-server cohort
  whose changed routes carry control communities is restored in one RIB
  command instead of one whole-table resync per member. If the clean restore
  hands the cohort back, which it does before moving any member, the rollback
  sends the authoritative restore once, and the handoff counts its cause
  under `bgp_rib_paced_fallback_total{job="clean_transition"}`. A clean
  restore that fails leaves the rollback ambiguous, as a failed
  authoritative restore does.
- During a clean export-policy reload of a route-server cohort, an unrelated
  unicast UPDATE no longer waits for the whole transition. Once the reload's
  inventory is sealed, the RIB admits it between transition polls: Loc-RIB,
  reads and every peer outside the reloading groups get it at once, and the
  members of those two groups get it after their commit envelopes, or before
  the handoff if the reload falls back, as before. Session ends, route
  refreshes, End-of-RIB and policy or prefix-limit commands still wait for
  the reload. When more than 1,024 prefixes would be owed to the reloading
  groups, later UPDATEs wait as before and
  `bgp_rib_paced_fallback_total{job="clean_transition",cause="scan_repair_limit"}`
  counts once.
- `rbgp` no longer names old daemon releases in its output. A dynamic neighbor without a range reads plain `dynamic`, an unknown BFD AdminDown cause and a delete without an outcome render without a version hint, and `doctor`'s inbound prefix bound check covers exactly the negotiated families.
- `bgp_rib_paced_fallback_total` now counts why an authoritative export-policy
  change or rollback could not move a cohort together. A refused cohort counts
  once per batch command, not once per peer or once for the entire reload.
  Policy and route handling are unchanged.
- `rbgp` JSON output prints extended communities as strings instead of raw
  64-bit integers, which JavaScript, Go generic decoding and jq before 1.7
  round above 2^53. Every output `rbgp` formats itself uses one lossless
  form: `OV_VALID`, `OV_NOT_FOUND` and `OV_INVALID`; `RT:`/`RO:` with an ASN or IPv4 address
  for the transitive route target and route origin encodings a policy `set`
  of the same text produces; otherwise `0x` and 16 hex digits, as in
  `0x030c000000000008` for VXLAN encapsulation. It applies to unicast, BGP-LS,
  EVPN, FlowSpec, VPN and labeled-unicast route rows, `rbgp-rib/1.1`
  records, the EVPN peer pages, policy and advertised-route explain
  modifications, `rbgp watch` events and `rbgp-ribdiff/1` reports.
  `rbgp diff snapshot` now writes `rbgp-ribsnap/2`, which carries the same
  strings; `rbgp diff` still reads `rbgp-ribsnap/1`. The daemon now formats
  the gRPC VPN and labeled-unicast `extended_communities` strings and the
  RT-Constrain `route_target` string in the same form, so those values parse
  back exactly too. See
  [Extended communities in JSON](crates/cli/README.md#extended-communities-in-json).
- `GetPolicyStats` names the sessions a partial read skipped in
  `incomplete_peers`, one `peer_address` and `peer_interface` pair per
  neighbor, replacing the bare address list. Two link-local neighbors with
  the same address on different interfaces are now listed separately, and
  `rbgp policy stats --allow-partial` prints such a neighbor scoped, as
  `fe80::1%eth0`.
- `rbgp policy explain --direction import` JSON uses the same encoding as
  `--direction export`: `afi_safi` is `ipv4_unicast` or `ipv6_unicast`,
  standard communities are strings such as `"65001:100"` or `"NO_EXPORT"`,
  and an unset `set_local_pref`, `set_med` or `set_next_hop`, or an empty
  `as_path_prepend`, is omitted rather than printed as `null` or `[]`.
- The v1 stable surface now covers the `interface` selector of
  `DeleteNeighbor` and `GetNeighborState`, like the other neighbor RPCs, and
  the `neighbor-detail-v1` JSON floor requires `remote_asn_mode` beside
  `remote_asn`. `ExplainAdvertisedRouteResponse.update_group_id`, a
  process-local identifier, is explicitly unstable. See the
  [v1 stable contract](docs/reference/v1-stable-contract.md).
- The RPKI VRP gauge is now `bgp_rpki_vrps`, replacing `bgp_rpki_vrp_count`,
  whose `_count` suffix Prometheus reserves for histogram and summary
  samples.
- EVPN route rows in `rbgp` JSON name their source `peer_address`, like
  every other route row, instead of `peer`.
- Guarded FlowSpec requests take the admission revision as
  `admission_revision`, the name `FlowSpecRouteEntry` and `LeasedKey` already
  return it under.
- `rbgp config diff` follows `diff`(1), like `rbgp diff advertised` and
  `rustbgpd --diff`: 0 no changes, 1 changes, 2 an error. Every `rbgp diff`
  error, including argument validation after parsing, exits 2. The v1
  exit-code inventory now also pins `diff advertised`.
- The v1 stable surface covers `NeighborConfig.interface` as a read: a
  listed or fetched neighbor reports its interface there. Configuring an
  interface-only neighbor and Router Advertisement discovery stay alpha. See
  the [v1 stable contract](docs/reference/v1-stable-contract.md).
- Human `rbgp rib`, `rbgp rib received` and `rbgp rib advertised` listings
  walk the live table, so a listing of a busy table finishes instead of
  aborting on the first change. `--json` and `--json-lines` keep the fenced
  walk, so their `complete` still means one consistent table. When a fenced
  walk stops because the table changed, the error now says so and suggests
  `--limit` or a narrower filter. A `--page-token` from one output mode does
  not continue in the other.
- A default (fenced) `ListReceivedRoutes` walk of one peer, `0.0.0.0` for
  local routes included, is now aborted only by a change to that peer's
  routes, a reset of its session, or a startup selection-release start or
  finish of an address family the response shows. Before, any UPDATE from any
  peer aborted it, so a large read of local intent could fail on a route
  server under steady churn. Every page of such a walk now reports its first
  page's `page_version` and `total_count`. Unscoped `ListReceivedRoutes`,
  `ListBestRoutes` and `ListAdvertisedRoutes` keep the class-wide fence. See
  [Pagination](docs/reference/api.md#pagination).
- The authoritative export-policy batch, which applies a cohort after a clean
  transition hands off and every cohort a reload does not offer to the clean
  transition, now moves a route-server cohort together when changed routes
  carry RFC 7947 route-server control communities. It previously applied
  every member of such a cohort with its own whole-table resync. Each client
  keeps its suppression, prepends and community scrub. If a route's control
  communities differ between the current and destination groups, the batch
  applies the cohort per member and counts
  `bgp_rib_paced_fallback_total{job="authoritative_cohort",cause="rs_control_changed"}`.
  A route-server member held by selection deferral, or holding an
  exact-export refusal, still takes its own whole-table resync during such a
  move; each one counts
  `bgp_rib_paced_fallback_total{job="authoritative_cohort",cause="rs_control_member"}`.
- An export-policy reload of a route-server cohort no longer falls back to
  per-member resyncs when a changed route carries RFC 7947 route-server
  control communities, standard or large. The clean transition carries those
  routes through shared rules and keeps each client's suppression, prepends
  and community scrub, so tagged routes no longer force a whole-table resync
  per client. If a route's control communities differ between the current
  and destination groups, the reload hands off before anything is sent and
  counts
  `bgp_rib_paced_fallback_total{job="clean_transition",cause="rs_control_changed"}`.
- A peer can keep up to two small UPDATEs (16 routes or fewer) queued for
  the RIB without waiting for other peers. Further small UPDATEs share the
  fleet budget in units of at least 16 routes, limiting how many can queue
  ahead of another peer's UPDATE during a refresh burst.
- A group of single-best unicast peers can share a clean export-policy reload
  when its export denials do not change. A group in a normal table can keep
  at most 56 stable denials this way. Larger sets take the authoritative
  path. Denial tables don't shrink, but the check reads the smaller of the
  current and destination tables, so a reload hands off for size only when
  both groups' denial tables once held more than 56. Each denial must keep its
  prefix, source, path ID and policy label, and each peer's filtered-route
  history must match. Split horizon, denial events and per-policy counters
  are unchanged. Every other reload with export denials still takes the
  authoritative path.

### Removed

- `rbgp` accepts one spelling per enum value: the spelling that output, JSON,
  the proto and the config echo back. That is snake_case everywhere except
  `diff snapshot from-mrt --view`, which keeps kebab-case. The other case
  spelling of each value is removed. This covers the hidden
  `--rpki-state not-found`, the kebab-case event `--type` names, the kebab
  `--ignore-attribute` names, `--view adj_rib_out_capture`, the
  `rpki verify-path --role` spellings `route-server`,
  `route-server-client` and `rs_client`, and the kebab-case `--family`
  labels. A removed spelling is a usage error (exit 64) that names the
  accepted one. The short names `ipv4`, `ipv6`, `bgpls`, `linkstate`,
  `vpnv4`, `labeled-v4`, `rs` and `rs-client` are unchanged.
- `rbgp policy check -j` no longer emits the `diagnostics` string array,
  which only repeated the compile-error messages that `findings` carries with
  their locations. The document is now `rbgp-policy-check/2.0`.
- `rbgp events watch --type` and the other `rbgp events` `--type` filters no
  longer accept the undocumented synonyms `dataplane_changed`, `fib_installed`,
  `fib_withdrawn`, `fib_failed` and `lagged`. A removed name fails with an
  error that names its replacement. `rbgp watch` is unchanged.
- `rbgp` no longer accepts the `--peer`, `--asn` and `--peer-asn` flag
  aliases. Each flag now has one spelling: `--neighbor` selects a peer,
  `--remote-asn` sets the remote AS on `neighbor add` and
  `dynamic-neighbor add`, and `--neighbor-asn` names the peer AS on
  `diff snapshot from-mrt`. A removed spelling is a usage error (exit 64)
  whose tip names the replacement. Shell completions are regenerated. The
  standalone `scripts/ribsnap/` converters keep their own `--peer` and
  `--peer-asn` flags.
- `rbgp` no longer accepts four spellings that were kept after a rename: the
  hidden `--address` alias on `events` and its views, the hidden
  `--page-size` alias on `rib fib`, the EVPN peer views and the
  `rib vpn|labeled|rtc|bgpls` pages, the `neighbor <addr> softreset`
  subcommand, and the `--nexthop` alias on `rib add`. A removed spelling is
  a usage error (exit 64) whose tip names the replacement. Shell completions
  are regenerated.
- The `bgp_dynamic_neighbor_limit_rejections_total` counter is gone. It
  duplicated `bgp_inbound_connections_dropped_total{reason="dynamic_limit"}`,
  which counts the same dynamic-neighbor slot-limit drops. The shipped
  [alert rules](examples/prometheus/rustbgpd-alerts.yml),
  [Grafana dashboard](docs/grafana/rustbgpd-overview.json) and the
  `rbgp doctor` `dynamic_neighbors.retained` check read the labeled series.
- The daemon no longer refuses to boot when
  `RUSTBGPD_EVPN_ADOPTION_ACCEPT_LEGACY` is set. The escape hatch itself
  was removed in v0.50.0 and has had no effect since; a leftover variable
  is now ignored like any other unknown environment variable.
- The migration message for `[security.grpc] enforcement = "legacy"` is
  gone. That value has not booted since v0.63.0; a config that still sets
  it now fails with the ordinary unknown-variant error at boot, `--check`
  and reload. `rbgp doctor` no longer has a dedicated legacy-mode arm and
  reports the value as an unrecognized enforcement mode.
- Two superseded receive-only proto members are reserved.
  `CONFIG_HISTORY_PROVENANCE_STATUS_LEGACY_TOML_ONLY` (value 2), not
  emitted since v0.65, is gone; `rbgp config history` renders a value 2
  from an older daemon as `unknown`.
  `ConditionalAdvertisementStatus.attached_peers` (field 11), superseded by
  `attached_neighbors` since v0.80, is no longer sent, and
  `rbgp policy conditional-advertisements --json` drops its
  `attached_peers` key. Human output no longer falls back to bare addresses
  for daemons older than v0.80.
- The whole-table `RibService` reads `ListVpnRoutes`, `ListLabeledRoutes`,
  `ListRtcRoutes`, `ListBgpLsRoutes`, `ListEvpnRoutes`, `ListTopologyNodes`
  and `ListTopologyLinks` are removed; a call returns `UNIMPLEMENTED`. Each
  scanned and cloned a whole table in one actor turn, and each has a bounded
  replacement. This reverses the earlier note that these deprecated methods
  would not be removed, and waives the 90-day half of their deprecation
  notice: they had been deprecated for four minor releases but not 90 days.
  The stable-surface inventory lists the names as retired, and its checker
  refuses a `RibService` that defines one again. The VPN query benchmark and
  campaign that measured `ListVpnRoutes` are retired with them.

### Fixed

- `ApplyConfigTransaction`, `RollbackConfigTransaction`,
  `AbortConfigTransaction` and gNMI `Set` now add the
  `rustbgpd-runtime-config-outcome: fully-compensated` trailer and message
  prefix when a transaction fails after a change a peer or the kernel could
  see and every such change was undone, as neighbor, peer-group and policy
  edits already did. Previously a static-neighbor delete that sent a Cease,
  then failed to publish and re-added the peer, returned a bare
  `FAILED_PRECONDITION`, which reads as safe to retry. A peer-group reshape or
  static-neighbor modify whose own session restore failed now fences as
  `known_divergence` instead of reporting a clean failure. See the
  [error taxonomy](docs/reference/api.md#error-taxonomy).
- A config transaction that deletes a static neighbor and then rolls the
  delete back now restores the peer's graceful-shutdown (RFC 8326) state; the
  re-added peer previously came back without it.
- Paged VPN, labeled-unicast, RT-Constrain, BGP-LS, EVPN and ORR topology
  listings no longer fail with `ABORTED` when the table changes between
  pages. Previously any accepted route change, including a unicast UPDATE
  from an unrelated peer, aborted the next page, so on a busy route reflector
  or route server `rbgp evpn`, `rbgp rib vpn|labeled|rtc` and large API walks
  could fail every time. These pages now walk the live table, not a snapshot:
  a continuation returns the rows after its cursor in the table as it is now.
  A row present for the whole walk appears exactly once, a row removed
  mid-walk stops appearing (a destination session that drops mid-walk ends
  its advertised walk with an empty page), and a row added mid-walk may or
  may not appear, depending on where it sorts relative to the cursor. A walk
  is not bounded by its first page count while new rows keep landing ahead
  of the cursor. `page_version` is still reported on every page; the same
  value on every page means the view did not change during the walk. Unicast
  route pages and `ListFlowSpecRoutes` keep their version fence. See
  [the RibService notes](docs/reference/api.md#ribservice).
- A graceful-restart peer that reconnected while its previous session's
  received routes were still waiting for the daemon-wide ingest bound no
  longer loses its retained routes. This includes a dynamic neighbor whose
  identity was retained after its session went idle. When the old
  session's shutdown ran out its deadline, the replacement's registration
  could reach the RIB ahead of the old session's held routes and its
  restart end, so the RIB reset the old session's routes instead of
  keeping them stale, and every receiver withdrew them until the peer
  re-advertised them. The replacement now registers only after the old
  session's held messages are delivered. Peers without graceful restart
  are still withdrawn as before.
- A peer that reconnects during graceful-restart selection deferral no longer
  misses received routes at release if its admission proof was refused and
  slow-peer isolation moved it out of its update group. This also applies if
  the peer rejoined the group before release.
- During graceful-restart selection deferral, a receiver that misses an
  update can now receive a locally injected blackhole host route without
  waiting for the hold to end when the RIB can prove the receiver's prior
  admission for that key. This also applies after a move out of an update
  group; frozen ordinary routes and outbound prefix limits still apply.
- An ordinary non-GR departure releases private advertised routes, the pending
  regroup baseline and export-policy denial history in pages, so the RIB can
  apply unrelated updates between pages. The new `source_departure_private`
  label of `bgp_rib_actor_work_duration_seconds` measures each page.
- A neighbor reconfigure that fails with no effect, or whose failure is
  fully compensated, no longer cancels the peer's armed max-prefix restart
  countdown. Previously a peer latched down by max-prefix with an automatic
  restart stayed down until an explicit enable, while the failed
  reconfigure reported that nothing had changed. A successful reconfigure
  still cancels the old countdown, and so does a failure whose
  compensation is ambiguous.
- A per-peer receiver that rejoins its update group while it still owes
  outbound updates, such as a session held off its group by a conditional
  advertisement or a peer-context export policy whose writer was full, now
  carries its exact per-peer advertised set into the group as admission
  proof instead of falling back to conservative recovery. Inside a
  graceful-restart selection hold, that fallback refused the receiver's
  whole resync while it held back a withdrawal it could not prove, so new
  RTBH routes were not sent and a deleted RTBH route the peer retained as
  stale stayed installed until the hold released.
- During an export-policy reload or rollback, one peer still receiving its
  initial routes, or a paced resend of its table, no longer makes the RIB
  build the whole new table in the actor turn that moves the other peers.
  When those peers are eligible for the paged build and at least one of
  them without an outbound prefix limit is ready, it runs as it does
  without that peer, and the peer is handed back to its own command, as
  before, even if its routes finish during the build. If none of those
  peers is still ready at the commit, the RIB abandons the paged build and
  moves the batch in one turn.
  Until the commit, neighbor listings and detail reads keep that peer's
  route count from when the build started. This covers only the policies
  and update groups that the paged build already accepts. The turn that
  moves the other peers still scans the old and new tables, a reload that
  tries the clean transition first still builds the table twice, and the
  handed-back peer's move can still release the old table in one turn.
  With no such peer ready, the build is not paged.
- A rolled-back change that had replaced a max-prefix latched neighbor now
  puts back that neighbor's automatic restart countdown, with its original
  deadline. This covers a multi-neighbor change that fails on a later
  neighbor, a config transaction that fails after its sessions were
  replaced, and a reload that fails after its replacements. Previously the
  neighbor stayed down until an explicit enable while the change reported
  that it had been undone. An enable, disable or new max-prefix incident
  between the change and its rollback still wins.
- A reload on the sequential route, one that also changes a family the
  generation route cannot carry, now cancels the old incident's restart
  countdown when it replaces a max-prefix latched neighbor, as a runtime
  neighbor change and a generation-route reload already did; the neighbor
  stays down until an explicit enable.
- A ROUTE-REFRESH request to a session that is encoding a shared update-group
  table is now sent and acknowledged between encode slices instead of after
  the whole table. A reload that changes import policy sends each affected
  member this request after the RIB commit and bounds the reply at 500 ms;
  on a large table the encode could outlast that bound, so the reload was
  rejected as `policy_route_refresh_rejected` and rolled back. A request
  queued behind another held command still waits for that command.
- During a graceful restart with route-selection deferral, a peer that had
  already sent its RT-Constrain End-of-RIB no longer receives an empty
  VPN/EVPN End-of-RIB at the 60-second RT-Constrain hold cap while our
  RT-Constrain selection is still deferred. A GR helper peer treated that
  marker as the end of our table and removed the VPN/EVPN routes it had kept
  from us until the deferral released. The marker now follows the routes the
  released RT-Constrain selection admits; the Selection_Deferral_Timer still
  bounds the wait, and a peer that never sends its RT-Constrain End-of-RIB is
  still released at the cap.
- When all unicast routes retained from a disconnected peer expire together,
  the RIB can withdraw them in pages rather than processing the whole table in
  one turn. Deleting a peer, moving it to a new endpoint, or replacing or
  failing back a session whose previous session no longer has an outbound
  writer uses the same pages. Paging does not shorten a grace period or
  discard routes refreshed before expiry. A deletion, endpoint change or new
  session takes effect only after the last withdrawal of the old routes.

### Documentation

- Record a route-reflector shadow comparison against cJunos Evolved
  25.2R1.8-EVO with the same harness as the vJunos-router run: 300 IPv4 and
  IPv6 unicast prefixes from two clients compare in sync, and changing one
  rustbgpd setting changes only that attribute
  ([receipt](docs/artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md)).
  The trial driver selects the incumbent with `INCUMBENT=vjunos|evo`.
- Record a route-reflector shadow comparison against vJunos-router
  25.4R1.12: 300 IPv4 and IPv6 unicast prefixes from two clients compare in
  sync, and changing one rustbgpd setting changes only that attribute
  ([receipt](docs/artifacts/interop/rr-vjunos-bmp-20261205T210759Z/README.md),
  [RR shadow-trial guidance](docs/cookbook/route-server-migration.md#route-reflector-snapshot-comparison)).

### Upgrade notes

- Scripts that pass `rbgp` the other case spelling of a value now fail with
  exit 64. Use the accepted spelling; behavior is unchanged:

  | Flag | Removed | Use |
  | --- | --- | --- |
  | `rib --rpki-state` | `not-found` | `not_found` |
  | `events ... --type` | kebab-case names such as `best-changed` | `best_changed` |
  | `diff ... --ignore-attribute` | kebab-case names such as `as-path` | `as_path` |
  | `diff snapshot from-mrt --view` | `adj_rib_out_capture`, `loc_rib`, `adj_rib_in` | `adj-rib-out-capture`, `loc-rib`, `adj-rib-in` |
  | `rpki verify-path --role` | `route-server` | `route_server` or `rs` |
  | `rpki verify-path --role` | `route-server-client`, `rs_client` | `route_server_client` or `rs-client` |
  | `--family` | `ipv4-unicast`, `ipv6-unicast` | `ipv4_unicast`, `ipv6_unicast` |
  | `--family` | `ipv4-flowspec`, `ipv6-flowspec` | `ipv4_flowspec`, `ipv6_flowspec` |
  | `--family` | `l3vpn-ipv4-flowspec`, `l3vpn-ipv6-flowspec` | `l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec` |
  | `--family` | `bgp-ls` | `linkstate`, `bgpls` or `bgp_ls` |
  | `--family` | `linkstate-vpn`, `bgpls-vpn`, `bgp-ls-vpn` | `linkstate_vpn`, `bgpls_vpn` or `bgp_ls_vpn` |
  | `rib vpn --family` | `vpn-ipv4`, `vpn-ipv6` | `vpnv4`, `vpnv6`, `vpn_ipv4` or `vpn_ipv6` |
  | `rib labeled --family` | `labeled_v4`, `labeled_v6` | `labeled-v4`, `labeled-v6` |
- `rbgp policy check -j` consumers read compile errors from `findings`
  (entries with `severity: "error"`) instead of `diagnostics`, and expect
  `format_version` `2.0`. A consumer that checks the major version, as the
  format contract asks, sees the change.
- Event `--type` filters use the documented names:

  | Removed | Use |
  | --- | --- |
  | `dataplane_changed` | `dataplane_status_changed` |
  | `fib_installed` | `dataplane_route_installed` |
  | `fib_withdrawn` | `dataplane_route_withdrawn` |
  | `fib_failed` | `dataplane_route_failed` |
  | `lagged` | `stream_lagged` |
- Scripts that call `rbgp` with a removed flag alias now fail with exit 64.
  Rename the flag; the value is unchanged:

  | Removed | Use |
  | --- | --- |
  | `--peer ADDR` | `--neighbor ADDR` |
  | `--asn ASN` | `--remote-asn ASN` |
  | `--peer-asn ASN` | `--neighbor-asn ASN` |

  The `--peer` and `--peer-asn` flags of the `scripts/ribsnap/` converters
  are not `rbgp` flags and do not change.
- Scripts that call `rbgp` with a removed spelling now fail with exit 64.
  Rename it; values and behavior are unchanged:

  | Removed | Use |
  | --- | --- |
  | `events [watch\|sessions\|policy\|evpn] --address ADDR` | `--neighbor ADDR` |
  | `--page-size N` | `--limit N` |
  | `neighbor ADDR softreset` | `neighbor ADDR refresh-in` |
  | `rib add PREFIX --nexthop IP` | `rib add PREFIX --next-hop IP` |
- Replace `bgp_dynamic_neighbor_limit_rejections_total` in PromQL,
  recording rules and alerts with
  `bgp_inbound_connections_dropped_total{reason="dynamic_limit"}`. The
  values match; for example,
  `increase(bgp_dynamic_neighbor_limit_rejections_total[10m]) > 0` becomes
  `increase(bgp_inbound_connections_dropped_total{reason="dynamic_limit"}[10m]) > 0`.
  The shipped `BgpDynamicNeighborLimitRejected` alert now carries a
  `reason="dynamic_limit"` label. The labeled series has been exported since
  v0.62.0, so a newer `rbgp doctor` still reads it from older daemons.
- Scripts that read `extended_communities`, `extended_communities_add` or
  `extended_communities_remove` from `rbgp` JSON now get strings such as
  `RT:65001:100` or `0x030c000000000008` instead of integers. The field
  types change in place in `rbgp-rib/1.1`, `rbgp-json/1.5`, the EVPN peer
  pages and `rbgp-ribdiff/1`, without a format version bump, because v1 has
  not been released. Decode them with the table in
  [Extended communities in JSON](crates/cli/README.md#extended-communities-in-json),
  or read the gRPC API, which keeps raw `uint64` values. VPN and
  labeled-unicast rows already carried daemon-formatted strings, and
  RT-Constrain rows a `route_target` string; in `rbgp` JSON and in the gRPC
  `VpnRouteEntry`, `LabeledRouteEntry` and `RtcRouteEntry` alike, only route
  targets and route origins whose `RT:`/`RO:` text named a different
  encoding change: the four-octet-AS type (`0x02`) with an ASN up to 65535,
  and the non-transitive types `0x40`, `0x41` and `0x42`. They now print as
  `0x` plus 16 hex digits; for example `RT:65001:9` for
  `0x02020000fde90009` becomes `0x02020000fde90009`. Other values print as
  before, and VPN FlowSpec `route_targets` keep their `0.65000:777` form.
  The snapshot converters now write `rbgp-ribsnap/2`; snapshots that tools
  wrote with an `rbgp-ribsnap/1` header and integer extended communities
  still compare unchanged, and the "From another rustbgpd" recipe in the
  [route-table diff guide](docs/how-to/ribdiff.md) passes the strings
  through with an `rbgp-ribsnap/2` header.
- A large FlowSpec rule set can exceed a client's default 4 MiB gRPC message
  limit when `ListFlowSpecRoutes` returns it whole; set `page_size` and
  follow `next_page_token`. A daemon that predates paging ignores
  `page_size` and answers whole with an empty token, so a paging client
  works against it.
- A config that still sets `[security.grpc] enforcement = "legacy"` now
  fails with a generic `unknown variant` error instead of the migration
  steps. Delete the whole `[security.grpc]` block only when the sole gRPC
  listener is an owner-only UDS socket (no group or world mode bits) without
  an explicit `grpc_uds.principal`, and no TCP listener is enabled; those
  clients are the implicit `local-operator`. Otherwise set
  `enforcement = "tier"` and keep or add a `[security.grpc.roles]` entry for
  each listener principal. See
  [`[security.grpc]`](docs/reference/configuration.md).
- On v0.61.0 through v0.84.x, an export-policy reload could leave an IPv4-
  or IPv6-unicast client with an outbound maximum, served through a shared
  update group, holding a dead route or missing an allowed one. v0.85.0
  stops new damage but does not rewrite a table that is already wrong. For
  a client without graceful restart, the session reset from restarting into
  v0.85.0 or later repairs the table, as does
  `rbgp neighbor <addr> reset` on an affected release; `refresh-out` does
  not. See
  [Repair after v0.61–v0.84 export-policy reloads](docs/reference/configuration.md#repair-after-v061v084-export-policy-reloads)
  to check a client, including one with graceful restart.
- gRPC clients of `GetPolicyStats` with `allow_partial` read
  `incomplete_peers` (field 4, `peer_address` and `peer_interface`) instead
  of `incomplete_peer_addresses`, whose field number 3 and name are now
  reserved. A client built against the old schema sees an empty list from a
  new daemon.
- Scripts that read `rbgp policy explain --direction import` JSON match
  `afi_safi` against `ipv4_unicast` or `ipv6_unicast` instead of the kebab
  spellings, read standard communities as `"high:low"` strings or
  well-known names instead of numbers, and treat an absent
  `set_local_pref`, `set_med`, `set_next_hop` or `as_path_prepend` as unset.
- Pre-v1 renames and exit-code changes, old to new. Update scripts,
  dashboards and clients together with the daemon and `rbgp`:
  - Metric `bgp_rpki_vrp_count` → `bgp_rpki_vrps` (same `afi` label and
    values). Replace it in PromQL, recording rules and alerts; the shipped
    [alert rules](examples/prometheus/rustbgpd-alerts.yml) and
    [Grafana dashboard](docs/grafana/rustbgpd-overview.json) already use
    the new name. A newer `rbgp doctor` or `rbgp top` reads only the new
    name, so against an older daemon it shows no VRP count.
  - EVPN route-row JSON key `peer` → `peer_address` in `rbgp evpn`,
    `rbgp evpn received`, `rbgp evpn advertised` (`evpn-peer-page-v1`),
    `rbgp evpn explain` and the `route` and `previous_route` objects of EVPN
    events from `rbgp watch` and `rbgp events`.
  - gRPC `AddGuardedFlowSpecRequest.revision` and
    `DeleteGuardedFlowSpecRequest.revision` → `admission_revision`
    (ProtoJSON `admissionRevision`). The field number stays 4, so a binary
    client built against the old schema keeps working. ProtoJSON and grpcurl
    clients must send `admission_revision` (or `admissionRevision`); a JSON
    request that still names `revision` fails with an unknown-field error.
  - `rbgp config diff <candidate>` exit codes: changes present 2 → 1, and
    any error 1 → 2. `config diff --history N` exits 1 for a committable
    preview (was 2) and 2 for an error (was 1); 3 still means rejected.
    `rbgp diff` subcommands now also exit 2, not 1, for an argument error
    found after parsing. `rbgp config plan` keeps 0 / 1 error / 2 changes /
    3 rejected. Upgrade `rs-config-render` with `rbgp`: its activation and
    recovery checks read the new `config diff` codes.
- Consumers of `rbgp policy conditional-advertisements --json` or of
  `ListConditionalAdvertisements` that read `attached_peers` must read
  `attached_neighbors` instead: one object per attached neighbor with
  `peer_address` and, for a link-local neighbor, `peer_interface`. Two
  neighbors on one link-local address are two entries, as before.
- Replace the removed whole-table family reads with their bounded
  pages: `ListVpnRoutes`, `ListLabeledRoutes`, `ListRtcRoutes` and
  `ListBgpLsRoutes` with `ListVpnRibRoutes`, `ListLabeledRibRoutes`,
  `ListRtcRibRoutes` and `ListBgpLsRibRoutes` with `view = BEST`;
  `ListEvpnRoutes` with `ListBestEvpnRoutes`; and `ListTopologyNodes` and
  `ListTopologyLinks` with `ListOrrTopologyNodes` and
  `ListOrrTopologyLinks`. Each old `peer_filter` becomes
  `source_peer_filter`, and the VPN and labeled string `afi_safi` becomes
  the typed `AddressFamily`. Follow `next_page_token` until it is empty. The
  removal waives the 90-day half of the deprecation notice and reverses its
  "no removal" note. Use `rbgp` v0.83.0 or later against this daemon:
  older binaries call the removed methods and get `UNIMPLEMENTED` for
  `rbgp evpn`, `rbgp rib vpn|labeled|rtc|bgpls` and `rbgp topology`. See the
  [upgrade note](docs/how-to/deployment.md#bounded-family-reads).

## [0.85.0] — 2026-12-04

### Added

- `bgp_rib_paced_fallback_total` has a new `cause` value, `cohort_lag`: a
  joiner fell 64 pages behind the Loc-RIB scan it shares with the other
  joiners of its update group, because its writer stayed full while theirs
  drained, and left that scan. It normally rescans on its own in pages and
  is not counted; the cause counts for the `initial_replay` job when it
  cannot. See the
  [paced-job fallbacks](docs/reference/operations.md#paced-job-fallbacks)
  reference.
- `bgp_rib_paced_fallback_total{job,cause}` counts each time a paced RIB job
  hands its work to a one-turn path: a dirty resync of the member's table, a
  one-turn initial table, or a synchronous group build. `job` names the paced
  work (`first_group_build`, `per_client_best_build`, `reload_build`,
  `initial_replay`, `source_departure`, `release_fanout`) and `cause` the
  condition, such as `scan_repair_limit` or `ineligible_shape`. Each fallback
  also logs a debug event with the peer, job and cause. Initial tables below
  the 10,000-route pacing threshold are not counted. See
  [Paced-job fallbacks](docs/reference/operations.md#paced-job-fallbacks).

### Changed

- After a non-GR source disconnects, the RIB sends larger unicast and
  FlowSpec withdrawal batches while its primary queue is empty. A queued
  update narrows delivery immediately and can apply at the next completed
  page when its routes are independent of the departure.
- The RIB resolves each outbound peer's `peer` label and its per-commit
  metric series (`bgp_rib_adj_out_prefixes`, `bgp_outbound_prefix_usage`,
  `bgp_outbound_prefix_blocking`, export `bgp_policy_routes_total` and
  `bgp_peer_update_group`) once per registration instead of on every
  Adj-RIB-Out commit, which took a few percent of RIB actor CPU when one
  peer's announcements fan out to hundreds of members. Metric names, labels
  and values are unchanged, including after a peer's series are removed and
  published again.
- A paced withdrawal after a non-GR source disconnects no longer takes a
  forced readiness checkpoint for each receiver and prefix that has no
  policy-filtered candidate, which shortens convergence for private
  receivers.
- During a paced unicast source departure, the RIB classifies each queued route
  batch once instead of re-inspecting its keys for every conflict page, which
  reduces departure work while many UPDATEs are waiting.
- Export-policy reloads and rollbacks skip building the denial prefix set
  when no moving peer needs it. If every source route key survives, the
  transition also skips a second scan for withdrawals.
- Bulk route input queued for the RIB is now bounded across all sessions,
  at 16,384 routes. When many peers send at once, for example every member
  of a route server answering the Route Refresh that an import-policy reload
  sends, the sessions beyond the bound hold their next message and TCP paces
  those peers, as for a full RIB channel. A small UPDATE (at most 16 routes)
  from a session with at most 16 routes unfinished takes no part of the
  bound, so an unrelated peer's change no longer waits for every member's
  answer to be applied first. Each session's messages keep their order. A
  message charges at most 1,536 routes against the bound, so one peer's
  oversized Extended Message never waits for the whole bound or holds it.
  See the [metric reference](docs/reference/operations.md).
- Unicast route input of more than 1,536 routes in one UPDATE, such as an
  RFC 8654 Extended Message, is now sent to the RIB in chunks of about
  1,536 routes, each charged its actual routes against the fleet-wide bound
  on queued route input and each waiting its own turn. Every route of one
  prefix stays in one chunk, and chunks already queued for the RIB share
  distribution passes of up to 16,384 routes. Another peer's messages are
  admitted between the chunks, and the session's later messages still
  follow them. Before, each message was charged at most 1,536 routes and
  sent whole, so ten Extended Messages of about 16,000 routes could queue
  about 164,000 routes ahead of an unrelated peer's UPDATE. Every message is now charged its
  actual routes, capped at the bound, including input that is not split
  (other families, FlowSpec or EVPN input, one prefix's many Add-Path
  paths). A full standard UPDATE of /24s is below the chunk size and is not
  split. See
  [ADR-0078](docs/adr/0078-inbound-rib-backpressure.md).
- When a source departure leaves the FlowSpec table empty, clean receivers
  reuse their advertised rule keys for withdrawals, avoiding a copy of each
  rule's components.
- When an UPDATE reaches a route-server group whose members' outbound
  queues are all full, the RIB records the members' previously admitted
  routes with two walks of the group table in total instead of two per
  member, so the turn that other peers' UPDATEs wait behind no longer grows
  with the number of members.
- During synchronous export-policy changes and rollback, neighbor listings
  and detail reads keep entry values for the named peers and members of their
  source and destination update groups. Other peers report current state,
  so a listing can contain observations from different times. Update-group
  comparisons still use a consistent pair of memberships.
- The RIB offers eligible timer and operator-read work between paced jobs
  using a shared 25 ms budget. An in-progress publication, an earlier FIFO
  update or an indivisible work unit can extend the wait.
- Route servers now build a cold per-client-best group in bounded steps for
  policy-free eBGP sessions limited to IPv4 or IPv6 unicast and without a
  configured role. Unrelated updates can run while the group ranks candidates
  and prepares the first member’s route-server controls. If sustained updates
  overflow the build's change log twice, the first member falls back to the
  one-turn build. The initial table replay still runs in one turn.
- A unicast update-group member that falls behind now resyncs in pages
  when its initial table would be paged (a table of at least 10,000 routes),
  instead of receiving its whole table in one RIB turn. The resync tick
  enrolls the same paced reconcile an interrupted initial replay uses: it
  rescans the table against what the member was sent, then withdraws what
  the table no longer holds, and other peers' updates run between its pages.
  A resync sends no End-of-RIB of its own. A paced replay, initial or
  resync, that rewinds more than 8 times now takes one resync counted
  `lag` whatever made it rewind (a dirty mark, a forced refresh or a
  release, not only a repair-log overflow).
- A new single-best unicast update-group member receives large initial tables
  in pages. The RIB can process other peers' updates between pages. A member
  whose writer fills resumes from its admitted routes, and receives End-of-RIB
  after its initial routes. A source session going down during the join, or
  more concurrent changes than the replay's change log holds, is sent with the
  remaining pages instead of restarting the member's whole table. A departure
  or burst that changes more than about 4,096 best paths during the join
  rewinds the member into a paced reconcile of its table instead of a
  one-turn resync, and End-of-RIB still follows the complete table. Churn
  that overflows the reconcile on more than 8 rescans takes one resync,
  counted with cause `lag`.
- A new member of a policy-free per-client-best route-server group now
  receives a large initial table in pages, as single-best members already
  do. Other peers' updates run between pages, and End-of-RIB follows the
  last page. A change during the join to the member's own slot, including
  its runner-up and its route-server control view, is sent as a repair of
  that key from the current table. A join under steady churn now completes
  once a page drains the queued repairs, instead of waiting for a turn with
  no new change. More than about 4,096 changed keys during the join still
  fall back to a full resync of the member's table. A per-client-best
  session with an export policy still receives its initial table in one turn.
- A first member with a group-shareable export policy can build its single-best
  unicast update group across RIB actor turns. Other peers can install route
  updates between build pages. Initial replay still takes one turn.
- During an export-policy reload or rollback, eligible single-best unicast
  peers can continue processing route updates while the RIB builds the new
  group's export table. The old policy remains in effect until commit. For
  peers still receiving their initial routes, the reload withdraws only
  routes already advertised to that peer.
- A route-server client with RFC 7947 control communities in a single-best
  update group now receives a large initial table in pages, as other
  single-best members already do, with its own view: rows its control
  communities suppress are left out, and the prepend and scrub rewrite is
  applied. When such clients rejoin together, each gets its own paged
  replay instead of the whole cohort's tables being sent in one RIB turn.
  A change during the join to a client's view, including a control
  community that the export policy hides, is sent as a repair of that key
  from the current table. A client that is the first member of its group
  still builds the group table in its registration turn, then receives its
  own table in pages. Past 64 concurrent paged joins, or when the paged
  joins in progress fill the admitted-key proof budget, a further joiner
  that could be paged waits for one of them to end, in arrival order,
  instead of receiving its whole table in one RIB turn. Each paged row finds
  its admission state by key, so the cost per row no longer grows with the
  table.
- A clean export-policy reload no longer releases the old update group's
  table inside its transition fence. The old table leaves service at the
  commit as before, and its memory is released in bounded turns afterwards,
  so unrelated route updates wait less during a large route-server reload. A
  table that cannot be released in turns is released at the commit as before
  and counted by `bgp_rib_paced_fallback_total{job="source_retirement"}`; see
  [Paced-job fallbacks](docs/reference/operations.md#paced-job-fallbacks).
- While the RIB retires a group table after a policy reload, an established
  source's unicast UPDATE can start its first route chunk in its admission
  turn when the next queued message closes the distribution window. The
  existing chunk budget and FIFO order still apply.
- A clean export-policy reload whose members enforce RFC 7947 route-server
  control communities now builds the destination group's control index while
  the reload prepares the destination, before the transition fence. The first
  such member no longer indexes the whole table inside the fence, so unrelated
  route updates wait less during a large route-server reload.
- After a source session goes down without graceful restart, the RIB sends
  large unicast and FlowSpec changes in batches. An unrelated unicast
  UPDATE at the head of the input queue can be applied between batches.
- Paged initial tables for joiners of the same update group now share one
  set of admitted-key proof keys instead of holding one each. The keys and
  their index (about 38 bytes per route) are charged to the 512 MiB proof
  budget once per group table, and each joiner adds a mask of one bit per
  route plus the keys it admitted that the shared set lacks. The walk of
  the group table that fills the set also runs once, not once per joiner.
  See the [RIB lifecycle reference](docs/reference/rib-lifecycle.md).
- When several members of an update group withdraw their own routes in one
  distribution pass, each of them now takes the group's shared withdrawals
  minus its own instead of walking every change in the pass on its own. The
  per-member walk, the per-change admission check and the hashed dedupe of
  every withdrawal are gone for those members; what remains for each is one
  ordered copy of the other members' withdrawals. The withdrawals each
  member receives are unchanged.
- The RIB admits a small unicast UPDATE (at most 16 routes) ahead of other
  sessions' queued session-down, session-up and table messages, so an
  unrelated peer's change no longer waits for a flap's whole fan-out. With
  700 route-server clients and 50 of them flapping at once, such an UPDATE
  waited behind every queued session end or member table: 7 key pages behind
  8 session ends and 31 behind 32 in the work-count test, now 1 behind 8, 32
  or 50. A session's own messages keep their order, as do all messages for
  one prefix; End-of-RIB, refresh, ORF updates, policy changes, injected
  routes, queries, a draining expiry timer and a first-group build keep
  strict arrival order for everything behind them, and so does a context
  change of an already registered session. The queue also keeps strict
  arrival order throughout while a conditional advertisement is defined,
  any outbound prefix limit is configured, RFC 9117 FlowSpec validation is
  enabled, or a planned restart's selection deferral may still hold a
  family. The trade: in a 50-member simultaneous flap the withdrawals reach
  surviving members later at the median, about 1.1 times with ordinary
  traffic and about 1.6 times while other peers send a steady stream of
  small UPDATEs, since each one admitted between departures costs a
  distribution pass. In exchange, unrelated updates no longer wait behind
  the queued departures. See
  [RIB lifecycle](docs/reference/rib-lifecycle.md#overview).
- When a large unicast source disconnects outside graceful restart, the RIB
  selects and retires its routes in pages so unrelated UPDATEs can run during
  teardown. The `source_departure_input` work histogram label measures each
  page.
  The RIB logs completion of each ordinary source teardown at the end of its
  actor poll.

### Fixed

- Add-Path sessions now use each family's exact limit in the first routing
  table. Initial End-of-RIB is no longer sent before those paths or repeated
  because limits differ between families.
- Back-to-back export-policy reloads keep old-group retirement paged.
  While the next destination preparation waits for the build slot,
  unrelated sessions can finish a refresh and deliver later route updates
  under the installed policy. Effective policy and limit changes keep their
  order against later updates.
- A batched unicast policy reload now clears a neighbor's earlier export
  refusal when the batch reserves an announcement for that route. This keeps
  its advertised-route count and subsequent withdrawals consistent.
- A clean export-policy reload discovers routes for a new destination group in
  bounded pages, so preparing the group no longer copies every Loc-RIB prefix
  before the RIB can service another update.
- If a session times out or drops its reply during an export-only cohort
  update, rollback now restores that member's prior export policy in the RIB
  as well as in the session before reporting the change fully compensated.
- A dataset reload, or its rollback, no longer clears the marker for
  export-policy work a peer already owed. The dataset step re-evaluates the
  export policy installed in the RIB, but doesn't replace it. It could clear
  that marker while the RIB kept the wrong policy, so later reloads no longer
  retried the work. Unless its result is ambiguous, the step now puts each
  peer's export marker back as it was before the step. The policy restore
  after a rejected dataset step also no longer sees export markers that only
  that step set. This keeps the retry. It doesn't prevent a wrong policy in
  the RIB or repair one that is already there.
- When many non-GR sources disconnect together, update-group receivers get
  their withdrawals sooner. Each paced departure poll now covers up to 16,384
  receiver-keys and 256 members, up from 256 receiver-keys. A departure that
  starts with another PeerDown already queued sends wide batches from its
  first page. While nothing admissible waits, a group key page holds up to
  1,024 keys whatever the roster size, so a typical departure reaches each
  member once instead of once per narrow page. Receivers that run their own
  export walk stay capped at eight per poll, and queued departures still run
  one after another.
- A paced departure no longer runs its first batch of units in the same actor
  turn that tore its source down, and a run of departure units stops before a
  unit that would overrun its 10 ms budget.
- A failed policy reload no longer triggers a safety stop solely because a
  neighbor stayed down while its import policy changed and was restored.
  If the connection ended during the reload, rollback requires confirmation
  from the RIB that no routes or outstanding work survived. In either case
  the neighbor keeps any refresh it already owed.
- A policy rollback no longer requires a RIB reply for a dynamic neighbor
  that acknowledged its previous export policy before registration. Neighbors
  already registered in the same rollback still require their own replies.
- A missed session-state reply during an export-policy change could leave
  a registered peer advertising under the previous policy after the daemon
  reported success. The daemon now asks the RIB to replace that peer's
  export policy. Retrying an unchanged honor setting can finish once the
  RIB confirms the replacement, without waiting for another state reply.
  A missing RIB entry does not clear a peer's outstanding export retry.
- Retain previously GR-stale routes when the RIB receives a second
  graceful restart from a session that exchanged the Notification bit.
  The peer's original End-of-RIB deadline still bounds the GR wait.
- When a reconnect is replaced while another family still awaits
  End-of-RIB under GR or LLGR, retain fresh routes in the GR families
  that already completed. The replacement can refresh them before its
  own End-of-RIB or stale timer removes the remaining stale routes.
  A family the reconnect listed only in its LLGR capability enters the
  LLGR stale phase, as it does when the reconnect's end arrives first.
- A one-prefix update to an update group no longer scans unrelated OTC-blocked
  winners or each member's retained exact-export refusals to count advertised
  routes.
- During graceful restart, export disposition and advertised-route explain
  can identify an ordinary local injection already admitted to a grouped
  neighbor, even after the group selects or withdraws a different route.
  Readback stays pending when the current export differs from the admitted
  row or the RIB could not retain proof. This also fixes a false `COMMITTED`
  for a grouped neighbor that had caught up after a missed update but had
  not yet received the route its group now holds.
- On batched unicast policy changes and rollbacks during planned restart,
  a route-server client with a complete list of admitted routes keeps the
  held family's ordinary advertisements until selection resumes. Permitted
  hold-exempt routes can still update immediately. On release, the client
  receives obsolete path withdrawals and current route attributes for the held
  family before any owed End-of-RIB. A successful reload does not mean all
  clients have converged. The configured restart window is usually 120
  seconds; a slow writer can finish later. Do not rely on a reload to
  withdraw a frozen route immediately. This change covers grouped unicast
  clients; clients receiving multiple paths use a separate export path.
- A rollback without a saved list keeps its existing behavior. If memory
  runs out at capture, on an admitted write, or during release, only that
  client returns to its existing recovery path. Check
  `bgp_update_group_recovery_fallback_total{cause}` for the memory limit
  or allocation failure; an absent list alone is not a memory failure.
- With 700 clients and 400,400 prefixes, a repair page serves one client
  and examines at most 1,024 route positions. Shared-table bit changes move
  no stored identities. A 4,004-key private overlay can shift 128,128 bytes
  per bulk edit; removing the first of 399,828 private keys can shift
  12,794,464 bytes. With 4,004 more keys, a private list can shift 12.93 MB
  for an edit (12.95 MB if the client receives all prefixes). A page that
  both withdraws and inserts can shift the list twice; growing the buffer
  may copy it once more. The 512 MiB daemon limit permits 38 such full
  private lists alongside one shared pool **before** growth, not 700.
  These are data-movement estimates, not measured pauses. In a 10,000-key
  private list, removing two low keys shifted 319,936 bytes; inserting two
  low keys shifted the same amount. In a separate eight-client release,
  each client grew from 1,027 to 1,154 IPv4 routes. Saved-list memory
  peaked at 105,980 bytes with all eight lists funded.
- Batched export-policy changes and restores apply each limited client's
  outbound admission rules during regroup. Each paced command moves at most
  one limited client. Eligible unlimited movers keep sharing their update.
  See the [reload matrix](docs/reference/reload-matrix.md) for the daemon-wide
  delays possible during a full-table resync, cold build or final cleanup.
  In a test with 32 clients, eight movers and 12,288 routes, a cold move took
  149 ms versus 140 ms on the previous code. On warm restore, settled daemon
  memory was 119 MiB versus 105 MiB in that confirmation run. Across 12
  repeated restores in a separate diagnostic, both versions returned to the
  same live group rows and admitted route keys after every restore.
- A single-best unicast peer joining a group can finish its initial table
  while another peer continuously changes an already advertised route.
- A paced unicast export-policy reload or rollback that moves the last
  member out of a group releases its old table in pages after committing.
  Single-best policy denials and the route-server control index share that
  page budget. The daemon logs when the old group has released its final
  page and identifies the SIGHUP policy batch that moved its members.
- A lagged grouped unicast receiver now gets a large batch of outstanding
  withdrawals in pages even after the live routing table has shrunk.
- After a paced export-policy rollback, `rbgp policy stats` shows counters
  for the restored policy as soon as the rollback is acknowledged.
- IPv4 and IPv6 unicast route-server clients using `per_client_best`
  receive their best eligible alternate when the preferred path is blocked
  by the Only-to-Customer egress rule.
- Route reflectors now refresh the ORIGINATOR_ID on retained unicast, EVPN,
  VPNv4/v6, labeled unicast, RT-Constrain, and BGP-LS routes when the source
  reconnects with a new BGP Identifier. Routes carrying their own
  ORIGINATOR_ID keep it.
- Grouped BGP receivers joining during startup selection deferral no longer
  receive a withdrawal for a prefix they never received when a route update
  overlaps their initial End-of-RIB.
- IPv4 and IPv6 unicast selection release now discards at most eight partial
  best-path selections per walk. After that, one prefix per call may finish
  beyond the usual 1,024-step budget. The
  `bgp_rib_paced_fallback_total{job="release_selection",cause="lag"}` counter
  records each such finish.
- `/readyz` now identifies stalled RIB ingest and other synchronous RIB
  work separately from an actual stalled export-policy transition.
- A rejected policy reload no longer fences the daemon just because a peer
  finished an earlier import refresh or export policy update. If the peer's
  policy did not change and the earlier work is still pending, rollback leaves
  it pending rather than reinstalling the same policy.
- When a full outbound queue refuses End-of-RIB after selection release,
  a receiver whose release replay had no missing rows retries the marker
  without rebuilding and resending routes from unrelated families.
- A sequential reload that changes a neighbor's policy and removes an unused
  policy or neighbor set no longer restores the neighbor's old policy. Policy,
  neighbor-set and peer-group deletions check the attachments already applied
  by that reload.
- Sequential configuration reloads now preserve each eBGP neighbor's accepted
  import and export policies when retrying an earlier change to
  `honor_graceful_shutdown` or `honor_blackhole`. Previously a reload could
  report success while a changed or newly added neighbor used the wrong policy.
- A clean export-policy reload now reconciles changed unicast routes against
  the prepared announcement list by key. A single change during preparation
  no longer makes the RIB inspect the entire list while ordinary UPDATEs wait.
- Clean export-policy reloads reuse the prepared destination's largest encoded
  message length when checking receiver ceilings. Replacing or withdrawing
  the longest route updates that maximum without rescanning all encoded lengths.

### Documentation

- [Known issues](docs/reference/known-issues.md) now records that an
  unrelated UPDATE missed the project's under-50 ms wait target during bulk
  unicast input at one measured route-server shape.
- The Unix socket example in the [gRPC API reference](docs/reference/api.md)
  now puts every grpcurl flag before the socket path. That page and
  [Use Cases](docs/explanation/use-cases.md) explain how to connect with
  grpcurl 1.9.2 and 1.9.3, which ignore `-unix` when dialing.
- The [RIB lifecycle reference](docs/reference/rib-lifecycle.md) now shows
  which source departures use paced fanout, how backpressured group members
  recover, and which neighbor summaries an export-policy change freezes.

### Upgrade notes

- `bgp_inbound_rib_backpressure_total` now also counts
  `cause="fleet_budget"`: bulk route input held for the daemon-wide ingest
  bound, which is ordinary pacing during bursts such as a reload's Route
  Refresh answers. Select `cause="channel_full"` to keep the counter's old
  meaning (a full RIB channel) in alerts and dashboards. During such bursts an
  operator outbound replay request also returns `ReplayUnavailable` more
  often, because it is refused while a session holds input; retry it. The
  counter gains a `cause` label, `channel_full` or `fleet_budget`; queries
  that select only `peer` still match.
- No configuration change is needed for the Add-Path initial limit fix. After
  a restart, rustbgpd may send fewer initial UPDATE and End-of-RIB messages
  on affected new sessions.
- A successful export-policy replacement applies the change and gives each
  affected peer a retry before replying. Unrelated dirty peers recover on
  the RIB resync tick. Operators waiting for all peers to catch up should
  check outbound convergence and `bgp_rib_outbound_dirty_peers` after the
  policy reply. A full writer can also leave an affected peer pending.
- Replacing a peer's export policy with a content-equal one, without changing
  its update-group membership, is now a no-op. An ungrouped peer used to take a
  full outbound resync for it.
- When every client moving to an export-policy group has an outbound
  prefix limit, the first mover can build the destination in one RIB turn.
  An unlimited client can still be in the original group. Emptying that
  group can free its table in one turn. Updates for unrelated peers can
  wait through either operation during a change or rollback. A limited
  client's move is a full-table step on large tables and can delay every peer on
  the daemon. Each paced command moves at most one limited client.
  During startup, summary capture can revisit family waiters for each client.
- `bgp_rib_paced_fallback_total` now counts a declined paced path, a restart,
  or a handoff to recovery. A successor may itself run in pages. For policy
  cohorts, `policy_inventory/dirty_proof_retired` records a discarded export
  proof after a dirty-row repair fails. Encoder drift or inconsistent retained
  lengths add one `policy_inventory/proof_state`. A fresh fenced probe can
  still succeed. A `committed` cohort adds no terminal fallback. Both
  `fallback_handoff` and
  `fallback_cleanup_error` add one `job="clean_transition"` event with the
  original cause. Continue using `bgp_rib_policy_transition_total` to track
  cleanup errors. Historical cohort outcomes cannot identify the original
  refusal cause.
  [Dashboard queries and compatibility series](docs/reference/operations.md#upgrading-policy-transition-dashboards).
- `bgp_rib_outbound_owing_fallback_total` can read lower than on the previous
  release: it no longer counts closed receivers, repeat evictions of the same
  receiver, or refusals already handed to recovery.
- Operators who added or changed an eBGP neighbor during a sequential reload
  with an outstanding `honor_graceful_shutdown` or `honor_blackhole` retry
  should verify its received and advertised routes against the intended
  policies. With `ebgp_requires_policy = false`, a newly added neighbor could
  receive routes its configured export policy denied. With
  `ebgp_requires_policy = true`, it could miss routes its policy permitted.
  Neither setting prevents every form of this policy mismatch.
- `bgp_rib_paced_fallback_total` has a new `cause` value, `cohort_lag`, and a
  new `job` value, `grouped_resync`, for a lagging unicast group member in a
  shape that still takes the one-turn resync. A dashboard or alert that lists
  `cause` or `job` values needs the new ones. `bgp_rib_outbound_dirty_peers`
  keeps counting a member that resyncs in pages until its reconcile
  completes. See
  [Paced-job fallbacks](docs/reference/operations.md#paced-job-fallbacks).
- `bgp_rib_inbound_overtake_total{seam}` counts small UPDATEs admitted ahead
  of other sessions' queued messages, by seam (`departure`, `drain`,
  `receive`), and `bgp_rib_ingest_channel_depth` can now read up to 1,024
  above the channel capacity, because it includes the messages read ahead.
- A mass join of one update group no longer waits for proof budget below the
  64-join limit, and `bgp_update_group_recovery_bytes` and its peak grow by
  the shared proof keys once rather than per joiner. Joiners of different
  groups still each need their own keys and can wait for budget.
- A dataset reload can now be rejected before it changes anything, with
  `has unsettled policy refresh work`, because real export work is still
  owed. Clearing the marker could hide that work. A reload that retries
  policy work for that peer can settle it: for example, a generation-route
  reload without a dataset change, once the peer answers. Then repeat the
  dataset reload. If the peer's session restarts first, the RIB can already
  have the right policy, but the marker and the rejection stay until that
  retry.

## [0.84.0] — 2026-11-22

### Added

- `bgp_rib_outbound_eviction_recovery_seconds{outcome}` measures one
  receiver's recovery build after an owed-row cap eviction or when a dirty
  resync during an EVPN selection hold defers a rebuild until release. A
  refused data commit has its own series. See the
  [metric reference](docs/reference/operations.md).
- `bgp_rib_outbound_owed_drain_step_seconds{scope}`: the duration of one
  owed-route drain step toward one receiver on the RIB actor, with `scope`
  `cursor` (IPv4 or IPv6 unicast or labeled unicast, or EVPN, owed whole),
  `keyed` (a receiver's owed routes) or `whole` (one whole-family pass of
  another family). Bucket edges include 50 ms and 250 ms. See the
  [metric reference](docs/reference/operations.md).
- Config diffs and SIGHUP errors name individual restart-required RPKI, BMP
  and MRT fields. Credential values, free-form BMP text and MRT paths are
  redacted. `rbgp config last-reload` and the `GetLastSighupReload` RPC list
  the fields observed to require a restart. The versioned CLI JSON envelope
  advances to `rbgp-json/1.5`.
- `ListSessionEvents` reports `evicted_total` and `oldest_retained_unix_ms`,
  `bgp_session_event_history_evicted_total` counts evictions, and
  `NeighborState.last_error_unix_ms` records when `last_error` was set.
  `rbgp events sessions` prints a stderr note after an eviction, and
  `rbgp neighbor` shows when the last error occurred, in JSON as
  `last_error_unix_ms`. The proto fields are additive.
- During a startup IPv4 or IPv6 unicast selection release, a
  `ListReceivedRoutes`, `ListBestRoutes` or `ListAdvertisedRoutes` client can
  set `accept_releasing` to read the rows already committed. Every page from
  this daemon carries `selection_release.releasing_families`, including empty
  and final pages. A client that omits the opt-in gets its page after the
  release, and readiness counts and `bgp_rib_loc_prefixes` keep the last
  complete value until it finishes. A limited `rbgp rib` query opts in and
  names the releasing families after the rows, and in JSON as
  `releasing_families`; against an older daemon the text reports that release
  status is unavailable and JSON omits the field. The proto fields are
  additive. See [pagination](docs/reference/api.md#pagination).

### Changed

- `bgp_rib_actor_turn_duration_seconds` and
  `bgp_rib_actor_work_duration_seconds` gain a 250 ms bucket edge
  (`le="0.25"`), between the existing 200 ms and 500 ms edges, so a turn or
  work unit can be placed against a 250 ms bound. The existing edges are
  unchanged and buckets are cumulative, so queries and dashboards that read an
  existing `le` value, `_sum` or `_count` are unaffected; each series exports
  one more bucket line. See the
  [metric reference](docs/reference/operations.md).
- After non-unicast selection release, receivers get End-of-RIB over several
  RIB turns. Outstanding release work runs every 10 ms. An uncontended VPN
  release visits up to eight receivers per tick. An RT-Constrain membership
  rebuild releases up to two completed holds per tick after the initial batch.
  A full writer keeps its ordinary retry deadline: a refused End-of-RIB is
  offered again one second later. Due retries then run eight receivers per 10
  ms tick until each has had one offer, and the next round waits another
  second. `bgp_rib_dirty_resync_total` no longer counts ticks that only retry
  or release End-of-RIB markers.
- MRT dumps encode and write bounded chunks instead of retaining a second
  complete route table and encoded file. Peer metadata is captured at the
  start; peers joining during a dump are excluded. EVPN steps visit at most
  4,096 slots, including vacancies, and use temporary disk sorting to retain
  record order. Owned route chunks and encoded records each have an 8 MiB cap;
  an oversized prefix fails the dump without publishing a partial file. A
  neighbor whose EVPN table is removed, cleared or replaced mid-dump keeps the
  rows already read and the rest is skipped as withdrawn. The dump is staged
  in the output directory for its whole duration, and startup removes stage
  files a previous process left behind. See
  [dump consistency and limits](docs/reference/configuration.md#what-one-dump-shows).
- When the first member of an eligible unicast update group joins a RIB with
  at least 10,000 best routes, the RIB can install unrelated updates while it
  builds the group table. The initial member replay follows publication of the
  complete table. This applies to plain single-best unicast groups with no
  export policy or peer-specific export controls. A policy change that needs
  the same unfinished table keeps the old policy in effect until the table is
  ready and earlier route updates have reached distribution. A cold
  registration can reclaim an unused table left by a completed policy
  preparation. When a policy change needs a different cold destination,
  unrelated updates can still reach peers under the installed policy while the
  first build finishes or the unused table is retired.

### Removed

- Removed `rustbgpd --migrate-config downgrade-v0.64` and its `--validator`
  option. To roll back to v0.64.0, restore a config that release accepts or
  use the v0.83.0 offline tool to convert the RFC 8212 posture. See the
  [rollback procedure](docs/how-to/deployment.md#rollback).
- The deprecated config key spellings `max_prefixes_ipv4`,
  `max_prefixes_ipv6`, `max_prefixes_received_ipv4`,
  `max_prefixes_received_ipv6`, `max_prefixes_out_ipv4`,
  `max_prefixes_out_ipv6` and `recovery_delay_secs` are no longer accepted.
  The published JSON schema no longer lists them.

### Fixed

- An administrative reset (`rbgp neighbor reset`, gRPC `ResetNeighbor`) no
  longer leaves the peer's routes retained under graceful restart or LLGR in
  two cases. When the peer negotiated the RFC 8538 N bit and draining queued
  output before the close raised Cease / Out of Resources, that plain Cease/8
  made both sides retain each other's routes; it is now sent as a Cease / Hard
  Reset carrying the Cease/8. When the reset found the session Idle after an
  earlier graceful-restart loss, it only restarted the connection and left the
  retained routes stale; it now purges them first. See
  [Reset a peer session](docs/reference/operations.md#reset-a-peer-session).
- A paced first-member update-group build no longer starts over repeatedly
  while another peer sends large UPDATEs. With Extended Message, one UPDATE
  can change 2,048 or more best routes; a steady stream of them changed routes
  faster than the build picked the changes up, so the build threw its partial
  table away and began again for as long as the stream lasted. The build now
  picks up changes on every one of its turns while more than 2,048 are
  waiting, which matches the rate at which route input can change best routes.
- When a config transaction (`ApplyConfigTransaction` or gNMI `Set`) has
  applied new policy chains live and then fails to publish the candidate, its
  rollback now restores the prior chains instead of re-applying them as a new
  forward edit. Previously the rollback went through the forward edit's
  qualification, so a peer that came up without Route Refresh after the apply
  made the whole rollback refuse, and every target kept the candidate chains
  until the daemon fenced.
- Aborting, canceling (gNMI) or timing out a commit-confirmed config
  transaction now restores the prior import policy even when a peer lost Route
  Refresh inside the confirm window. Before, the rollback was applied as a new
  import edit, which is refused for such a peer, so it failed with
  `abort_failed` / `auto_revert_failed` and the unconfirmed candidate kept
  running behind the mutation fence. The prior policy is installed and that
  one session is reset so the peer resends its routes under it; a forward
  import edit for such a peer, including a history rollback, is still refused.
- A route change event no longer rebuilds the whole table of every
  update-group member that is waiting to be resynced in the same RIB actor
  turn. This covers an UPDATE, a withdrawal, a route injection, a source
  session going down, an RPKI or ASPA validation change, a graceful-restart or
  LLGR stale sweep and an End-of-RIB stale purge, including an End-of-RIB with
  nothing stale and a source going down with no routes left. Those members
  were resynced inline, one after another, so with many members dirty after
  backpressure one unrelated event could hold every other peer's updates for
  seconds, and for minutes at full-table scale. The event now leaves each
  dirty member to the resync tick, which rebuilds one member per slice within
  its poll budget, and records the change in the member's withdrawal residue
  as it does when the member's channel is full.
- Disabling a peer (`rbgp neighbor disable`, gRPC `DisableNeighbor`, a config
  `admin_down`) or deleting it (gRPC `DeleteNeighbor`, `rbgp neighbor delete`,
  removal by a config reload) no longer leaves routes retained when the peer
  negotiated RFC 8538 Notification Graceful Restart. The plain Cease /
  Administrative Shutdown made both sides keep each other's routes as stale
  for the restart time, then any LLGR stale time, although the session was not
  coming back. The NOTIFICATION is now a Cease / Hard Reset wrapping the
  Administrative Shutdown and any RFC 9003 shutdown communication (RFC 8538
  §5.1, §5.2), as is a Cease / Out of Resources raised while the teardown
  drains queued output. A disable that finds the session Idle or reconnecting
  purges routes still retained from an earlier session loss. A dynamic peer
  removed because a config rollback left no range that admits it, and an
  interface-only (unnumbered) neighbor removed from the configuration, are
  handled like a deleted peer. The session-crash and maximum-prefix latches
  stop the peer the same way; a maximum-prefix breach already sent its own
  Cease as a Hard Reset. See
  [Enable / disable a peer](docs/reference/operations.md#enable--disable-a-peer).
- Pace export-policy reload and rollback for changed residual peers with no
  currently sendable address family. These peers can still enumerate the
  routing table during regrouping; their work now uses the existing paced
  commands. One peer's full-table operation remains a single actor turn.
- During post-restart EVPN selection deferral, a receiver that needs an EVPN
  rebuild continues to receive resyncs and refreshes for its other families.
  Its EVPN withdrawals precede the family's End-of-RIB after selection
  resumes.
- A receiver that holds EVPN outside an update group and is owed the whole
  family is no longer sent it as one table-sized operation outside its
  outbound credit. That happened after an RFC 4724 selection release, and when
  the EVPN routes a receiver was owed exceeded a quarter of its table. EVPN
  now uses the row cursor unicast uses: one shared list of the route keys that
  changed while any receiver owed the family, and at most 1,024 routes per
  step toward each receiver, each step an ordinary update charged against that
  receiver's credit, with the End-of-RIB after the last step. A selection
  release records its whole inventory in that list once, so a receiver that
  joined during the hold also gets the routes whose best path did not change.
- After post-restart EVPN selection resumes, a receiver whose EVPN rebuild has
  been sent no longer waits for an IPv4, IPv6 or VPN selection hold before its
  EVPN ROUTE-REFRESH is answered, and the eviction-recovery histogram counts
  that rebuild once.
- A receiver's advertised EVPN table no longer copies every stored route when
  it grows. The routes were stored inside the table's hash buckets, 208 bytes
  each with the key, so the growth steps at 28,672, 57,344 and 114,688 routes
  moved 6, 12 and 24 MB inside one insert. Every EVPN receiver holds about the
  same routes, so all of them took the same step inside one inbound UPDATE,
  and every peer's updates waited behind it. The routes now live in a slab
  that does not move them, and the table holds 68-byte entries that point into
  it and grows one sixteenth at a time: up to about 900,000 routes per
  receiver no single insert moves more than 2 MiB. Past that a growth step
  moves one sixteenth of the table's entries, 3.9 MB at 911,000 routes. The
  evidence is a work count in a unit test, not a timing.
- When an outbound commit reserves space for new EVPN routes under a readiness
  owner, it now grows the receiver's first route segment in that reserve.
  Previously, with 1,024 new routes per batch, the ninth reserve grew the
  segment from 8,192 to 16,384 slots and its first insert grew it again to
  65,536. The reserve now grows directly to 65,536. Each old growth operation
  had 8,192 initialized slots (1,179,648 bytes) per receiver. The allocator
  can grow in place. The same sizing rule applies when an update group seeds a
  receiver's private table.
- A policy restore that fails partway, during a SIGHUP generation rollback or
  the interface-only restore after a failed peer-group change, no longer
  unwinds the chains it already restored back to the candidate chains it was
  removing. Previously a restore that failed in a batched export cohort, its
  RIB transition, its deferred Route Refresh (for example, a peer that came up
  without Route Refresh), or the per-peer remainder reinstalled the candidate
  import and export chains on the peers it had already restored before the
  daemon fenced.
- When an update-group member owes withdrawals and lacks a complete record of
  its advertised routes, its unicast or VPN route refresh now follows resync.
  The same applies after such a member leaves its group, or joins one from a
  private table, before it refreshes. The peer receives its withdrawals before
  the refresh can purge those routes; before, it received one redundant
  withdrawal after End-of-Route-Refresh.
- The end of an End-of-RIB hold no longer exports the families a receiver is
  still owed inside the one RIB turn that handles it. After an RFC 4724
  selection release, a receiver outside an update group is owed the released
  table; the end of a planned-restart grace window, the RT-Constrain
  membership hold or its cap, or the ORF cap then sent every such receiver its
  whole owed table in that turn, without reading its outbound credit. Grace
  windows share a deadline, so a planned restart brought back a turn that grew
  with receivers times routes and held every peer's updates, queries and
  timers behind it. These releases now send only the End-of-RIB markers whose
  table is complete, and the resync tick delivers each owed family, one family
  of one receiver per step, after reading that receiver's credit.
- A distribution pass with no route change, such as each resync tick slice
  while any peer is dirty, no longer captures an admitted-key recovery proof
  for every clean update-group member whose outbound queue is full. The pass
  sends those members nothing, so each proof was released unused, and the next
  slice or one-second retry walked their group tables again. Such turns now
  cost less CPU and finish sooner. A pass that changes a route, a forced
  refresh and a complete EVPN feed still capture before the table moves.
- A live import policy edit (SIGHUP, gRPC policy mutation, or in-place
  neighbor update) for an Established peer that did not negotiate Route
  Refresh is now rejected before any session is modified. Previously the
  candidate chain was hot-applied, the refresh failed and the edit was rolled
  back and reported as cleanly restored, while UPDATEs received in between
  stayed accepted under the candidate chain.
- A receiver that is owed a whole IPv4 or IPv6 labeled-unicast family is no
  longer sent it as one table-sized operation outside its outbound credit.
  That happened after an RFC 4724 selection release, and when the labeled
  routes a receiver was owed exceeded a quarter of its table. Labeled unicast
  now uses the row cursor unicast and EVPN use: one shared list per address
  family of the prefixes that changed while any receiver owed the family, and
  at most 1,024 prefixes per step toward each receiver, each step an ordinary
  update charged against that receiver's credit, with the End-of-RIB after the
  last step. A selection release records its whole inventory in that list
  once, so a receiver that joined during the hold also gets the routes whose
  best path did not change.
- An outbound prefix limit installed by a reload on an update-group member
  that had not yet received the group's latest routes, such as a member whose
  first session established during a graceful-restart selection hold while its
  outbound queue was full, now starts from the prefixes that member was
  actually sent. It used to start from the group's desired routes, so a route
  deleted before it ever reached the member stayed counted after the hold
  released, although the member never received it and no withdrawal was owed.
  The routes on the wire were correct. The reload's limit check now measures
  the same prefixes, so a limit below what such a member still holds,
  including a route whose withdrawal has not reached it yet, is refused before
  anything changes instead of being installed over its limit.
- The RIB no longer scans all peers to arm the End-of-RIB retry timer. Each
  tick checks at most eight peers for marker retries.
- Ordinary eBGP advertisements now omit a learned route's MULTI_EXIT_DISC
  unless outbound policy sets a MED for that advertisement. Locally originated
  routes, iBGP advertisements and transparent route-server exports retain
  their MED.
- The first outbound advertisement honors the session's negotiated prefix
  filter even when sender registration is deferred. An `IMMEDIATE` update
  releases that family's initial advertisement. A `DEFER` update keeps the
  family waiting for a later refresh.
- A receiver that walks a VPNv4, VPNv6, labeled-unicast or EVPN family through
  the row cursor into its own Adj-RIB-Out (after an RFC 4724 selection
  release, for example) now has that table sized once, while it holds at most
  2,048 routes. Before, each 1,024-key step reserved only its own rows, so the
  table's hash indexes doubled again and again during the walk, and every
  receiver walking the same list doubled in the same steps. The freed tables
  stayed resident in the allocator while paused receivers kept the daemon
  idle, which raised peak memory when many private VPN receivers were rebuilt
  at once. The size comes from each address family's own sample once the
  walk's cursor steps have read at least 512 of its keys and committed at
  least 256 of its routes: the routes those steps committed per entry of the
  shared key list they passed, at most one route a key, times the entries
  still ahead of the cursor in the release's inventory. That inventory is
  logged in one pass in hash order, so the keys read first are a fair sample
  of the rest of it; keys that arrive in later passes come in arrival order (a
  source, VRF or Route Target at a time), so none of them is counted, and the
  table grows step by step for them as before. Routes that reach the table any
  other way (held before the walk, or sent from the receiver's own owed keys)
  do not count. The table is presized only when the release inventory's sample
  was taken with no change to the list or the receiver's acceptance; otherwise
  it grows as before. So a key logged into the list after the inventory (a
  re-announcement, withdrawal, relabel or best-path change), an RT-Constrain
  membership change, or a resync of the receiver before the estimate means the
  walk makes no estimate. A receiver whose export policy uses a policy dataset
  makes no estimate at all: a dataset swap takes effect for the walk before
  the receiver's re-evaluation runs, so its sample could mix rows from both
  contents. A change after the estimate (a withdrawal, for example) leaves the
  reservation in place, as the whole-family send did. A receiver whose export
  policy or RT-Constrain membership accepts a fraction of the release's
  inventory therefore gets a table sized to that fraction of it, and VPNv4 and
  VPNv6 (or the two labeled families) sharing one table are each sized by
  their own acceptance. An Add-Path receiver's route index is sized for one
  path a key and grows past it step by step; its key index is sized for the
  keys it accepts. A family without such a sample adds nothing, and a cursor
  that starts because a receiver's owed keys passed their byte cap makes no
  estimate. A table that already holds more than 2,048 routes is not resized
  this way. Unicast, whose table is sized from the Loc-RIB when it is created,
  and VPN owned by an update group are unchanged.
- Route-server clients with `per_client_best = true` no longer converge slowly
  after a restart. The paced startup release of a unicast family delivered
  such an update group one prefix and one client at a time while the
  route-processing lane was closed to other input, so a release that takes
  seconds for an ordinary group took tens of seconds and delayed unrelated
  UPDATEs by seconds. The group's prefixes are now ranked in bounded steps,
  staged together and sent to 16 clients a step, in one message for each
  stage. A stage holds prefixes of one batch of up to 1,024 and closes at
  2,048 work units, counting one unit for each prefix and one for each of its
  denied or control-community-suppressible candidates. A batch of prefixes
  with no such candidate is one message; a batch that carries them is several.
  No route was lost or wrong. A prefix with more than 128 denied or
  control-community-suppressible candidates is still released on its own.
- One peer's burst no longer delays every other peer's updates for the length
  of the burst. Each session now stops reading its socket while 1,536 routes
  it already sent are unfinished in the RIB and resumes at 1,024, so the RIB's
  input queue holds a bounded number of route entries per source and TCP paces
  the sender. The limit counts route entries, not messages: about two UPDATEs
  of roughly 1,000 routes, or up to 1,536 one-route UPDATEs. Previously a
  session queued its whole burst ahead of other peers: in the transport
  harness, 150,000 routes sent at once toward 150 private receivers made an
  unrelated peer's update wait about 15 s. The wait still grows with the
  number of peers bursting at once. See
  [ADR-0078](docs/adr/0078-inbound-rib-backpressure.md).
- A rollback that puts a prior import policy back on a peer that did not
  negotiate Route Refresh now resets that one session instead of leaving the
  outcome ambiguous. The prior policy is installed first, and the peer resends
  its routes under it when it reconnects. This covers a config transaction
  (`ApplyConfigTransaction` or gNMI `Set`) whose candidate could not be
  published, and the compensation of a failed live policy or peer-group edit.
  It also closes a gap in that compensation: a peer that took the new policy
  while down and came up without Route Refresh used to keep the routes the new
  policy accepted while the edit reported a complete rollback.
- A peer that requests a route refresh while backpressure delays its initial
  End-of-RIB now receives the refresh after that marker. Peers using Enhanced
  Route Refresh receive both BoRR and EoRR for the original request.
- A unicast route refresh received during deferred registration now gets its
  response if selection finishes before the outbound session is registered.
- When a graceful-restart selection hold released, a forced resync it had
  deferred for a receiver outside any update group (from an Address Prefix ORF
  refresh with When-to-refresh IMMEDIATE, or an outbound refresh such as a
  GShut toggle) ran on the held IPv4 or IPv6 unicast best paths before the
  release selected new ones. If that receiver's full outbound queue still owed
  a withdrawal from before the hold, for a route the source announced again
  inside it, the receiver got the withdrawal in one UPDATE and the new route
  in the next. For a blackhole (RTBH) host route the receiver briefly had no
  blackhole route. The deferred resync now runs after the release's unicast
  selection, so such a receiver gets one UPDATE that replaces the row.
- An RFC 4724 selection release no longer exports the released family to every
  receiver that holds it in its own Adj-RIB-Out (EVPN, labeled-unicast,
  FlowSpec, BGP-LS and RT-Constrain receivers, and unicast or VPN receivers
  outside an update group) inside the one RIB turn that handles the release.
  That turn grew with receivers times routes and held every peer's updates,
  queries and timers behind it. The release now records the family as owed to
  each such receiver and the resync tick sends it, one receiver per step.
- Complete family selection and shared group staging before replaying pending
  outbound resyncs at graceful-restart selection-hold release. A receiver
  whose writer was full and whose outbound refresh was pending could receive a
  withdrawal followed by a re-announcement of a route re-received during the
  hold. This affected grouped unicast, received FlowSpec rules, VPN, labeled
  unicast, private EVPN, and BGP-LS. Resyncs now use the released selection
  and staged group tables, with End-of-RIB afterward; refused sends retain
  their recovery obligations.
- A session ending while a paced first-member update-group build holds an
  export-policy change for that peer no longer makes every other peer's
  UPDATEs wait for the rest of the build. The session end (peer down,
  graceful-restart entry, or a late end handed off by a dropped session) had
  to follow the pending policy change, and it was held at the head of the
  RIB's input queue, so nothing behind it was read until the build finished:
  about 2,000 actor turns on a 1M-route table. It is now kept in the ordered
  window that already holds later policy commands, and it runs right after the
  policy change commits and before any newer input.
- A unicast advertised-route table moves far less memory when its prefix index
  grows. Each receiver's table and each update group's shared table indexes
  its prefixes in a trie whose cells sit in one vector that doubles by copying
  and cannot be reserved ahead. A cell was a 24-byte list of path IDs and
  route handles, so the doubling at 1,048,576 cells moved 24 MiB inside one
  insert, and every peer's updates waited behind it. A cell is now 4 bytes:
  the route's handle for a prefix advertised with one path, or the slot of a
  path list kept beside the table for a prefix advertised with several. The
  same doubling moves 4 MiB. The move still grows with the table: it is six
  times smaller, not bounded. The evidence is a work count in a unit test (1.2
  million prefixes, no insert above 6 MiB), not a timing. How many cells a
  table needs depends on the order its prefixes arrive in, between about one
  and three per prefix. The trie's node vector, 16 bytes per slot, is
  unchanged and still doubles the same way: on a sparse prefix shape arriving
  in hash-like order it moves 8,388,608 bytes in one insert, before and after
  this change.
- A receiver outside an update group that is owed a whole IPv4 or IPv6 unicast
  table is no longer sent it as one table-sized operation outside its outbound
  credit. That happened after an RFC 4724 selection release, and when the
  routes a receiver was owed exceeded a quarter of its table; each such send
  was one RIB turn that grew with the table and held every peer's updates
  behind it. The RIB now keeps, per address family, one list of the routes
  that changed while any receiver owed the family, and sends each receiver the
  next routes after its position: at most 1,024 per step, each step an
  ordinary update charged against that receiver's credit. The family's
  End-of-RIB follows the last step.
- The RIB processes an IPv4 or IPv6 unicast startup selection release in
  batches so it can service incoming updates while rebuilding the family. Each
  peer's initial End-of-RIB follows its admitted routes.
- A receiver that is owed a whole VPNv4 or VPNv6 family is no longer sent it
  as one table-sized operation outside its outbound credit. That happened
  after an RFC 4724 selection release, and when the VPN routes a receiver was
  owed exceeded a quarter of its table. VPN now uses the row cursor unicast,
  labeled unicast and EVPN use: one shared list per address family of the
  route distinguisher and prefix keys that changed while any receiver owed the
  family, and at most 1,024 keys per step toward each receiver, each step an
  ordinary update charged against that receiver's credit, with the End-of-RIB
  after the last step. A selection release records its whole inventory in that
  list once, so a receiver that joined during the hold also gets the routes
  whose best path did not change, and a policy dataset re-evaluation records
  the keys it re-evaluates.

### Documentation

- The Add-Path `receive_max` reference now records the measured per-UPDATE
  best-path selection cost at the default 1,024-path cap, at 65,536 stored
  paths, and under LLGR cycling, for VPN, labeled unicast and unicast.
- The ASPA conformance page tracks draft-ietf-sidrops-aspa-verification-31 (17
  November 2026). No received-route verdict changes since -28; the rows for
  the checks that precede verification, mitigation, iBGP, Roles, Complex
  peering, logging and OTC follow the new wording and section numbers, and the
  provider authorization row is Partial: a merged provider set keeps AS 0
  where §5.3 now removes it.
- [Known issues](docs/reference/known-issues.md) now records that a disabled,
  administratively down, deleted or administratively reset Notification GR
  peer keeps its routes stale in v0.83.0 and earlier, and the limits that
  remain on long RIB turns toward private receivers: ordinary UPDATE bursts,
  and whole-family sends outside the outbound credit for families other than
  IPv4 and IPv6 unicast. It also records the long turns of v0.83.0 and earlier
  that are fixed since: selection release, the other End-of-RIB hold releases,
  and IPv4 and IPv6 unicast whole-family sends.
- Correct the RFC 9494 export reference and describe what receivers without
  LLGR see after promotion. The reflector withdraws stale routes over eBGP.
  Over iBGP it retains `LLGR_STALE`, adds `NO_EXPORT` and sets `LOCAL_PREF` to
  zero.
- A new [RIB lifecycle](docs/reference/rib-lifecycle.md) reference page
  follows a session through the RIB stage by stage. It opens with a matrix of
  session shape against stage that names the longest unit of work in each cell
  and marks it paced (other peers' updates run in between), bounded turns
  (they do not), one table-sized turn, or not measured, with the test or
  receipt behind every paced mark. It covers a session coming up, steady
  state, a receiver falling behind (owed rows, the row cursor of the seven
  keyed families, eviction and resync), refresh, ORF and RT-Constrain, policy
  changes, restart and a session ending, and lists the invariants the RIB
  keeps with the tests that pin them. The
  [architecture](docs/explanation/architecture.md) page's data flow, peer
  establishment and dirty-peer resync passages now describe update groups and
  owed rows and link to it.
- A new [receipt](docs/perf/first-group-build-registration-2026-11.md)
  publishes the paced first-group build measurement. At 1M routes, during the
  first policy-free plain-unicast group build, unrelated UPDATE latency fell
  from 2,209 ms to 0.60 ms. Sessions with export policy, a configured role,
  per-client-best, or mixed families can still take the synchronous build
  path.
- Document the extra full-peer replay when a family releases while another
  unicast or VPN family remains selection-deferred: at most one additional
  resync attempt per affected receiver in each staging or release pass, with
  normal writer refusal retries still applicable.

### Upgrade notes

- Rename these keys before upgrading, in `[[neighbors]]` and `[peer_groups.*]`
  tables and in `[[ethernet_segments]]`: `max_prefixes_ipv4` becomes
  `max_prefixes_ipv4_unicast`; `max_prefixes_ipv6` becomes
  `max_prefixes_ipv6_unicast`; `max_prefixes_received_ipv4` becomes
  `max_prefixes_received_ipv4_unicast`; `max_prefixes_received_ipv6` becomes
  `max_prefixes_received_ipv6_unicast`; `max_prefixes_out_ipv4` becomes
  `max_prefixes_out_ipv4_unicast`; `max_prefixes_out_ipv6` becomes
  `max_prefixes_out_ipv6_unicast`; `recovery_delay_secs` becomes
  `recovery_delay_seconds`. A config that still uses an old key fails
  `rustbgpd --check` and boot with an error naming the replacement key.
- Scripts that call `rustbgpd --migrate-config downgrade-v0.64` or pass
  `--validator` now fail. To prepare a rollback to v0.64.0, run that
  conversion with the v0.83.0 binary or restore a config v0.64.0 accepts. See
  the [rollback procedure](docs/how-to/deployment.md#rollback).
- On startup, the general FIB installer rewrites a valid v1–v4
  `fib-owned.json` as v5 and reads it back to verify the replacement. If you
  have an older receipt, run this release and verify the on-disk version
  before moving to a release that requires v5. See the
  [package upgrade procedure](docs/how-to/deployment.md#upgrade).
- eBGP neighbors no longer receive the MULTI_EXIT_DISC of a route learned
  from another peer on ordinary advertisements, as RFC 4271 §5.1.4 requires.
  A neighbor that relied on the propagated value needs an export policy that
  sets the MED. Received MEDs still take part in route selection and policy
  matching; locally originated routes, iBGP advertisements and transparent
  route-server exports keep their MED.
- When the shared 4096-event session history is full, a peer's repeated
  pre-Established `state_change` retries are now evicted before any
  `established` or `lost` event, so a flapping peer no longer pushes out other
  peers' transitions. A nonzero `evicted_total` from `ListSessionEvents` means
  rows were dropped; other event types newer than `oldest_retained_unix_ms`
  are retained.
- An administrative reset (`rbgp neighbor reset`, gRPC `ResetNeighbor`) now
  always drops the peer's routes until the peer resends them, and the
  NOTIFICATION event and sent-NOTIFICATION metric report subcode 9 for the
  wrapped Cease/8. Other teardowns, such as a TCP loss, a hold timer expiry or
  a NOTIFICATION from the peer, keep their retention.
- A peer joining a RIB of at least 10,000 best routes as the first member of
  its update group, and peers waiting for the same group, now get their
  initial table and End-of-RIB while another peer streams large UPDATEs, when
  the stream replaces the best paths of prefixes the table already holds. The
  table takes longer to arrive while the stream lasts, because most build
  turns then go to the changed routes. A stream that keeps announcing new
  prefixes or withdrawing existing ones can still give the build more work
  than its turns cover, so these peers can still wait until it stops; the
  build no longer throws work away while they wait. Other peers' input was not
  delayed, and still is not, with one exception. When such a build also holds
  an export-policy change with a session end waiting behind it, and the stream
  has left more than 2,048 changes waiting on 64 of the build's turns, the RIB
  stops reading other peers' input until the build finishes, so that the
  session end does not wait for as long as the stream lasts. If the UPDATE
  being applied at that point has more than 2,048 routes, the build can still
  be thrown away once and is then built again with the input held. Before, the
  hold began only after the build had been thrown away at least once. An
  export-policy change that needs a different group's table still gets the
  build's place under such a stream: after the same 64 turns the build gives
  up its partial table, the policy change and any session end behind it run,
  and the joining peer's table is built again afterwards. No input is held for
  that. Before, the first thrown-away build made way in the same manner. A
  policy change whose caller has stopped waiting, such as a reload that timed
  out, is skipped and does not cost the build its table.
- When a config transaction (`ApplyConfigTransaction` or gNMI `Set`) fails to
  publish its candidate after applying policy chains live, its rollback is no
  longer refused by the forward edit's qualification. A peer without Route
  Refresh gets its prior chain back, and its session is reset so it resends
  the routes it accepted under the candidate chain, as described in the
  [settlement watchdog guide](docs/how-to/settlement-watchdog.md). The log
  reports the restore instead of a refused edit with a disable-the-neighbor
  remedy.
- When aborting, canceling or timing out a commit-confirmed config transaction
  resets a peer that lost Route Refresh in the confirm window, the abort
  result, `rbgp config status` and a warning log name each reset peer. A
  rollback whose policy restore fails partway, for example because a session
  stops answering, is no longer undone back to the candidate: the daemon
  fences and exits 70, and the restart boot-reverts from the retained journal,
  instead of reporting `abort_failed` / `auto_revert_failed` with the
  candidate reinstalled. See the
  [settlement watchdog guide](docs/how-to/settlement-watchdog.md).
- A dirty update-group member is now resynced by the resync tick, about one
  second after it went dirty and then at the tick's backlog cadence, instead
  of by the next unrelated route event, so it can stay dirty slightly longer.
  This includes members an export-policy dataset re-evaluation marks dirty. A
  slow grouped member whose channel is still full when its tick comes is
  retried at the next tick, up to about one second later, where an UPDATE used
  to retry it as soon as its channel had room. Explicit resync requests, such
  as a ROUTE-REFRESH or operator replay, an RT-Constrain or ORR change or a
  policy cohort commit, still resync dirty members in their own pass.
  Ungrouped peers are unchanged.
- A disabled or deleted peer that negotiated RFC 8538 Notification Graceful
  Restart, and the other teardowns listed with that fix, now see Cease subcode
  9 (Hard Reset) instead of 2, and the NOTIFICATION event and
  `bgp_notifications_sent_total` report subcode 9. Daemon shutdown, a neighbor
  rebuilt by a reload and a dynamic peer bounced onto new peer-group
  configuration still send a plain Cease / Administrative Shutdown and keep
  their retention. With the N bit, a reload or config transaction that fails
  after removing peers has already hard-reset them, so restoring them on
  rollback is a full session flap rather than a graceful-restart resume.
- A receiver outside an update group that is owed a whole EVPN family now gets
  its EVPN table as many small updates over the resync ticks that follow; one
  that has stopped reading is queued at most its credit plus one step;
  `bgp_rib_outbound_operations_live` no longer counts these sends, and
  `bgp_rib_outbound_owed_drain_step_seconds` records them under scope `cursor`
  instead of `whole`. A receiver that falls behind while new routes keep
  replacing old ones is resynced instead, by the resync tick alone, and
  counted in `bgp_rib_outbound_owing_fallback_total`, as for unicast. A live
  RT-Constrain membership change toward a receiver that is still being sent
  its EVPN table is applied to the routes already sent as well. EVPN owned by
  an update group is unchanged. FlowSpec, BGP-LS and RT-Constrain keep the
  whole-family send; see [known issues](docs/reference/known-issues.md).
- Memory per advertised EVPN route per receiver is lower for large tables,
  about 40 MB against 55 MB at 150,000 routes by the tables' sizes, not a
  daemon measurement. A receiver with more than 8,192 EVPN routes reserves
  address space for 65,536 route slots (9.4 MB) at once; pages that hold no
  route are not resident. The order in which the routes of one table are
  walked was never specified and may differ.
- A policy restore that fails partway during a SIGHUP generation rollback or
  an interface-only restore still fences the daemon and exits 70, as described
  in the [settlement watchdog guide](docs/how-to/settlement-watchdog.md).
  Until it exits, peers the restore already reached keep their restored
  chains, peers it had not reached yet still run the candidate chains, and the
  log says the restored chains are left in place.
- For an update-group member that owes withdrawals without a complete record
  of its advertised routes, while another unicast or VPN family holds the
  peer's resync under selection deferral, the unicast or VPN route-refresh
  answer now follows that hold's release, at most at the selection-deferral
  timeout.
- When a planned-restart grace window, the RT-Constrain membership hold or its
  cap, or the ORF cap ends, a receiver outside an update group gets its owed
  table, and then that family's End-of-RIB, over the resync ticks that follow;
  a receiver that has stopped reading delays only its own table and
  End-of-RIB, and a receiver owed several families gets them one after
  another. The grace-window release logs gain a `pending_families` field
  naming the held families whose End-of-RIB did not leave with the release:
  another hold still keeps it or its table is still owed. A ROUTE-REFRESH for
  an owed family is answered as before.
- A live import policy edit (SIGHUP, gRPC policy mutation or in-place neighbor
  update) for an Established peer that did not negotiate Route Refresh now
  fails as a failed precondition with nothing changed
  (`policy_preflight_rejected`); the daemon log names the peer and the remedy.
  To change that peer's import policy, disable the neighbor, which withdraws
  its routes, apply the edit, then enable it. An `honor_graceful_shutdown` or
  `honor_blackhole` toggle likewise leaves such a peer on its prior import
  chain, reported as a failed peer, until the neighbor is disabled and
  re-enabled. See the [reload matrix](docs/reference/reload-matrix.md).
- A receiver that is owed a whole IPv4 or IPv6 labeled-unicast family now gets
  its labeled-unicast table as many small updates over the resync ticks that
  follow; one that has stopped reading is queued at most its credit plus one
  step; `bgp_rib_outbound_operations_live` no longer counts these sends, and
  `bgp_rib_outbound_owed_drain_step_seconds` records them under scope `cursor`
  instead of `whole`. A receiver negotiated to be sent every Add-Path path of
  a prefix is sent one prefix per step. A receiver that falls behind while new
  routes keep replacing old ones is resynced instead, by the resync tick
  alone, and counted in `bgp_rib_outbound_owing_fallback_total`, as for
  unicast and EVPN. A receiver resynced inside a labeled-unicast selection
  hold while it holds routes of the held family is resynced as a whole peer
  after the release; `bgp_rib_outbound_eviction_recovery_seconds` times that
  resync and the one after a fallback. FlowSpec, BGP-LS and RT-Constrain keep
  the whole-family send; see [known issues](docs/reference/known-issues.md).
- When a reload installs an outbound prefix limit on an update-group member
  that had not yet received the group's latest routes, the advertised prefix
  count, the outbound prefix limit usage, `bgp_outbound_prefix_usage` and
  `bgp_rib_adj_out_prefixes` no longer keep a deleted route, and the route no
  longer takes one of the limit's slots. A reload that sets a lower outbound
  maximum than the member currently holds fails with the existing over-limit
  refusal and leaves the running limits unchanged; retry after the member's
  queue drains.
- With per-session inbound backpressure, a route a restarting peer
  re-advertises just before a stale-route or refresh deadline, behind a larger
  burst the RIB has not finished, can be swept at the deadline and announced
  again when it is read; see
  [graceful restart timers](docs/reference/configuration.md). While a
  session's input waits behind its own unfinished routes, each hold-timer
  expiry processes one pending message from the peer, and a peer with none
  pending gets Hold Timer Expired. After eight consecutive such expiries
  without the RIB finishing those routes, the session is closed with
  `Cease/Out of Resources` within about two more hold times. A hold expiry
  that finds the peer has closed the connection, while input waited for the
  RIB, ends the session as a TCP failure, after processing the messages the
  peer sent before closing; a NOTIFICATION among them ends the session as a
  received NOTIFICATION.
- A config transaction whose rollback puts a prior import policy back on a
  peer without Route Refresh no longer fences the daemon or exits 70; it
  returns `INTERNAL` naming the reset peers, not `FAILED_PRECONDITION`,
  because those peers saw their sessions reset. Each reset logs a warning with
  the peer and `reason="route_refresh_unsupported"` and sends
  Cease/Administrative Reset (a Hard Reset when negotiated). A forward import
  edit for such a peer is still refused before anything is applied. If the
  session does not accept the reset within 500 ms, the rollback fences as
  before. See the
  [settlement watchdog guide](docs/how-to/settlement-watchdog.md).
- At a graceful-restart selection-hold release, a receiver outside any update
  group whose forced resync was deferred no longer sees a withdrawal
  immediately followed by a re-announcement of the same prefix. Update-group
  members and non-unicast families are not covered by this fix.
- After an RFC 4724 selection release, receivers that hold the released family
  in their own Adj-RIB-Out get the released table over the resync ticks that
  follow the release, each still before its own End-of-RIB; a receiver that
  has stopped reading delays only its own table and End-of-RIB. Unicast and
  VPN update-group members are served in the release turn as before; a
  receiver that is a group member for one released family and holds another
  itself gets the second from the ticks. An owed FlowSpec family is sent as a
  diff, so a rule the receiver already holds unchanged is not announced again.
  A ROUTE-REFRESH for a family the receiver is still owed is answered as
  before: the table, its End-of-RIB, then the refreshed table between BoRR and
  EoRR.
- Completing selection and group staging before pending resyncs at a
  selection-hold release avoids transient removal of re-received RTBH routes
  and FlowSpec discard rules when an outbound refresh, including a
  graceful-shutdown toggle, overlaps the release and writer backpressure.
- While a session end waits behind an export-policy change held by a paced
  first-member update-group build, unicast, labeled-unicast, VPN and EVPN
  route input from other peers keeps installing. Everything else on that queue
  (End-of-RIB, FlowSpec, BGP-LS and RT-Constrain input, reads, commands, other
  session changes, and the same peer's own later messages) still waits behind
  the session end, and the queue is held again, as before, when a timer for
  stale or refreshed routes falls due or when eight commands and session ends
  are already waiting. It is also held, for the rest of the build, once the
  passing input has left more than 2,048 changed best routes waiting on 64 of
  the build's turns. UPDATEs of about 2,000 or more routes that keep coming do
  that within about 200 actor turns; one UPDATE of any size does not. While
  the session end waits, a withdrawal from another peer can make the ended
  session's route best, and it is advertised until the build finishes; before,
  the withdrawn route stayed advertised for the same time.
- The cell capacity of a single-path unicast advertised-route table is one
  sixth of what it was, 8 MiB against 48 MiB at one million prefixes by the
  cell sizes. The whole prefix index, cells and nodes, went from 28.0 to 8.0
  MiB (3.5 times smaller) in a work count on 660,350 IPv4 prefixes of a real
  shape; neither figure is a daemon measurement. A prefix advertised with
  several Add-Path paths takes a 32-byte list slot beside its cell; lists of
  more than two paths allocate as before.
- A receiver outside an update group that is owed a whole IPv4 or IPv6 unicast
  table now gets it as many small updates over the resync ticks that follow;
  one that has stopped reading is queued at most its credit plus one step; and
  `bgp_rib_outbound_operations_live` no longer counts these sends. A receiver
  whose owed routes exceeded a quarter of its table keeps that set: it stays
  owed until every route in it is sent, and changes that arrive meanwhile go
  to the shared list. A receiver that falls behind while new routes keep
  replacing old ones (it has stopped reading, or reads more slowly than the
  table turns over), until it has more of the list still to read than twice
  the most routes one pass accounted for (the family's table after the pass
  plus the routes it carried) plus 4,096, is resynced instead and counted in
  `bgp_rib_outbound_owing_fallback_total`. That takes one to three tables'
  worth of prefixes the list has not held before; one large withdrawal, a peer
  loss or a selection release does not cause it. The resync is one whole-table
  operation per receiver, outside its credit and in one RIB turn that grows
  with the table. Only the resync tick runs it, one receiver per unit; no
  update pass does. Other receivers' steps still run on every tick meanwhile,
  for about 25 ms per resync. A full outbound channel at the last step delays
  only the End-of-RIB, which the resync tick retries; the table is not sent
  again. A ROUTE-REFRESH answer or an operator replay for a family still owed
  sends the remainder in its own operation, as before: the owed routes, the
  initial End-of-RIB that waited for them, then the answer between its BoRR
  and EoRR. A ROUTE-REFRESH from a receiver waiting for the resync above is
  answered after it, in the same order. FlowSpec, BGP-LS and RT-Constrain keep
  the whole-family send; see [known issues](docs/reference/known-issues.md).
- A receiver that is owed a whole VPNv4 or VPNv6 family now gets its VPN table
  as many small updates over the resync ticks that follow; one that has
  stopped reading is queued at most its credit plus one step;
  `bgp_rib_outbound_operations_live` no longer counts these sends, and
  `bgp_rib_outbound_owed_drain_step_seconds` records them under scope `cursor`
  instead of `whole`. A receiver negotiated to be sent every Add-Path path of
  a key is sent one key per step. A receiver that falls behind while new
  routes keep replacing old ones is resynced instead, by the resync tick
  alone, and counted in `bgp_rib_outbound_owing_fallback_total`, as for
  unicast. VPN owned by an update group and a receiver whose RT-Constrain
  membership changes are unchanged. FlowSpec, BGP-LS and RT-Constrain keep the
  whole-family send; see [known issues](docs/reference/known-issues.md).

## [0.83.0] — 2026-11-15

> **Release framing — paced reloads, recovery in place and bounded work.**
> Export-policy reloads at scale are now paced: on a 700-peer, 400,400-route
> test bed, a grouped reload completes in under 2 s instead of about 107 s, a
> distinct-chain reload that v0.82.0 rolled back now commits, and no RIB turn
> in either exceeds 0.9 s. Steady-state route-reflector throughput is
> unchanged. The gRPC and metrics/readiness servers and the RPKI tasks now
> recover in place instead of exiting the daemon. A long export-policy
> reload or rollback is bounded by a stall timeout instead of a fixed
> deadline and keeps serving BFD and session events meanwhile. gNMI
> requests, policy dry runs and MRT dumps
> bound their work, more long RIB turns keep answering readiness, and
> credential, config, policy-source and MRT files are held to stricter
> rules. The string event `timestamp` fields, `Route.med` and the listener
> `access_mode` key are removed; read the upgrade notes before upgrading.
> `rustbgpd-fsm` 0.15.1 and `rustbgpd-rpki` 0.10.1 are patch releases on
> wire 0.28.0.

### Security

- gNMI `Get` accepts at most 16 paths, as `Subscribe` does, and renders paths
  that select the same data once. A request whose paths would render more
  than 65,536 leaf updates returns `RESOURCE_EXHAUSTED` before rendering, and
  rendering runs on the blocking pool, at most four requests at once per
  listener.
  Previously one `Get` could put the all-neighbors path in its prefix and
  send millions of empty paths, each rendering every neighbor in memory on an
  async worker shared with BGP sessions.
- gNMI `Subscribe` renders the paths that select the same data once per
  snapshot, poll, sample tick, and heartbeat, and bounds each render at
  65,536 leaf updates, as `Get` does. A subscription whose paths would render
  more than that against the current roster gets `RESOURCE_EXHAUSTED` before
  any update or `sync_response`, and a stream whose roster grows past the
  bound ends with `RESOURCE_EXHAUSTED` at its next render. Large renders run
  on the blocking pool and share `Get`'s four render slots per listener. A
  dial-out target whose subscription ends with an error status before
  delivering data now logs it at `warn` and backs off instead of reconnecting
  every `backoff_initial`.
  Previously each sample tick rendered up to 16 paths against the whole
  roster on an async worker shared with BGP sessions, discarding duplicates
  only after rendering.
- `TestPolicy` and `ComparePolicy` (`rbgp policy test` and
  `rbgp policy compare`) now evaluate route pages on the blocking pool
  instead of the async runtime that serves BGP sessions and other RPCs, and
  bound the reads that set up the walk and the walk itself at 60 s after
  the compile, after which the request returns `DEADLINE_EXCEEDED` with the
  number of routes it evaluated. The CLI waits long enough for the
  daemon's compile and walk bounds to report first. The two
  dry-run slots per API listener now cover evaluation as well as the
  compile, so a third concurrent request returns `RESOURCE_EXHAUSTED` while
  two walks run. Previously a costly candidate over a large table held one
  async worker per request for the length of the walk.
- `TestPolicy` rejects `show_changes` above 1,000 with `INVALID_ARGUMENT`,
  matching `show_rejected` and `max_samples`, so one request can no longer
  return a rendered diff for every route in the table. `rbgp policy test`
  rejects `--show-changes` above 1000 before sending.
- Bound credential reads to 4 MiB and configuration reads to 64 MiB, refusing
  non-regular and world-writable credential files, including public listener
  certificates, CA bundles and CRLs. Read gNMI dial-out TLS credentials outside
  runtime workers and report their permissions in doctor. Enforce the same
  config limit before normalized documents are accepted or written, confine
  dial-out candidate credential paths, and scrub validation buffers.
- Read candidate `.rpol` entry modules, `[policy] rpol_roots` and dataset files
  below `operator_only` at the canonical path the confinement check accepted,
  without resolving the named path again. A symlink retargeted, or a root or
  ancestor directory replaced by a symlink, between the check and the read can
  no longer redirect the read outside the accepted policy directories; the
  read is refused instead. Candidate configs keep the paths as written, and
  operator, boot and SIGHUP loads are unchanged.
- Resolve the policy directories that confine candidate sources below
  `operator_only` once, when the config is read at boot or SIGHUP, instead of
  again for every candidate. They hold until the next accepted reload, which
  resolves them again; API commits keep the directories already resolved. A
  nested policy directory replaced by a symlink in between no longer extends
  the confinement to the symlink's target. Whether each `[policy] rpol_roots`
  entry is a directory or a file is fixed at the same time. An entry that is a
  regular file admits only that file as a path a candidate names: another
  module cannot import it, its own imports are looked up only under the
  candidate's policy directories and not relative to its directory, and a
  directory later put in its place is not a policy directory. The file each
  gRPC credential path resolved to at boot or SIGHUP stays out of candidate
  sources until the next accepted reload, across API commits, and so does
  the file the path resolves to when a candidate is loaded; a credential
  symlink rotated in between keeps both targets out. A credential file moved
  aside by rename is not covered under its new name. Operator, boot and
  SIGHUP loads are unchanged.
- Update the locked MCP SDK to `rmcp` 3.9.0 for RUSTSEC-2026-0462. The affected
  Streamable HTTP client transports are disabled in the stdio MCP server build.
- MRT dump files are now created 0600 and a missing `[mrt] output_dir` is
  created 0700, instead of following the process umask (0644 and 0755 under
  umask 022). Dumps carry routes, peer addresses, ASNs and router IDs. An
  existing `output_dir` and the directories above it are now held to the
  `runtime_state_dir` ownership and mode rules before each dump. See
  [`[mrt]`](docs/reference/configuration.md#output-files).
- Refuse `<config>.unconfirmed-*` backups beside the resolved config target as
  candidate policy sources below `operator_only`, and check opened source file
  identities so hardlinks cannot bypass protection of the running config and
  credential files. Confined candidate loads fail closed when the accepted
  physical target is missing or replaced.
- Retain accepted config target authority across launch-link changes and rollback,
  reject backup hardlink aliases and source-open symlink swaps, and use the
  accepted config at EVPN candidate admission. Below `operator_only`, fail closed
  when the config directory exceeds 4096 entries, and return `UNAVAILABLE` when
  it changes during source reads. Recheck accepted target and parent identities
  on each source read to reject ancestor-directory replacement without repeating
  the backup inventory. Only candidates that name `.rpol` or dataset files need
  the accepted config file unchanged on disk. Loading a config needs only search
  permission on its ancestor directories, and backups are identified without
  read permission.
- Route listings sort and deduplicate their community and large-community
  filter terms once per request and match each route with a binary search.
  Previously the RIB compared every term against every scanned route, so one
  listing carrying a very long community filter could hold the RIB for the
  whole table scan. Matching results are unchanged.
- Update the locked `rustix` dependency to 1.1.6 for RUSTSEC-2026-0486,
  fixing unsound extended-attribute buffer handling. The separate 0.38 series
  is unaffected and remains unchanged.

### Added

- Session state, FSM event and BGP notification logs include the session ID
  and last installed TCP endpoints. Sent collision-resolution notifications
  also record the owning FSM state before teardown, allowing packet captures
  to be correlated with the closing connection.
- `InjectionService.BatchListFlowSpecExportDispositions` reads the per-peer
  export dispositions of up to 1000 locally injected FlowSpec rules, global
  or VPN, in one paged walk, as `BatchListPathExportDispositions` does for
  unicast keys. A key with no local rule is listed with `found = false`, and
  a malformed key is listed at its position with a per-key `error`
  (`invalid_key`, with a `keys[i]:` message); neither fails the call. An
  empty, oversized or duplicate key list returns `INVALID_ARGUMENT` naming
  the key's index. Each page reads its keys in one RIB turn, and a resumed
  page returns `ABORTED` when any listed rule changed. The RPC is a
  `sensitive_read`, like the single-key `ListFlowSpecExportDispositions`,
  and this diagnostic RPC is outside v1. Clients need a daemon newer than
  v0.82.0; older daemons return `UNIMPLEMENTED`. See
  [FlowSpec batch read-back](docs/reference/api.md#flowspec-batch-read-back).
- `rbgp health` prints the running daemon's version (`Version:`, and
  `daemon_version` in JSON, `null` when an older daemon reports none). After
  a package upgrade without a restart it differs from
  `rustbgpd --version`, which reads the binary on disk; the upgrade
  runbook now verifies with it. The opt-in `rbgp-json` envelope carries
  this additive field at version 1.3 in this release; `rbgp-rib` stays at
  1.1. See
  [Package upgrade and rollback](docs/how-to/deployment.md#upgrade).
- `[mrt] max_files` keeps at most that many dumps, deleting the oldest
  `<file_prefix>.*.mrt[.gz]` files after each successful publish. Unset keeps
  every dump, as before; 0 is rejected. Restart-required like the rest of
  `[mrt]`. See [`[mrt]`](docs/reference/configuration.md#mrt).
- `NeighborState` gains `admin_state`, which says whether the daemon holds a
  neighbor down and which owner did: an operator disable, the configured
  `admin_down`, a max-prefix shutdown latch, or the latch after repeated
  session task crashes. `rbgp neighbor` and the TUI show a held-down neighbor
  as `Idle (Admin)`, `Idle (PfxCt)` or `Idle (Crash)`, the detail view adds
  `Admin State`, and JSON adds `admin_state`; `state` keeps its value. Outside
  a latch, the detail view labels the retained error `Error Before Disable`,
  because it predates the hold. `rbgp doctor` reports a latched neighbor as a
  stuck peer that names the latch and its last error, not as
  administratively disabled. The new field and enum amend the pinned pre-v1
  `NeighborService` stable-surface inventory additively. The opt-in
  `rbgp-json` envelope advances to version 1.3 for this additive field. See
  [Administrative state](docs/reference/api.md#administrative-state).
- `rbgp reload` sends SIGHUP to the daemon behind the local Unix socket,
  through a pidfd so a reused PID is never signalled, waits for the
  reload that read the config after its signal (a coalesced follow-up
  counts), prints the receipt `rbgp config last-reload` shows, and exits
  0 for `complete`, 2 for `known_partial`, 3 for `rejected_no_effect` or
  `task_failed`, and 1 on error, a daemon restart, or after `--timeout`,
  which bounds the whole command. `GetLastSighupReload` records gain
  `started_monotonic_micros`, the reload's start on the daemon host's
  `CLOCK_MONOTONIC`, which `rbgp reload` uses to match its reload. The
  example systemd unit points automation that needs the outcome at
  `rbgp reload`. See
  [Configuration reload](docs/reference/operations.md#configuration-reload-sighup).
- New gauge `bgp_rib_stalled` is 1 while the RIB actor answers "stalled" (one
  export-policy transition, selection-deferral release or peer teardown has
  run for 30 seconds or more) and 0 otherwise. The daemon samples it every
  5 seconds on the telemetry thread, so a stalled RIB is visible to an install
  that only scrapes `/metrics`; a scrape adds no work to the RIB.

### Changed

- `rbgp rib vpn`, `rbgp rib labeled`, `rbgp rib rtc` and base `rbgp evpn` no
  longer call the deprecated whole-table `ListVpnRoutes`, `ListLabeledRoutes`,
  `ListRtcRoutes` and `ListEvpnRoutes`. They walk every page of the bounded
  `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes` and
  `ListBestEvpnRoutes` and print one listing, as `rbgp rib bgpls` does. The
  row set, each row's fields and the JSON array shape are unchanged.
- `rbgp evpn diagnose` reads its Type 2 and Type 3 route counts from
  `total_count` of one single-row `ListBestEvpnRoutes` page per type instead
  of listing both types through `ListEvpnRoutes`. Its output is unchanged.
- The resync tick still sends an owed End-of-RIB that nothing holds, and now
  logs `End-of-RIB left to the resync tick` at WARN with `peer` and
  `families` when no refused send explains it. An End-of-RIB is otherwise
  sent by the event that clears its last hold, so the log marks a hold that
  ended without sending its marker. The planned-restart grace release log's
  `held_families` field now also lists a family whose End-of-RIB waits
  behind its ORF-gated table.
- An export-policy reload is no longer rolled back because it took longer
  than two minutes. The walk over changed peers was bounded by one two-minute
  deadline in total, so at a full table a reload changing roughly 80 or more
  peers with per-neighbor export policies was rolled back although every
  step was succeeding, and every peer was then resynced a second time. The
  two-minute bound is now a stall timeout measured from the walk's last
  completed piece of work (one peer's session policy change, one RIB command,
  or the Route Refreshes of one step): a reload that keeps making progress
  commits, and one is rolled back only when a peer refuses or fails its step
  or the walk completes nothing for two minutes.
- A restart-required `[global]` edit is now named by field, with its old and
  new value, on every report: the SIGHUP `[global] changed` `ERROR` line has
  a `fields` value, `rustbgpd --diff` lists the fields under `[global]` and in
  a new JSON `global_changes` array, and a config transaction's
  `restart_required_sections` adds a `[global].<field>` name after
  `[global]`. The diff and the SIGHUP log now use one comparator, so they
  agree on which fields count. Changing `router_id` is no longer
  indistinguishable from changing `telemetry.log_format`. See the
  [reload matrix](docs/reference/reload-matrix.md#global).
- The gRPC server is now restarted in place when it ends on its own,
  instead of shutting the daemon down
  ([ADR-0147](docs/adr/0147-management-servers-restart-in-place.md),
  superseding ADR-0022). BGP sessions and routes stay up. All configured
  listeners restart together and bind their TCP addresses and Unix socket
  paths again, with the same backoff as the metrics/readiness server (100 ms
  to a 10 second cap, no limit); a restart whose listeners cannot start is
  retried. While the server is down `/readyz` answers
  `503 not ready: gRPC server is restarting`. Each exit or failed restart
  counts in `bgp_management_server_crashes_total{server="grpc"}`, exported at
  0. Requests in flight on connections that were already open run to their
  own answer, plan tokens issued before a restart stay valid after it, and a
  runtime-config mutation that had begun still settles under the settlement
  watchdog. A listener that cannot bind or start at
  startup still fails startup. See
  [gRPC server dies unexpectedly](docs/reference/operations.md#grpc-server-dies-unexpectedly).
- The metrics/readiness HTTP server (`/metrics`, `/readyz`, `/livez`) is now
  restarted in place when it ends on its own, instead of shutting the daemon
  down. A management-plane failure is not evidence about routing state, so
  BGP sessions and routes stay up. After a panic or a failed thread start the
  next run serves the same bound socket; after an unusable listening socket
  the daemon binds the configured address again. Restarts back off from
  100 ms to a 10 second cap with no limit, and none begins once coordinated
  shutdown has started. New counter
  `bgp_management_server_crashes_total{server="metrics"}`, exported at 0,
  counts each unexpected exit or failed start, and the alert pack gains
  `BgpManagementServerCrashed`. The 10 second cap keeps a restart gap under
  the failure window of the documented Kubernetes liveness probe; a server
  that never comes back still fails that probe. A bind failure at startup
  still fails startup. See
  [Metrics/readiness server exits unexpectedly](docs/reference/operations.md#metricsreadiness-server-exits-unexpectedly).
- MRT dumps no longer copy the whole Adj-RIB-In in one RIB step. Unicast is
  read about 4,096 routes at a time, whatever the table size, with ordinary
  route processing in between. EVPN is read one block of one neighbor's
  table at a time (the whole table up to 16,384 routes, one sixteenth of it
  beyond that), so its step still grows with the largest neighbor's EVPN
  table. The file format, file names, metrics and configuration are
  unchanged, and a quiescent table produces the same bytes as before.
- Prepare each unicast route's outbound attributes once, in the form its
  UPDATE uses, instead of keeping both the `NEXT_HOP` and the `MP_REACH_NLRI`
  form for every route in a slice. A session sending a slice of distinct
  routes with large attribute sets requests about half the transient memory
  it did. Grouping, order and wire output are unchanged.
- The outbound refresher's log lines are renamed from
  `graceful-shutdown outbound refreshes complete`,
  `graceful-shutdown outbound refresh failed` and
  `graceful-shutdown outbound refresh reply dropped` to
  `forced outbound refreshes complete`, `forced outbound refresh failed` and
  `forced outbound refresh reply dropped`. The refresher now also re-emits
  routes after a hot-applied `remove_private_as` or `local_ipv6_nexthop`
  change, not only after graceful-shutdown toggles. Update log filters that
  match the old text.
- Size outbound UPDATE messages by encoded bytes. When routes that share one
  attribute set need more than one UPDATE, each UPDATE except the last is now
  full to within one route of the negotiated 4,096-byte or Extended Message
  limit for IPv4 and IPv6 unicast, where it previously carried a count found
  by halving and was often about half full. EVPN, VPN, labeled-unicast,
  BGP-LS, RT-Constraint and FlowSpec groups are sized from measured bytes per
  route: full when their routes are one size, possibly short when sizes vary.
  A peer receives the same routes and attributes in the same order, usually
  in fewer UPDATE messages, and the session discards far fewer trial
  encodings. Nothing for an operator to change; UPDATE counters for large
  same-attribute announcements and withdrawals read differently.
- A long export-policy reload no longer holds BFD and session events until
  it ends. While the peer manager applied a policy change or rolled one
  back, it served only readiness probes and admitted reads, so a BFD Down
  did not stop its BGP session, a crashed session task was not restarted
  and no session event was published until the whole change had finished,
  which at a full table can now be many minutes. Between two steps of the
  change (one peer's session step or one RIB command, about a second at a
  full table) it now serves BFD Down and due `BfdDown` retries, session up,
  down and NOTIFICATION events, and a static neighbor's session
  notifications: a crashed session task is restarted, a max-prefix breach
  or a repeating crash latches the neighbor, an OPEN collision is resolved.
  Link-state changes are served at any moment, so fast external failover
  does not wait for a step.
- Published crates: `rustbgpd-fsm` 0.15.0 → 0.15.1 and `rustbgpd-rpki`
  0.10.0 → 0.10.1, both patches on wire 0.28; `rustbgpd-wire` stays at
  0.28.0. FSM has no public API change: an unanswered dial in Connect now
  counts toward the connect-retry backoff, as a refused dial already did.
  RPKI is additive: `RtrClient::run` and `VrpManager::run` with a cache
  inventory recover from a panic, with the optional
  `RtrClient::with_restart_observer`, `VrpManager::with_fault_observer` and
  `VrpManager::with_resync_observer` callbacks, and a cache's replacing full
  table or removal now carries a delta. See the
  [FSM](crates/fsm/CHANGELOG.md) and [RPKI](crates/rpki/CHANGELOG.md)
  changelogs.
- Readiness waits served while a session's Adj-RIB-Out or regroup baseline
  is retired at teardown, or while a family that becomes sendable
  mid-session regroups its peer, are now recorded under
  `bgp_rib_readiness_query_wait_seconds{seam="actor_loop"}` instead of
  `seam="policy_transition_fence"`: no policy transition is involved in
  those units.
- VPN, labeled-unicast, RT-Constrain, BGP-LS and EVPN replacement and
  withdrawal no longer sweep a large global attribute-intern table on every
  received UPDATE batch, and neither do local EVPN injection and withdrawal.
  They share the unicast schedule: collection runs after at most 4,096
  displaced routes (plus the triggering batch) or a one-second actor deadline,
  and small tables still collect immediately. Graceful-restart entry now
  sweeps once, after every affected family is re-selected, instead of up to
  five times.
- The Adj-RIB-In stores VPNv4/VPNv6 and labeled-unicast routes the way it
  stores unicast routes: route bodies in dense slots behind 4-byte handles,
  with each key's Add-Path index holding the handles. When an UPDATE replaces
  or withdraws a key's selected path, selecting a new one reads the key's
  stored paths by handle instead of looking each one up in a hash table.
  Stored routes and selection results are unchanged.

### Removed

- Event messages no longer carry the decimal-string Unix-seconds `timestamp`
  field. Every event now reports its time only as `int64 timestamp_unix_ms`:
  `BgpEvent` and `RouteEvent` already did, and `SessionEvent`,
  `NotificationEvent`, `PolicyEvent`, `DataplaneRouteEvent`,
  `EvpnRouteEvent` and `BfdSessionEvent` gain it in this release. The removed
  fields' numbers and names are reserved. This affects `WatchEvents`,
  `ListRouteEvents`, `ListSessionEvents`, `ListPolicyEvents` and
  `ListEvpnEvents`. `rbgp events` JSON keeps its `timestamp` and
  `timestamp_unix_seconds` keys, now derived from the millisecond time, and
  the MCP event tools keep their `timestamp` string. See the
  [API reference](docs/reference/api.md#eventservice).
- The gRPC listener `access_mode` key under `[global.telemetry.grpc_tcp]` and
  `[global.telemetry.grpc_uds]` is removed; `max_tier` is the only listener
  ceiling. A config that still sets `access_mode` fails to load, and the
  error names the replacement. The mutating handlers keep refusing calls on
  any listener whose `max_tier` is below `mutating`.
- `Route` no longer carries the bare `med` scalar (field 8, now reserved by
  number and name). It reported a route without a MULTI_EXIT_DISC attribute
  as `0`, the same value as an explicit MED of 0. The optional `med_attr`
  field, present since 0.51.0, remains the MED report on received, best,
  advertised and explain route rows. `rbgp` already read only `med_attr`, so
  its output does not change.

### Fixed

- A session whose task is aborted now still ends in the RIB. A session
  holds its final `PeerDown` or graceful-restart notice while the RIB
  mailbox is full. When the bounded 500 ms session shutdown expired in
  that state, for example while an inbound connection replaced a session
  whose TCP had just failed, or when the task was aborted after an
  unacknowledged TCP-AO reset, the held messages were dropped with the
  task. The old session's routes then stayed installed with no bound; or,
  once a replacement session established, the old session stayed
  registered as live, and a later graceful-restart teardown of that peer
  failed over to the dead session instead of retaining its routes. The
  held messages, and a `PeerDown` for an Established session that had not
  queued one, are now delivered in session order as soon as the mailbox
  has room, without the peer manager waiting for them. An aborted
  Established session that had not queued its own end is closed with a
  plain `PeerDown`, so its routes are withdrawn rather than retained under
  graceful restart. A session whose `PeerUp` was itself still held is not
  announced to the RIB at all. Session ends delivered this way are
  marked late: once no session is registered for the peer, a late
  graceful-restart notice is discarded, and a late `PeerDown` only purges
  graceful-restart retention its own session created. One that finds
  another session's retention is discarded and counted in
  `bgp_rib_stale_peer_down_ignored_total`; one that finds nothing to tear
  down, as after the neighbor was deleted, is discarded without a count.
  Session ends sent in the ordinary way are handled as before.
- Inbound connections dropped from an unknown source, from an unmatched IPv6
  link-local source, or at the dynamic neighbor limit, and transient listener
  accept errors, no longer log one line each without limit: a scan or a
  misconfigured remote could fill the journal. Each kind now logs at most one
  line per second at its existing level and fields, with a `suppressed` count
  of the lines skipped since the previous one.
  `bgp_inbound_connections_dropped_total` still counts every drop.
- An aborted configuration reload now always starts a BFD-coupled session
  that its rejected candidate held only because the candidate made the peer
  strict. When that session's command queue was full, the abort scheduled a
  retry of the `Start`, but it had already released the BFD hold, so the
  BFD level report that followed the abort canceled the retry. The peer then
  stayed enabled, unheld and Idle until BFD went Down and Up again or an
  operator disabled and re-enabled it. The hold now stays in place until the
  `Start` is queued, as it does when a reload commits; a genuine BFD Down
  still cancels the retry and holds the session.
- A BFD Down that arrives during a configuration reload now stops the BGP
  session even when that session's command queue was full. The reload
  recorded the BFD hold and scheduled a retry of the session's `BfdDown`,
  but any later BFD report for the same peer, such as a level report,
  kept the retry from running until the reload finished. BGP stayed up
  over a path BFD had declared down for the rest of the reload. Inside a
  reload the retry now waits only for a queued BFD Up or remote
  AdminDown, which means the failure has already cleared; outside a
  reload it behaves as before.
- A route that import policy had rejected and later accepts now leaves the
  rejected-route store even when the max-prefix `block` action withholds the
  accepted announcement. Before, the stale policy rejection stayed listed in
  `rbgp rib received PEER --rejected` and counted in the RFC 9972 BMP
  policy-rejection statistic (type 22). Max-prefix accounting is unchanged.
- BMP Stats Report type 7 ("routes in Adj-RIBs-In", the pre-policy table in
  RFC 7854) carried the post-policy accepted count summed across every
  family, with Add-Path paths collapsed to prefixes, so it duplicated type
  20 under a pre-policy label. It now carries the exact pre-policy count:
  accepted IPv4/IPv6-unicast routes plus retained rejections other than
  treat-as-withdraw. The same value is sent as RFC 9972 type 18, with type 19
  per negotiated IPv4/IPv6-unicast family. These statistics are sent only
  while rejected-route retention is enabled with no eviction or max-prefix
  `Block` withholding since the session reset and unicast Add-Path receive is
  off; types 7 and 18 also need
  a session with no other negotiated family.
  Otherwise they are omitted. See the
  [BMP statistics contract](docs/reference/configuration.md#what-is-streamed).
- `rbgp neighbor` with no peers now prints its empty-state line and exits 0
  when the dynamic-neighbor range query fails, noting that the range count is
  unavailable. Before, the human view exited 1 with no output while `-j`
  printed `[]` and exited 0.
- `rbgp neighbor` now accepts an unnumbered peer's interface name, so
  `rbgp neighbor swp1 delete|reset|disable|enable` reaches the daemon as the
  [documented](docs/reference/operations.md) interface-only selector
  (empty address plus `interface`). Before, the argument parser accepted only
  an IP or scoped link-local address, so an unbound interface-only neighbor
  could not be deleted or acted on from the CLI.
- A conditional-advertisement install, sent at the start of a SIGHUP reload
  or a runtime policy catalog change, no longer stops the daemon because the
  RIB is slow. An install that cannot enter a full RIB mailbox within five
  seconds was never sent, and now rejects the change with no effect instead
  of fencing `known_divergence` and exiting 70. An install that was sent now
  waits for the RIB's answer instead of failing after five seconds. A RIB
  that never answers still stops the daemon once the reload's
  [settlement watchdog](docs/how-to/settlement-watchdog.md) budget
  expires, and a compensating restore that cannot be sent still fences.
- The RIB now answers readiness probes while it re-observes a
  conditional-advertisement condition after a dataset its
  `condition_policy` reads is swapped, or after a source peer's group or
  ASN changes. With a prefix-range condition that re-observation walks
  every Adj-RIB-In row under the range in one actor turn, and it served no
  readiness query until it finished.
- Unanswered dials and peer TCP drops now back off. A dial that gets no answer
  (SYNs dropped, no RST) doubles the ConnectRetry interval from
  `connect_retry_secs` on each miss, up to 300 s, instead of redialing at the
  base interval forever; a dial cut off by the 30 s connect timeout waits out
  the rest of the interval instead of taking the fast-retry path. A peer that
  drops TCP without a NOTIFICATION in
  OpenConfirm or Established joins the reconnect streak that NOTIFICATION
  teardowns use, with the same 300 s cap and the same reset after five
  minutes Established. Those TCP drops lengthen the wait but do not hold the
  neighbor's inbound connections; only NOTIFICATION teardowns do, as before.
  The ConnectRetry timer and the Idle reconnect wait are
  now jittered to 75–100% of their value each time they are set, as RFC 4271
  §10 recommends, so peers no longer retry in lockstep after a shared outage.
  See [RFC notes](docs/reference/rfc-notes.md).
- A session task that crashes while the RIB mailbox is full no longer holds
  the peer manager until the RIB has room. Replacing the crashed session
  waited for room to send its `PeerDown`. During an export-policy change or
  its rollback that wait ran where the change's two-minute RIB stall timeout
  was not checked, so a stalled RIB kept the change open until the
  30-minute settlement watchdog fenced the daemon and exited 70. The
  `PeerDown` is now queued, marked late, when the mailbox is full, and the
  stall timeout ends the change as before.
- A SIGHUP sent while `rustbgpd` is still loading its config or starting
  logging no longer terminates the daemon. The signal is held from the start
  of daemon boot until the reload handler is installed, then runs one reload,
  so config management that signals during boot no longer kills it.
- An End-of-RIB that waited behind a forced outbound resync is now sent
  when that resync is admitted. It used to stay queued until the next
  resync tick, up to one second later. An End-of-RIB that waits only for
  routes owed to a slow receiver is sent as soon as those routes are sent
  or withdrawn at the source, and one that an operator outbound replay's
  tables complete is sent with the replay as an ordinary marker. The
  marker still follows the routes it covers.
- An RFC 7313 enhanced route refresh now removes a retained IPv4/IPv6-unicast
  rejection the peer did not re-announce before End-of-RIB-Refresh (or before
  the refresh window timed out), on the same boundary that sweeps stale
  accepted routes. Such a rejection previously stayed in
  `rbgp rib received PEER --rejected` and in BMP RFC 9972 type 22 until the
  session reset. BMP types 7, 18 and 19 are no longer omitted after an
  enhanced route refresh.
- An export-policy reload that moves many EVPN peers no longer resyncs all of
  them in one RIB turn. Peers whose sessions send EVPN are applied a few per
  RIB command, as many as are predicted to fit a 250 ms turn budget, so
  UPDATEs from other peers, operator queries and timers run between those
  commands instead of waiting for the whole cohort.
  Unicast cohorts are unchanged. The reload still replies once every peer is
  applied and enqueued, and a failure part-way restores every peer's prior
  policy. The `authoritative_batch_phase` log adds `deferred_members`, its
  `fallback_members` no longer counts those peers, and a batch that hands
  peers back with none on the per-member path is classified `paced`; each
  paced command logs as `paced_apply`, with `applied_members` the members it
  applied, `deferred_members` those left for the next command and
  `fallback_members` 0.
- Preserve operator authority when applying EVPN runtime candidates, allowing
  operator callers to stage policy sources outside the running policy roots.
  Automation and other callers below `operator_only` remain confined.
- An export-policy reload no longer resyncs a full table once per peer for
  changed peers that share an export-policy change but are outside the one
  batched cohort. Each further group of two or more Established peers moving
  between the same pair of export chains is now applied as one RIB batch, the
  same one the cohort fallback uses, so a route server whose members fall
  into several policy groups no longer runs out of the two-minute walk budget
  and rolls the reload back at a few hundred changed peers. A compensated
  SIGHUP generation replays its prior chains the same way. A peer whose
  export change is its own goes through the same batch, alone: the RIB then
  builds its new table and sends the difference instead of resyncing every
  route, which costs less than the single-peer command it replaces. A peer
  the batch cannot move that way (one that also sends a family other than
  IPv4 or IPv6 unicast, or whose policy reads the peer's own attributes) is
  applied by the paced commands that follow its batch, with the same result
  as before.
- A rolled-back export-policy reload no longer restores every peer with
  its own prior export policy in one RIB turn. Measured before this change,
  rolling back about 80 peers with distinct export policies at a full table
  held the RIB for 66 to 68
  seconds, during which no UPDATE, query or timer ran. The rollback now
  restores peers that return to a shared policy in batches of at most 100
  per policy and the rest a few per RIB command, so other work runs between
  commands. A peer the failed reload had not yet moved in the RIB costs the
  rollback no re-export. The rollback is still never abandoned, and a peer
  whose session drops during it is skipped and comes back up on the restored
  policy. One case is paced only by that batch limit: up to 100 peers that
  return from many different policies to one shared policy are restored in
  one turn.
- `AddFlowSpec`, `AddLeasedFlowSpec` and `AddGuardedFlowSpec` return
  `INVALID_ARGUMENT` for a `traffic_marking.dscp` above 63, on every
  FlowSpec family. A value from 64 to 255 used to be accepted and reduced
  to its six low bits on encode, so a request for DSCP 64 was reported as
  added and advertised as DSCP 0 (RFC 8955 §7.5).
- Received FlowSpec rules from one UPDATE share one copy of its path
  attributes in the Adj-RIB-In, the Loc-RIB and RFC 9117 validation state,
  and equal FlowSpec attribute sets are shared across UPDATEs as in the
  other families. Each rule used to keep its own copy, so a single
  65,535-byte UPDATE with about 6,500 rules and a large COMMUNITIES
  attribute could retain about 400 MB. Rules that import policy modifies
  share one copy per distinct modification outcome, export policy that
  modifies FlowSpec rules shares one modified copy across the rules and
  neighbors of a distribution pass, and LLGR promotion and clearing keep
  shared rules shared. The
  [configuration reference](docs/reference/configuration.md#flowspec-rfc-8955)
  now recommends `max_prefixes_ipv4_flowspec` and
  `max_prefixes_ipv6_flowspec` for FlowSpec peers that are not fully trusted.
- Import policy that produces more than eight distinct modification
  outcomes within one UPDATE no longer copies the attribute set for every
  further route that receives one of those outcomes, for any address
  family; routes with an equal outcome share one copy.
- `ControlService.GetHealth`, `rbgp health` and `rbgp doctor` now follow the
  daemon gate that HTTP `/readyz` already used. During coordinated shutdown
  or the runtime-config settlement recovery fence they no longer report a
  healthy daemon while `/readyz` returns 503: `GetHealth` returns
  `UNAVAILABLE` with a `google.rpc.ErrorInfo` reason of `DAEMON_SHUTTING_DOWN`
  or `RUNTIME_CONFIG_RECOVERY_FENCE` (see the
  [API reference](docs/reference/api.md#health-check)).
- A reload or `SetPeerGroup` that changes `remove_private_as` or
  `local_ipv6_nexthop` for a peer group no longer waits for each member's
  outbound re-emission in turn. Once a member's session accepts the new knobs,
  its re-emission is queued on the background outbound refresher that
  graceful-shutdown toggles already use, and the edit (or its rollback) moves
  on to the next member. Previously the peer manager waited for one full-table
  RIB replay per member, and a single replay slower than 5 s failed the reload
  as ambiguous, which stopped the daemon (exit 70). A slow or failed
  re-emission is now logged and no longer fails the edit; the refresher's
  renamed log lines are listed under Changed. An IPv6 unlock that
  the session already re-emitted is still confirmed with the RIB before the
  edit continues. See [operations](docs/reference/operations.md).
- A SIGHUP that changes `honor_graceful_shutdown` or `honor_blackhole` and
  leaves some EBGP peers behind now settles as `known_partial` instead of
  `complete`. A peer is left behind when its chains could not be resolved,
  its session did not acknowledge the new chains, or it took them but still
  owes the Route Refresh that re-evaluates its `Adj-RIB-In` (a rejected
  refresh or an unanswered session state query). `rbgp config last-reload`
  and `GetLastSighupReload` name each such peer under the
  `honor_graceful_shutdown.apply` or `honor_blackhole.apply` bucket, and
  `rbgp doctor` warns on the partial reload. The knob is still installed
  and the rest of the reload still applies. The next SIGHUP retries those
  peers; see
  [Honor-knob partial apply](docs/reference/reload-matrix.md#honor-knob-partial-apply).
- A SIGHUP with an unchanged config file now retries the EBGP peers that a
  previous `honor_graceful_shutdown` or `honor_blackhole` step left behind.
  Fixing the cause and sending SIGHUP again (or running `rbgp reload`) is
  enough: the step runs again with the unchanged knob value, retargets only
  the peers whose installed chains differ or that still owe a Route Refresh,
  and is receipted applied once they acknowledge. A peer that still fails is
  named again in a `known_partial` receipt. Previously only a
  generation-route reload, a knob change or a restart retried them. See
  [Honor-knob partial apply](docs/reference/reload-matrix.md#honor-knob-partial-apply).
- When stdout is a journal stream (`JOURNAL_STREAM` names it), each log
  line starts with its level's syslog priority (`ERROR` 3, `WARN` 4,
  `INFO` 6, `DEBUG`/`TRACE` 7) in both the JSON and text formats.
  journald stores that priority, so `journalctl -u rustbgpd -p warning`
  shows the daemon's warnings and errors; previously every line was stored
  at `info`. Output to a terminal, file or pipe is unchanged. See
  [Troubleshooting](docs/how-to/deployment.md#troubleshooting).
- Reconcile managed SVD VXLAN VLAN and tunnel bindings during startup adoption
  and repair, removing stale bindings and allowing VLAN-to-VNI re-keying while
  preserving foreign ports and unrelated bridge VLANs. Membership follows the
  configured bindings, so VLAN/VNI mappings added by hand on a managed SVD,
  and its default VLAN 1 port VLAN, are now removed.
- Recognize interior VLAN/VNI bindings in compressed kernel ranges when checking
  SVD readiness and selecting targets for FDB programming.
  Match raw ranges without expanding every VLAN per lookup, and reject malformed
  trailing inventory rows.
- The ownership and mode check on the directories above `[mrt] output_dir`
  and `runtime_state_dir` now walks up from the directory already opened
  for writing, instead of resolving the configured path again. A symlink in
  that path repointed between the open and the check can no longer let the
  check approve one directory while dumps or runtime state go to another.
  The MRT bytes-written metric now takes the dump's size from the written
  file, so a dump whose directory is renamed while it is published is no
  longer reported as failed or with another file's size.
- A ROUTE-REFRESH carrying several Address-Prefix ORF groups (RFC 5291) is now
  applied as one update followed by at most one re-advertisement pass. Each
  group previously cost its own pass over the peer's table and its own wait
  of up to 500 ms in the session, so a peer with `prefix_orf_receive`
  negotiated could multiply that work by splitting a message into many
  groups. Groups still apply in message order, a group over the entry limit
  is still rejected on its own, and a malformed group still resets the list.
- The RIB now answers readiness probes while a session with an RFC 9234
  local role goes down. Toward a provider, peer or route server every
  route carrying Only to Customer (OTC) is denied, so the session holds one
  egress-denied entry per blocked prefix, up to a full table learned from
  another provider. Teardown released those entries in one unit that
  served no readiness query until it finished.
- A slow RIB no longer stops the daemon in these steps:
  publishing route-flap dampening owners after a SIGHUP reload, config
  transaction or neighbor change; a hot update that changes a neighbor's
  export policy chain or confirms an IPv6 unlock, including a peer-group
  edit that hot-applies to its members. Each step gave the RIB five
  seconds, both to accept the request into a busy queue and to answer it.
  After that it fenced `known_divergence` or `acknowledgement_lost` and
  exited 70, although the RIB was still working and nothing could be
  rolled back cleanly. The steps now wait for the RIB, serving readiness
  meanwhile. The wait is bounded by the operation's
  [settlement watchdog](docs/how-to/settlement-watchdog.md) budget and,
  for API-owned changes, by the existing ten-minute dispatch bound.
- Removing the `.deb` or `.rpm` package now stops and disables `rustbgpd`
  and every `rustbgpd@` instance before deleting the binaries, so
  `ExecStopPost` still releases EVPN core-isolation links. Previously the
  daemon kept peering with its binary and unit deleted. An upgrade still
  leaves a running daemon alone; its notice now says a restart is
  required to load the new binary, instead of repeating the fresh-install
  text. `/var/lib/rustbgpd` is kept. See
  [Debian / RPM packages](docs/how-to/deployment.md#debian--rpm-packages).
- A session task that panicked while Established left its routes installed
  and its session counted live in the RIB until the neighbor was deleted, a
  replacement session registered, or the daemon restarted. The session's
  drop now closes the epoch while unwinding too, with a `PeerDown` that
  withdraws the routes: a panic is a local failure with no session left to
  resume, so graceful restart does not retain them. A session task that was
  aborted or panicked while Established also emitted no BMP Peer Down, so
  collectors kept the peer up; the drop now queues one (the teardown reason
  the session latched, else reason 2, local close without NOTIFICATION)
  behind the events already sent, and counts it
  in `bmp_source_drops_total{reason="channel_full"}` when the BMP channel
  has no room.
- Keep session commands responsive while RIB-bound messages wait for RIB
  mailbox capacity. A policy or configuration command sent to a session that
  is already holding messages now receives an explicit refusal before changing
  state, an outbound replay request is answered as unavailable so its caller
  retries, and a conditional retirement that would end the session is refused
  while one that keeps it is answered as before. Later Stop and BFD-down
  commands close the connection at once, and the held updates keep their order
  before the session end. State reads and required Route Refresh requests
  remain available. Accepted starts wait for the held updates and can still be
  canceled by a later stop. An export-policy update or IPv6 export unlock that
  meets a full mailbox is no longer waited for inside the session: its message
  is held in order, the acknowledgement follows RIB admission, and the session
  keeps reading commands meanwhile.
- Locate repeated `rbgp policy check` diagnostics without rescanning long lines
  or allocating a column entry per byte, and avoid unused JSON compile findings
  in text mode.
- Policy dry runs reject setup and page results observed at or after their
  deadline and stop before starting further reads or evaluation pages.
- An export-policy reload now re-exports EVPN, labeled-unicast, FlowSpec and
  BGP-LS routes for peers that also carry IPv4 or IPv6 unicast in a shared
  update group. Such peers no longer join the shared unicast-only transition,
  which left their other families on the previous policy: routes kept the old
  attributes, and routes the new policy rejects were not withdrawn.
- Service RIB readiness queries while an inbound enhanced route refresh
  finishes. End-of-RIB-Refresh and the refresh-window timeout withdrew the
  routes a peer did not re-advertise, reselected and distributed them in one
  uninterrupted step, so a peer closing a refresh window over a large table
  without re-advertising it could make the daemon miss its readiness probe.
  Key collection, each withdrawal, reselection and attribute reclamation now
  run under the same readiness owner as the End-of-RIB sweep, and windows
  that time out together are finished one owner at a time.
- Bound peer-repeatable ignored ROUTE-REFRESH and ORF warnings to the first
  message and powers of two per warning class and TCP connection. Message
  counters continue to count every received refresh.
- Stop reading the whole RIB at each End-of-RIB and peer down while an
  exact-export rejection exists. While any peer held a route its session
  could not encode (for example an IPv6 route with no usable next hop,
  counted in `bgp_exact_export_rejections_total`), every received
  End-of-RIB, every peer down and every graceful-restart, long-lived
  graceful-restart or route-refresh window expiry collected every
  Adj-RIB-In and Loc-RIB row to decide which rejections were still live,
  without servicing readiness queries. With a large table and many peers
  establishing together, the daemon could miss its readiness probe. These
  events now look up only the rejected routes, so their cost follows the
  number of rejections instead of the table size. The routes advertised,
  withdrawn and rejected are unchanged.
- A SIGHUP reload or API config change now logs the config advisories that
  `rustbgpd --check` reports, such as `orr_vantage` without a `linkstate`
  neighbor or `gr_eor_grace_time` above the advisory ceiling. Before, only
  startup logged them, so an advisory introduced at runtime went unreported.
- Replacement sessions preserve the last RIB-registered predecessor after the
  old actor stops, including registration admitted during retirement of a
  replaced session or of a dynamic session that went idle, and collision
  promotions whose intervening handshakes never established. A collision
  candidate promoted over a primary that had registered with the RIB now names
  that primary in its registration, so the RIB retires the primary's record at
  once instead of keeping it as a collision fallback.
- A session that replaces one the daemon has already retired is no longer
  treated as one side of a connection collision. When an inbound
  connection replaced an idle session, or a session was respawned after an
  abort, and the old session's final `PeerDown` was still queued behind a
  busy RIB, the RIB kept the old session as a possible collision survivor.
  If the replacement then went down under graceful restart before that
  `PeerDown` was handled, the peer's registration failed over to the dead
  session and the replacement's routes were withdrawn instead of retained.
  The replacement now names the session it supersedes when it registers.
  The RIB drops that session at once and ignores what it still delivers,
  so the replacement's routes are retained as stale. A real collision,
  where either session may survive, is handled as before.
- An export-policy reload whose cohort falls back to the authoritative batch
  no longer resyncs its non-EVPN residual peers in one RIB turn. VPN-,
  labeled-, FlowSpec- and BGP-LS-only peers, ungrouped and per-client-best
  peers, mixed-family peers and peers of a group that moves to several
  destinations are now applied a few per RIB command within the same 250 ms
  turn budget as EVPN peers, so UPDATEs from other peers, operator queries and
  timers run between those commands. Shared unicast cohorts are unchanged.
  The per-command overhead and the RIB work interleaved between commands
  count toward the walk's two-minute stall timeout, which the authoritative
  batch and each completed paced command renew, so a reload that keeps
  making progress is not rolled back by its cumulative interleaved work;
  only a gap of more than two minutes with no completed work rolls it back.
- A peer whose session task panicked, or whose run loop returned an error,
  stayed down until it was reconfigured or the daemon restarted. The peer
  manager now replaces the session and starts it again, after publishing the
  dead session's `PeerDown` to the RIB. A dynamic peer or an inbound
  collision candidate is retired as if its session went Idle. A third crash
  of the same neighbor within ten minutes, counted across restarts, dynamic
  reconnects and inbound candidates, latches it disabled instead until
  `rbgp neighbor <peer> enable`; a reconfigure, or an interface-only
  neighbor's move to a new link-local address, keeps the latch.
- A refused export-policy change no longer ends as an ambiguous rollback
  because a retained dynamic neighbor's collision candidate won while the
  change was rolling back. When the candidate's OPEN arrived during the
  rollback, its verdict moved the neighbor onto the candidate's RIB identity
  after the rollback had named the old one. The restore's acknowledgement
  then no longer matched the neighbor, and the rollback reported
  `policy_rollback_batch_reply_lost` instead of a full compensation. While
  a policy change runs, the OPEN of such a neighbor is now held until the
  change has committed or rolled back, as the removal of a dynamic neighbor
  already is.
- The RIB now answers readiness probes during two more actor turns that
  could walk a whole table without serving them: a session registration
  that is the first member of its update group, which builds the group
  table from the whole Loc-RIB before the initial table is sent, and a
  session teardown or reconnect that releases the member's EVPN recovery
  ledger.
- The RIB now answers readiness probes during several actor turns that
  could walk a whole table without serving them: a BGP-LS UPDATE (selection
  against every Adj-RIB-In, not only the ORR rebuild), retiring or pruning an
  exact-export rejection of a FlowSpec, BGP-LS or RT-Constrain route (which
  walks that family in every Adj-RIB-In), a slow-peer isolation change or a
  conditional-advertisement attachment change that regroups a peer, and a
  session teardown that retires the last member's update-group table.
- A policy rollback whose Route Refresh failed no longer reports an exact
  restore while the Loc-RIB may hold routes the restored import policy denies.
  Once a peer's session has taken the candidate import chain, UPDATEs it
  receives are evaluated under that chain, and only a Route Refresh under the
  restored chain re-evaluates them. A peer whose export step was still pending
  in a batched or cohort reload, whose import change was never acknowledged,
  or whose own forward refresh was refused before any family was requested,
  was treated as untouched: when the reload then rolled back and that peer's
  rollback Route Refresh failed, or one 100 ms state probe timed out, the
  rollback dropped the refresh obligation and reported full compensation, and
  a route accepted under the candidate policy stayed in the Loc-RIB and was
  exported. The rollback now retries an unanswered refresh once, from the
  policy transaction's existing two-second retry allowance, and keeps the
  obligation armed and reports the restore as inexact if it still fails.
- A panic in the RPKI VRP manager or in a validation-table forwarder no
  longer shuts the daemon down. The manager loses only the message it was
  handling: each cache's VRPs and ASPAs and the validation tables in use stay
  exactly as they were, so validation states, import policy that matches on
  them, and advertisements do not change, and nothing is revalidated to
  NotFound. A cache whose update was lost is asked for a full table (a Reset
  Query after `retry_interval`); until it arrives the cache's last applied
  data stays in use, and it is dropped at its original expire if the table
  never comes. A forwarder forwards the latest table again after a short
  backoff. BGP sessions and the other caches are not touched. Previously
  either panic aborted every RPKI task and the daemon exited 1. See
  [operations](docs/reference/operations.md#rpki-subsystem-task-exits-unexpectedly).
- A full table that replaces a cache's previous one (after a Cache Reset, a
  reconnect without a usable serial, or a resynchronization), and the loss of
  a cache's data at flush or expire, now revalidate only the routes covered
  by the VRPs that joined or left the merged table; a VRP another cache still
  holds is not among them. For ASPA, detailed validation is limited to routes
  whose path contains a customer whose record changed in that cache.
  Previously each made the RIB and every session re-evaluate all routes. A
  cache's first table still re-evaluates everything.
- Keep validation-table recovery running if its restart-counter observer
  panics. A failure to reconstruct the newest full table now ends the
  forwarder consistently, including on receive, instead of silently
  recovering with an older table. The daemon's existing coordinated shutdown
  handles failures whose state or expiry duties cannot be recovered safely.
- An rpol compile now keeps at most 256 diagnostics across lexing, parsing,
  import resolution and typechecking together. The 256-diagnostic limit
  added in 0.82.0 covered typechecking only, so a 4 MiB source of lex or
  parse errors still built every diagnostic: 4 MiB of `@a` lines produced
  about 1.4 million diagnostics and about 400 MB of memory. Lexing and
  parsing now stop at the cap, and the rendered output's closing line says
  so: `... N more diagnostic(s) not shown; a compile keeps at most 256`.
  This applies to `TestPolicy`, `ComparePolicy`, `rbgp policy check` and
  config load errors.
- In an rpol term, a literal `set med` or `set local-pref` now replaces an
  earlier computed `set` of the same attribute, as the
  [language reference](docs/reference/rpol-language.md) documents. The
  computed value previously won: `set med route.med + 5; set med 10` gave
  MED 105 on a route with MED 100. The same applied inside loop bodies and
  in an applied policy's terms; a computed `set` after a literal one, and
  `set`s in separate terms, were already correct.
- The RIB now answers readiness probes while it applies an RT-Constrain
  UPDATE that changes a VPN update-group member's membership, and while it
  rebuilds the optimal-route-reflection cache for a BGP-LS UPDATE or for a
  peer binding or releasing an ORR vantage. Each of these ran as one actor
  turn that scaled with the group's VPN routes times the membership size, or
  with the topology size times the number of vantages, and could outlast the
  readiness deadline. A member that cannot be sent EVPN no longer has the
  EVPN table walked on its membership change.
- A panic in one RPKI cache's RTR client no longer shuts the daemon down. The
  client restarts that cache's session and the panic is handled as an ordinary
  loss of the RTR session: the cache's VRPs and ASPAs stay in use until the
  effective expire, the client reconnects after `retry_interval` and
  resynchronizes with a Reset Query, and BGP sessions and the other caches are
  not touched. Previously the supervisor aborted every RPKI task and the
  daemon exited 1. An unexpected exit of the VRP manager or a validation-table
  forwarder is still fatal. See
  [operations](docs/reference/operations.md#rpki-subsystem-task-exits-unexpectedly).
- Close a session at once when fast external failover finds its interface
  down while the session is busy with a shared update-group encode or an
  outbound replay's admission wait. The link check now counts as a session
  close, so the encode stops at the next slice and the replay ends with a
  retryable refusal, instead of both finishing first. A link check that finds
  the interface up no longer takes a slot in the session's command queue.
- Stop a full BMP event queue from delaying a session close. A session
  leaving Established (Stop, BFD-down, hold-timer expiry, or a transport
  loss) no longer waits for queue room to report its Peer Down. The Peer Down
  is sent once the queue drains: after the session's earlier Route Monitoring
  messages, and before its next Peer Up. The session task still ends only
  after the Peer Down is queued, so a replacement session and daemon shutdown
  keep the previous order. If the session is aborted first, or its shutdown
  budget runs out, the Peer Down is abandoned and counted in
  `bmp_source_drops_total{reason="channel_full"}`.
- Keep Stop and BFD-down prompt while a session is busy with its own work.
  Commands that arrive during an explicit outbound replay's admission wait or
  a shared update-group encode now wait in a small ordered queue instead of
  stopping the session from reading further commands. A queued session close,
  or a full queue, ends the replay with a retryable refusal or stops the
  encode at the next slice, where the group falls back to per-member
  encoding; routine commands no longer cost either. An inbound ORF
  ROUTE-REFRESH that finds the RIB mailbox full is held in order instead of
  blocking the session until the RIB drains, and a DEFER update is never
  turned into a plain refresh, so re-advertisement still waits for the
  peer's own refresh (RFC 5291). An export-policy update that finds the RIB
  gone now fails with an explicit error and keeps the previous policy.
- Keep readiness responsive while retiring disconnected sessions and checking
  interface-only neighbor bindings, and wait on the affected sessions at once
  instead of 500 ms each in turn. A retirement round shares one 500 ms window
  from the start of its session waits; each interface-only port has its own.
  Healthy peers finish while stalled ones wait.
- Settle End-of-RIB markers after shutdown flushes their last owed withdrawals,
  preserving withdrawal-before-marker ordering and avoiding a false missed-release
  warning. Deferred marker settlement now deduplicates peers once per drain.
- A SIGHUP that arrives while a reload is running is no longer dropped.
  Each reload reads the config file early, so an edit written after that
  read and signalled during the reload was silently lost, while
  `systemctl reload` had already reported success. The signal now sets one
  pending follow-up, later signals fold into it, and once the running
  reload settles, whatever its outcome, exactly one follow-up reload
  re-reads the file. Signals already queued when a reload starts are
  served by it. Coordinated shutdown takes precedence and discards a
  pending follow-up with a warning. See
  [Configuration reload](docs/reference/operations.md#configuration-reload-sighup).
- A session that replaces a graceful-restart reconnect before the
  reconnect's own end reaches the RIB now applies the consecutive-restart
  rule (RFC 4724 section 4.2) at its `PeerUp`. A peer that restarted,
  reconnected, sent fresh routes and was replaced again could have the
  replaced session's end queued behind the replacement's `PeerUp`; that
  end is discarded as superseded, so the replaced session's fresh routes
  were never marked stale and stayed installed and advertised after the
  replacement's End-of-RIB. The superseding `PeerUp` now deletes routes
  still stale from the earlier restart, marks the replaced session's
  routes stale, and keeps long-lived-stale routes (RFC 9494 section 4.2);
  the replacement's End-of-RIB or the stale-routes timer removes what it
  does not re-announce. Families the replaced session had already
  completed with End-of-RIB, or that the first graceful-restart capability
  did not list, are withdrawn at that point rather than held stale, until
  the replacement re-announces them. An in-order end, a replacement
  without graceful restart, and an unnamed connection collision are
  handled as before.
- A session whose connection is discarded after a failed TCP-AO key mutation
  now goes down at once. When a SIGHUP key rotation failed part-way on a
  session, or its acknowledgement timed out, the affected sessions closed
  their sockets but stayed Established: the peer's routes stayed installed
  and advertised, and its reconnect was dropped against the Established
  session, until the hold timer expired (indefinitely with a hold time of 0).
  The close is now handled as a transport failure: the routes are withdrawn,
  or retained under Graceful Restart where it was negotiated, and the session
  reconnects.
- A config transaction whose only change is `[global] dynamic_neighbor_limit`
  no longer plans as "no changes". The field is applied by SIGHUP reload and
  has no transaction executor, so the plan now lists
  `[global].dynamic_neighbor_limit (apply via SIGHUP reload)` under
  unsupported sections and the transaction is rejected.
- A peer whose import or export policy update timed out, or otherwise went
  unacknowledged, no longer keeps a chain the daemon does not record. The
  session could install the new chain after the deadline while the daemon
  still recorded the prior one, so a later reload back to that prior chain,
  such as reverting `honor_graceful_shutdown` or `honor_blackhole`, sent no
  policy update and reported `complete` while the peer kept the new chain.
  The daemon now treats that peer's installed chain as unknown and resends
  it, with a Route Refresh for import, on the next apply that reaches the
  peer, even when it matches the recorded chain. See
  [Honor-knob partial apply](docs/reference/reload-matrix.md#honor-knob-partial-apply).
- Best-path selection for VPNv4/VPNv6 and labeled-unicast no longer re-reads
  every stored Add-Path path of a key on each received UPDATE. When the
  UPDATE leaves the key's selected path alone, selection compares only the
  paths it announced or withdrew with that selected path, so the work per
  key no longer grows with the paths stored for it. An UPDATE that replaces
  or withdraws the selected path, and Graceful Restart, route refresh and
  session teardown, still select from all stored paths. The comparison also
  reads the attribute set's cached selection inputs instead of scanning the
  attribute list. Selection results, Add-Path send and Optimal Route
  Reflection staging are unchanged.
- The systemd watchdog no longer aborts a daemon whose RIB is busy but
  answering. Before, the watchdog ping was withheld whenever `/readyz` would
  fail, including when the RIB reported a policy transition,
  selection-deferral release or peer teardown as "stalled" after 30 seconds.
  One such unit of work lasting about three to five minutes ended in SIGABRT
  from systemd, every BGP session dropped, and the same work ran again after
  the restart. Now the ping is withheld only when the PeerManager or the RIB
  gives no answer at all (no reply within 5 seconds, a closed channel or a
  dropped reply); `/readyz` is unchanged and still returns `503` for a
  stalled answer.

### Documentation

- Cover client CRL files in credential lifecycle tables and document revocation,
  candidate-source confinement and dial-out trust boundaries in the gRPC threat
  model. Clarify candidate graph-budget clamping and link BFD and VPN FlowSpec
  security boundaries from the security guide.
- The [guarded FlowSpec reference](docs/reference/api.md#guarded-flowspec-mutations)
  states that a guarded rule accepts the same component grammar, actions,
  communities and VPN scope as `AddFlowSpec`, including rules without a
  destination component, and that export policy matches such a rule by its
  communities rather than a prefix term. A qualification test covers a
  destination-less guarded rule through admission, renewal, exact read-back,
  per-peer export by community and a revision-fenced delete.
- The IXP filter-pipeline cron script and the `rs-config-render` README now
  filter their `rsync --delete` to the files the renderer can emit, instead of
  syncing all of `/etc/rustbgpd`, which removed token files, TLS keys and
  other operator files. A stale policy, dataset tree or
  `birdwatcher-reject-communities.json` that a new render omits is still
  removed. The IXP Manager
  route-server cookbook fetches the router document with a mode-0600 header
  file, so the API key no longer appears on `curl`'s command line.
- The gNMI reference documents the limit of 64 concurrent `Subscribe` streams
  per listener and the `RESOURCE_EXHAUSTED` status a stream beyond it gets.
  The RFC notes state that `ebgp_requires_policy` is on by default under
  `config_epoch = 2`, and quote RFC 4271's hold-time floor as the MUST it is.
  Smaller corrections cover the benchmark target inventory, the gRPC method
  inventory's InjectionService read count, the ADR index, EVPN runbook
  commands, the shipped alert list, draft pull requests and interop labs,
  readiness checkpoints, the doctor config-freshness check name and the MRT
  crate's dump retention.
- The operations reference for `policy chain set` without a scope and
  `gshut` without `--all` or `--neighbor`, and the API reference for
  malformed `rpki aspa` and `rpki verify-path` input, now give the actual
  `rbgp` usage-error exit status, 64 (`EX_USAGE`), instead of 2. The daemon's
  own invocation errors, such as `rustbgpd --strict` without `--check`, still
  exit 2.
- The deployment guide's reload troubleshooting row and operational checks now
  use `rbgp config last-reload` and `rbgp config diff` against the installed
  file, which compares it with the running config. The reload matrix no longer
  says restart-required edits stay visible in `rustbgpd --diff`: that command
  compares two files and reports no changes once the new file is installed.
  Both guides note that the two diff commands use opposite exit codes for
  changes (1 versus 2) and errors.

### Upgrade notes

- BMP collectors no longer receive Stats Report type 7 from every
  established peer. It is now omitted for sessions that negotiate any family
  other than IPv4/IPv6 unicast, negotiate unicast Add-Path receive, run with
  `[policy.reject_retention] enabled = false`, or, since the session reset,
  have evicted a retained rejection or had max-prefix `Block` withhold an
  announcement.
  Where it is still sent, its value is the pre-policy route count and can
  exceed the post-policy count. Dashboards that read type 7 as the
  accepted-route count can read RFC 9972 type 20 (total) or type 21 (per
  family) on unicast-only sessions without unicast Add-Path receive. Type 20
  does not replace it elsewhere: it covers IPv4/IPv6 unicast only, while the
  old type 7 summed every family, and Add-Path receive omits types 20 and 21.
  For those sessions, read the per-peer accepted count from the API
  (`NeighborState.prefixes_received` from `GetNeighborState`) or the
  `Prefixes Received` line of `rbgp neighbor <addr>`.
- Plain `rbgp rib vpn`, `rbgp rib labeled`, `rbgp rib rtc` and `rbgp evpn`
  print the same rows in a different order: ascending key order from the
  bounded page RPCs, not the daemon's hash-table order. `rib vpn` sorts by
  Route Distinguisher, prefix, source neighbor and path ID; `rib labeled` by
  prefix, source neighbor and path ID; `rib rtc` by origin AS, Route Target,
  prefix length, source neighbor and path ID; `evpn` by route type, Route
  Distinguisher, the type's remaining key fields and source neighbor. Sort the
  rows in any script that compared listings line by line or took the first
  row. These listings and `rbgp evpn diagnose` now need a daemon that serves
  `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes` and
  `ListBestEvpnRoutes` (v0.78.0 or later); against an older daemon they fail
  with `not supported by this daemon`. A table that changes between two pages
  fails the listing with `aborted: route table changed during pagination;
  restart with an empty page_token` (exit 1, no rows, no retry); run it again,
  or page with `--limit` and `--page-token`. An invalid `--neighbor` is now
  reported as `source_peer_filter` instead of `peer_filter`, and an `evpn
  --route-type` above 6 as `route_type_filter must be 0 or 1..=6` instead of
  `invalid route_type_filter N: expected 0 or 1..=6`. See the
  [CLI guide](crates/cli/README.md#routes-policy-and-dataplane).
- Config load, startup, SIGHUP reload, both `rustbgpd --check` modes and API
  config candidates now read and validate each gNMI dial-out `tls_ca_file`,
  `tls_cert_file` and `tls_key_file`. A file that is missing, empty, not
  UTF-8, without a PEM block of the expected kind, larger than 4 MiB, not a
  regular file, or world-writable now refuses boot and keeps a reload on the
  last-known-good config. Previously a missing or unreadable file only made
  that target retry at connect time. Before upgrading, run `rustbgpd --check`
  and install every configured dial-out file, or remove the TLS keys from a
  target that is not in use.
- A world-writable listener `tls_cert_file`, `tls_client_ca_file` or
  `tls_client_crl_file` is now refused like a world-writable token or key;
  certificates, CA bundles and CRLs were previously accepted regardless of
  mode. Run `chmod o-w` on the file.
- The primary config file must be a regular file no larger than 64 MiB, and
  the normalized document written by API changes must also fit 64 MiB. Pass
  the daemon the config file itself rather than a FIFO or device. See
  [credential file permissions](docs/reference/configuration.md#grpc-credential-file-permissions).
- gRPC event consumers that read a string `timestamp` must read
  `timestamp_unix_ms` (Unix epoch milliseconds) instead; whole seconds are
  `timestamp_unix_ms / 1000`. A client built against an older
  `rustbgpd.proto` that still reads `timestamp` now gets an empty string.
  This removal is a named pre-v1 waiver of the two-minor / 90-day
  deprecation floor. It covers all eight string `timestamp` fields: the two
  on `BgpEvent` and `RouteEvent`, deprecated in 0.79.0, and the six on
  `SessionEvent`, `NotificationEvent`, `PolicyEvent`, `DataplaneRouteEvent`,
  `EvpnRouteEvent` and `BfdSessionEvent`, which were never deprecated. The
  general floor is unchanged.
- Below `operator_only`, a `[policy] rpol_roots` entry that is a regular file
  is now only a path a candidate can name. A candidate sent over the API,
  including a non-operator `rbgp config diff`, is refused when another module
  imports that file, or when the file's own `import` lines are written
  relative to its directory, unless a policy directory covers that
  directory. List the directory in `rpol_roots` and reload. Operator callers
  and boot and SIGHUP loads are unaffected. See the
  [reload matrix](docs/reference/reload-matrix.md).
- A FlowSpec controller that sends `traffic_marking.dscp` from 64 to 255
  now gets `INVALID_ARGUMENT` and no rule, where the add used to succeed
  and advertise the value's six low bits. Send the 0 to 63 DSCP itself.
  Raw `extended_communities` values and `rbgp flowspec add`, which
  already refused `mark-dscp` above 63, are unchanged.
- Replace each gRPC listener `access_mode` before upgrading; the key no
  longer loads. With `access_mode = "read_only"`, delete it and set
  `max_tier` to the stricter of `"sensitive_read"` and any `max_tier` the
  listener already has, so `max_tier = "read"` stays `"read"`. With
  `access_mode = "read_write"`, delete it and keep any existing `max_tier`,
  or leave `max_tier` unset to serve every tier. This keeps each listener's
  effective ceiling unchanged. Scripts and benchmark or lab harnesses outside
  this repository that generate listener tables need the same edit. Run
  `rustbgpd --check` on the new config before restarting.
- The `access_mode` label of `bgp_grpc_authz_decisions_total` is renamed
  `listener_max_tier`, and its value changes from `read_only` or `read_write`
  to the listener's `max_tier` (`read`, `sensitive_read`, `mutating` or
  `operator_only`). Rewrite Prometheus queries, alerts and dashboards that use
  it: select read-only listeners with
  `listener_max_tier=~"read|sensitive_read"` and listeners that admit
  mutations with `listener_max_tier=~"mutating|operator_only"`. `grpc_authz`
  audit records drop the `access_mode` field; log pipelines that read it
  should read the existing `max_tier` field, which carries the listener
  ceiling. The listener startup log records `max_tier` instead of
  `access_mode`. See the
  [configuration reference](docs/reference/configuration.md#globaltelemetrygrpc_tcp).
- Monitoring that relied on the daemon exiting 1 when its gRPC server failed
  no longer sees that event. Alert on
  `bgp_management_server_crashes_total{server="grpc"}` (the shipped
  `BgpManagementServerCrashed` rule covers it) and on a `/readyz` that stays
  `503 not ready: gRPC server is restarting`. A gRPC server that cannot be
  restarted leaves the daemon running BGP with the API down; restart the
  process to recover it. gRPC clients with a long-lived connection must
  reconnect after a restart: the old connection accepts no new requests.
  `--help` and the man page no longer list the gRPC server among the exit-1
  causes. The ERROR line is now `gRPC server exited unexpectedly; restarting
  it in place`, followed by `gRPC server restarted`; `initiating shutdown due
  to gRPC server failure` is gone.
- Monitoring that relied on the daemon exiting 1 when its metrics/readiness
  server failed (a `Restart=on-failure` count, or a log match on `initiating
  shutdown due to metrics/readiness server failure`) no longer sees that
  event. Alert on a failed scrape while the listener is down and on an
  increase of `bgp_management_server_crashes_total` afterwards; the shipped
  `BgpManagementServerCrashed` rule covers the second. This supersedes the
  earlier behavior of fail-stopping rather than running without the health
  surface: the listener is now recovered in place, and a daemon whose restarts
  keep failing stays up with the listener down and an ERROR line per attempt.
  `--help` and the man page no longer list this server among the exit-1
  causes. The ERROR line is now `metrics/readiness server exited unexpectedly;
  restarting it in place`, with `exit` and `restart_in_ms` fields.
- Each MRT dump now fails with a permission error, counted by the `mrt_*`
  failure metrics, unless `[mrt] output_dir` is a real directory (not a
  symlink) owned by the daemon user and not group- or world-writable, and
  every directory above it is owned by root or the daemon user and not
  writable by other users unless sticky. A directory created by an earlier
  release under umask 002 (mode 0775), a bind mount owned by a host UID, a
  symlinked `output_dir` (even written as `dir/` or `dir/.`), or a path ending
  in `..` is refused. Check it with `stat -c '%U %a'
  <output_dir>`; fix it with `chown <daemon user> <output_dir>` and
  `chmod go-w <output_dir>`, or point `output_dir` at the real directory. The
  checks run before every dump, so no restart is needed after the fix. See
  [`[mrt]`](docs/reference/configuration.md#output-files).
- gRPC clients that read `Route.med` must read `Route.med_attr` instead: a
  set value is the route's MED, including an explicit `0`, and an absent
  value means the route carries no MED attribute. A client built against an
  older `rustbgpd.proto` that still reads `med` now sees the proto3 default
  `0` for every route.
- Monitoring that relied on the daemon exiting 1 when its RPKI VRP manager or
  a validation-table forwarder panicked no longer sees that event for a panic
  the daemon recovers from. Alert on `bgp_rpki_task_restarts_total` (the
  shipped `RpkiTaskRestarted` rule) and on `bgp_rpki_cache_resync_pending`
  staying `1` (`RpkiCacheResyncPending`). While a cache is resync pending,
  validation uses that cache's last applied data until its expire; no restart
  is needed. `rbgp doctor` reports the panic report of a recovered panic as a
  recent crash. `bgp_rpki_task_restarts_total{task}` covers `vrp_manager`,
  `vrp_forwarder` and `aspa_forwarder`, each `0` from startup, and
  `bgp_rpki_cache_resync_pending{cache}` is `1` while a cache owes a full
  table. Each recovered panic logs at ERROR and leaves a panic report.
- `bgp_sighup_reload_outcomes_total` replaces the `ignored_in_flight`
  outcome with `coalesced`, counted once per SIGHUP received while
  another reload runs; the follow-up reload that serves it records its
  own outcome separately. Dashboards, alerts and harnesses that select
  `ignored_in_flight` must switch to `coalesced`. A coalesced signal no
  longer publishes an interim `GetLastSighupReload` record with outcome
  `ignored_in_flight`; the record only ever holds a settled reload.
- A gNMI `Get` with more than 16 paths returns `INVALID_ARGUMENT`, and a
  full-state all-neighbors `Get` against more than 6,553 neighbors returns
  `RESOURCE_EXHAUSTED`; request specific neighbors or leaves instead
  ([gNMI reference](docs/reference/gnmi.md#supported-rpcs)).
- A full-state all-neighbors gNMI subscription against more than 6,553
  neighbors, or an all-neighbors `ON_CHANGE` subscription against more than
  65,536, is refused or ended with `RESOURCE_EXHAUSTED`; subscribe to specific
  neighbors or leaves instead
  ([gNMI reference](docs/reference/gnmi.md#supported-rpcs)).
- A whole-table `TestPolicy` or `ComparePolicy` dry run that needs more than
  60 s must be narrowed with `--limit`, `--neighbor` or `--family`
  ([API reference](docs/reference/api.md)).
- The new `BgpReadinessRibStalled` alert reads the `bgp_rib_stalled` gauge, so
  it needs no recurring `/readyz` probe. It fires when the gauge reads 1 on
  every evaluation for ten minutes; an evaluation that reads 0 resets it. The
  gauge is sampled only when the telemetry listener is configured. The
  `/readyz` counter `bgp_readiness_probe_failures_total{reason="rib_stalled"}`
  is unchanged.
- A large reload of per-neighbor export policies now takes as long as its work
  needs, about one full-table pass per such peer, and holds configuration
  changes and peer lifecycle commands for that time; inbound connections, a
  BFD Up during a SIGHUP reload and a first SIGTERM wait as well. The
  30-minute settlement budget is the outer bound: a walk that reaches it, at
  roughly 1,200 such peers at a full table, is fenced and the daemon exits 70.
  `rbgp reload` still gives up after its `--timeout` (600 seconds by default)
  although the reload may commit later. This walk's timeout errors no longer
  say `shared policy-walk budget`: the batched and paced steps name the
  `policy-walk stall timeout` and the per-peer step the `policy-walk budget`.
  Log lines report a long walk: `authoritative policy walk started`, then
  `authoritative policy walk in progress` or `paced export-policy walk in
  progress` about every ten seconds, as units complete. See
  [Configuration reload](docs/reference/operations.md#configuration-reload-sighup).
- The BLACKHOLE FIB discard knobs no longer also raise the `[global] changed`
  SIGHUP `ERROR` (their own `ERROR` still fires), and an
  `ebgp_requires_policy`-only edit no longer sets `rustbgpd --diff`'s
  `restart_required.global_changed`; `ebgp_requires_policy_changed` still
  reports it as restart-required.
- An MRT dump is no longer one instant of the whole table. Each unicast prefix
  record is still a point-in-time view across all neighbors, but different
  prefixes can be read seconds apart, and the record timestamp is now the
  start of the walk. See
  [What one dump shows](docs/reference/configuration.md#what-one-dump-shows).
- While an export-policy change runs, inbound connections, the removal of a
  dynamic neighbor whose session went idle, max-prefix restart timers,
  configuration changes and peer lifecycle commands still wait until it has
  ended; during a SIGHUP reload a BFD Up also waits, and the held session is
  started once the reload has committed or rolled back. The shared transition
  of the largest group of peers making the same export change has no step
  boundary: session events wait for it. The `reload generation phase timing`
  log line gains `owned_wait_service_gap_max_us`, `events_served` and
  `event_service_us`. A neighbor latched disabled during a SIGHUP reload that
  is then rolled back has its BFD session stopped, as after a reload that
  commits. A neighbor that a BFD Down holds is no longer restarted when its
  session task crashes, during a reload or outside one: the BFD Up that
  releases the hold starts the replacement. See
  [Configuration reload](docs/reference/operations.md#configuration-reload-sighup).
- `bgp_rib_attr_intern_global_size` can read above the live set count by the
  displaced sets still waiting for the next attribute sweep, and
  `bgp_rib_actor_work_duration_seconds{work_unit="attribute_gc"}` now also
  records deadline sweeps armed by VPN, labeled-unicast, RT-Constrain, BGP-LS
  and EVPN routes.
- After a session is replaced or stopped under RIB backpressure, its routes
  are withdrawn, or retained as its graceful restart capability says, and
  `bgp_rib_outbound_registration_failover_total` no longer increments on that
  peer's next graceful-restart teardown.
- After an aborted reload under session-queue backpressure, a BFD-coupled peer
  that the rejected candidate held reconnects once its queue has room.
- BFD fast failure detection now takes effect during a long reload under
  session-queue backpressure.
- `-j` on `rbgp policy fmt`, `diff snapshot from-mrt`, `diff snapshot
  from-bmp`, `completions` and `man` now prints one `warning: --json has no
  effect` line on stderr, as `metrics` and `top` already did; stdout and the
  exit code are unchanged. A failed daemon-side write with EACCES or EROFS,
  such as config persistence under `ProtectSystem=strict`, now adds a hint
  naming `chown` and `ReadWritePaths=`; other EACCES failures, such as an
  unreadable policy source, get a neutral ownership-and-mode hint.
- An `rbgp neighbor` argument that is, or is one typo away from, a `neighbor`
  command word, such as `lst` or `list`, is still a usage error (exit 64), and
  its message explains how to select an unnumbered peer.
- `Reconnect In` and `reconnect_in_seconds` can read up to 25% below the
  doubled wait, because the ConnectRetry timer and the Idle reconnect wait are
  now jittered.
- Under a full RIB mailbox, a crashed session's replacement registration can
  reach the RIB before the crashed session's end; it supersedes the crashed
  session. When the crashed session's end is delivered late (a full mailbox,
  or other RIB updates already queued), graceful-restart retention left by an
  earlier session of the neighbor is not purged immediately and lasts until
  the replacement's End-of-RIB or the restart timer, as for every other
  retired session. See
  [Settlement watchdog](docs/how-to/settlement-watchdog.md).
- The daemon logs `rustbgpd ready` once at the readiness boundary where it
  sends systemd `READY=1`. `rustbgpd --help` and the man page now describe
  exit 70 as the [settlement fail-stop](docs/how-to/settlement-watchdog.md),
  recovered by restarting, and state that the daemon runs in the foreground
  with no pidfile, logs to stdout, and rewrites its config file canonically on
  the first persisted runtime change.
- An export-policy reload applies the changed peers one export-policy group at
  a time, in the order of each group's first peer and at most 100 peers per
  step. In a step those peers' sessions take the new policies, their RIB batch
  commits, and only then is the Route Refresh that follows an import-policy
  change sent to each of them, not right after the peer's own session step. A
  peer the reload has not reached yet still runs its old policies on its
  session and in the RIB, and a reload that fails part-way has touched only
  the sessions of the steps it reached. A group whose export chain reads a
  dataset shares only its first batch of 100; its other peers still resync one
  at a time. The `authoritative_batch_phase` log line appears once per batch
  during the remainder walk.
- An export-policy rollback's wait is now a stall detector. It gives up, and
  the daemon fences with `known_divergence`, only when the restore completes
  no RIB command for two minutes; a slow restore that keeps making progress is
  waited for, inside the 30-minute settlement budget, instead of being fenced
  at two minutes in total. A reload that is rolling back can therefore take
  longer to report its outcome. Until a peer's own restore command runs, it
  can receive the results of the rollback's Route Refreshes under the rejected
  export policy; its restore then re-exports its table. Three log lines follow
  it: `policy rollback: restoring export policies in the RIB`, a progress line
  every ten seconds, and `policy rollback: export policies restored in the
  RIB` with the duration. See
  [the settlement watchdog guide](docs/how-to/settlement-watchdog.md).
- During coordinated shutdown or the settlement recovery fence, `rbgp health`
  prints `daemon not ready (<reason>)` and exits non-zero, and doctor's
  `daemon.healthy` is red at once without its one-second retry.
  `CheckLiveness`, `/livez` and the systemd watchdog still ignore the gate.
- After the daemon adopts a reloaded or committed config, it logs each config
  advisory the previous config did not raise, using the same WARN line as
  startup. A rejected or discarded candidate logs nothing.
- For an export-policy reload whose cohort falls back to the authoritative
  batch, the `authoritative_batch_phase` log now counts the non-EVPN residual
  peers in `deferred_members` instead of `fallback_members`, classifies the
  batch `paced`, and logs each paced command as `paced_apply`.
- After a session task crash, the neighbor's `last_error` names the crash, its
  time and the panic message while the peer is latched or for ten minutes
  after the crash, and the new
  `bgp_session_task_crashes_total{peer,interface}` counter, exported at 0 for
  each peer, counts crashes.
- During a long policy change, a retained dynamic neighbor's held collision
  candidate can reach its collision-verdict timeout and fall to Idle; the
  neighbor then reconnects.
- A policy rollback whose Route Refresh still goes unanswered now fails the
  reload as `known_divergence` and the daemon fences and exits 70 instead of
  logging a clean rollback; a configuration transaction with the same failure
  fences the same way. Only a live session that leaves the refresh unanswered
  counts: a refresh refused because the session is ending (its routes leave
  with the session) and a peer that did not negotiate Route Refresh are
  handled as before. See
  [the settlement watchdog](docs/how-to/settlement-watchdog.md).
- Policies with a literal `set` after a computed `set` of the same attribute
  in one term now advertise, and select on, the literal value. A route can now
  be accepted where it was denied: a computed `set` that fails closed (for
  example `set med route.origin-as` on a route with no origin AS) used to deny
  the route even when a literal `set` of the same attribute followed it, and
  now the literal replaces it and the route is accepted. If a policy relied on
  the old result, check it with `rbgp policy check`, which runs its `test`
  blocks, before upgrading.
- BGP-LS UPDATEs already queued back to back, up to 32 at a time, rebuild the
  ORR topology once, when the last one is applied, and a re-announcement
  identical to the stored BGP-LS route rebuilds nothing. Route selection and
  BGP-LS advertisement are unchanged; ORR-bound peers receive the burst's net
  change instead of one update per intermediate topology. During such a burst
  `bgp_orr_spf_runs_total` grows more slowly, and the ORR topology gauges
  (nodes, links, unresolved vantages, input diagnostics) and the
  input-diagnostics log line show the topology as of the last rebuild until
  the burst ends; an operator query rebuilds first and so always reads the
  current topology. A vantage that stops resolving and resolves again within
  one burst is no longer logged.
- The new `bgp_rpki_rtr_client_restarts_total{cache}` counter starts at `0`
  for each configured cache and counts restarts after an RTR client panic;
  each one logs `RTR client panicked; restarting its session with the held
  data retained` at ERROR and leaves a panic report. A panic at the same
  source location as the last report the daemon wrote no longer writes another
  report, so a repeating recovered panic cannot prune older reports; `rbgp
  doctor` reports any panic report as a recent crash.
- A session that has not stopped when its retirement round's window ends is
  aborted, closing TCP without a Cease; the window is per round, so a second
  retirement of the same peer queued behind one that used it is aborted too.
  The barrier that precedes removing a dynamic dampening source no longer
  waits for RIB mailbox room: it queues behind deferred RIB updates and is
  acknowledged within the same 5 s bound as before, after which the peer
  manager still stops. An interface-only session holding messages for a full
  RIB mailbox refuses a conditional retirement at once and is retried; a full
  mailbox makes the retention query retry. Operator reads now stay queued
  during the interface-only retention reply (at most 500 ms). See
  [operations](docs/reference/operations.md).
- Routes from a replaced session during graceful-restart recovery no longer
  stay advertised after the new session's End-of-RIB.
- A session discarded after a failed TCP-AO key mutation records the last
  error `TCP-AO key mutation failed; connection discarded` and counts in
  `bgp_session_down_total` with reason `local_no_notification`.
- For the systemd watchdog, the daemon samples liveness every 10 seconds, from
  its own thread, and pings after each good sample, so under the shipped
  `WatchdogSec=5min` the abort comes about five minutes (285 to 305 seconds)
  after an actor stops answering; it was 2.5 to 5 minutes, documented as five.
  A RIB that keeps answering "stalled" is never aborted, however long its work
  runs; the new `BgpReadinessRibStalled` alert rule covers that case. The new
  counter `bgp_systemd_watchdog_pings_skipped_total` counts each sample that
  withheld the ping and each ping the notify socket refused, and the new
  `BgpSystemdWatchdogPingsSkipped` rule alerts when skipping is sustained.
  Both shipped native units now set `TimeoutAbortSec=2min`, so a watchdog
  abort waits at most two minutes for the core dump instead of the 32-minute
  stop timeout; reinstall the unit to pick it up. The
  [Kubernetes liveness recipe](docs/how-to/deployment.md#kubernetes-probes)
  now uses `/livez` for the startup and liveness probes: pointing either at
  `/readyz` restarts a pod for the same stalled answer.
- The readiness endpoint now stays answered through more long RIB actor turns:
  conditional-advertisement re-observation after a dataset swap or a source
  peer's group or ASN change, the teardown of a session with an RFC 9234 local
  role, the first registration of an update group, the release of a member's
  EVPN recovery ledger, BGP-LS UPDATE selection, the retirement of FlowSpec,
  BGP-LS or RT-Constrain exact-export rejections, regrouping for slow-peer
  isolation or conditional-advertisement attachment, and the retirement of the
  last member's update-group table. The turns themselves are not shorter, and
  condition state, routes and wire output are unchanged.

## [0.82.0] — 2026-11-08

> **Release framing — hardening and composable policy.** This release hardens
> the daemon against peers, RTR caches and API clients: explicit resource
> limits on Add-Path paths, RPKI records, BFD timers and outbound queues,
> fail-closed handling of runtime state, and refusal of malformed or
> out-of-state input. `.rpol` becomes composable, with callable policies and
> typed parameters, and several policy semantics change; read the upgrade
> notes before reloading existing policy files. The daemon also originates
> IPv4 and IPv6 VPN FlowSpec through the controller API, outside the v1
> inventory. `rustbgpd-wire` 0.28.0, `rustbgpd-fsm` 0.15.0 and
> `rustbgpd-rpki` 0.10.0 move to a new wire line together.

### Security

- BFD local discriminators are now drawn at random from the operating
  system's CSPRNG instead of counting up from 1. A control packet selects its
  session by Your Discriminator alone (RFC 5880 §6.8.6), so with sequential
  values a configured peer could derive another session's discriminator from
  its own and send packets that moved that session's state. Random values
  stop that guessing. They do not authenticate the sender: a host that can
  observe a session's packets on the same segment can still forge its state
  (RFC 5880 §9). See [BFD configuration](docs/reference/configuration.md).
- An Init or Up BFD session now discards a packet with Your Discriminator
  zero unless its My Discriminator matches the peer's learned discriminator.
  Previously an on-link sender spoofing the peer's address with TTL 255 could
  force an Up session Down with one forged packet, and the session then
  echoed the sender's discriminator. Down sessions still accept the
  zero-discriminator bootstrap, and the real peer can still signal Down
  after its own detection timeout. See
  [BFD configuration](docs/reference/configuration.md).
- Bound Birdwatcher route requests to four concurrent workers and a ten-second
  HTTP deadline. Empty and oversized peer views now avoid the global primary
  route scan; other adapter scans refuse incomplete results above the new
  `--max-scan-routes` matching/returned-row limit (10,000 rows by default).
  This bounds adapter transfer and retention, not native RIB query CPU work.
  Operators serving larger nonempty views may need to raise this limit.
- Prepare FIB status rows and their unfiltered order before publication, and
  build each filter's order on first use within that publication, so paged
  `ListFibRoutes` requests copy only their returned rows instead of converting
  and sorting the complete FIB on every page. Retired publications are released
  by the blocking publisher rather than by an API reader.
- A candidate config sent over the API could make the daemon read any file
  it can read, even from an observer (`sensitive_read`) principal through
  `DiffRuntimeConfig`, `PlanConfigTransaction` or
  `StreamPlanConfigTransaction` (`rbgp config diff` and `rbgp config plan`).
  The candidate named the file as an `.rpol` file, policy root, dataset, or
  gRPC TLS or token file. Three effects followed: a compile error echoed the
  first lines of that file, a device such as `/dev/zero` was read without a
  size limit, and a FIFO blocked the peer-manager actor until a writer
  appeared. Below `operator_only`, `.rpol`, root and dataset paths must now
  resolve under the running config's policy directories: its
  `[policy] rpol_roots` and the directories of its `.rpol` and dataset
  files. gRPC credential paths must be ones the running config already
  uses. The running config file and its credential files are never sources,
  not even through an `.rpol` import, and stay protected after a config
  transaction or an EVPN apply installs a candidate. A candidate cannot
  raise `rpol_max_graph_bytes` above the running value, and every refusal is
  the same message, so it reveals nothing about what a path names.
  `ApplyEvpnRuntime` candidates are held to the same limits, taken from the
  on-disk config, and at most four load at once. Operator
  callers can still stage candidate sources elsewhere, as `rs-config-render`
  does. For every API caller, errors for those files give the path, line
  and column and the compiler stage, without file text. Every `.rpol`,
  dataset and gRPC credential read during a config load, including on-disk
  loads, now refuses anything but a regular file without waiting on it and
  stops at a size bound. Diff and plan load the candidate on the blocking
  pool, so the peer-manager actor keeps serving other requests while it
  loads.
- Pin external workflow actions to full commit SHAs and container base images
  to digests, with checks that reject mutable references. Dependabot tracks
  action pins and Dockerfile base-image digests.
- CLI unicast, BGP-LS and topology listings stop with an error when a
  daemon repeats a continuation token, including multi-page cycles.
  The repeated page is rejected before its rows are consumed.
- `rbgp doctor`'s `daemon.config_freshness` check now compares the config
  file's mtime with the daemon's last config-file marker at full filesystem
  timestamp resolution. The daemon records the marker as seconds and
  nanoseconds; before this, both sides were whole seconds, so an edit saved
  in the same second as the daemon's own read or write was reported as
  current. Any difference from the marker now warns, including a file
  replaced with an older timestamp. A whole-second marker from an older
  daemon keeps the previous comparison. Two saves within one filesystem
  timestamp tick still cannot be told apart.
- Bound the work and log volume of an UPDATE that repeats a path attribute.
  RFC 7606 §3 (g) dispositions are unchanged: a duplicate `MP_REACH_NLRI` or
  `MP_UNREACH_NLRI` still resets the session, and other duplicates are still
  discarded after the first occurrence. Previously each repeated occurrence
  produced its own decode record and WARN line, so a single UPDATE could emit
  thousands of log lines while the session stayed up. Repeats of one type now
  share one record per cause. The malformed-attribute WARN is now one summary
  line per UPDATE, logged with the action finally applied and the decoder
  cause behind it, and is
  emitted at power-of-two counts per TCP connection; every cause is still
  logged at DEBUG. `bgp_update_malformed_total` still counts
  every malformed UPDATE.
- EVPN duplicate-MAC detection now counts only MAC moves detected by local
  learning (RFC 7432 §15.1). Remote Type 2 announcements and withdrawals
  also counted. A BGP peer that repeatedly advertised a MAC learned on
  this VTEP could reach the threshold with no local activity. With
  `action = "suppress_local"`, that withdrew the local Type 2 and filtered
  remote FDB programming for the MAC for `recovery_seconds`. A local learn
  against a remote advertisement still counts, so a genuine duplicate MAC
  is still detected. See
  [`evpn_duplicate_mac_moves_total`](docs/reference/operations.md).
- `rbgp diff snapshot from-bmp` no longer copies an UPDATE's path attributes
  once per NLRI. The routes of one UPDATE now share one attribute set, the
  capture is read one BMP message at a time, and the snapshot is streamed
  to stdout after validation. Previously a 64 KiB capture could grow past
  600 MiB of memory and abort under a memory limit instead of exiting 2. The
  snapshot is measured before the first byte is written: past the new 4 GiB
  output limit the conversion exits 2 with nothing on stdout. Input that
  continues past the 1 GiB input limit, as a pipe or a growing file can, is
  refused rather than converted from its first 1 GiB. Output bytes are
  unchanged. See
  [`from-bmp` bounds](docs/how-to/ribdiff.md#rbgp-diff-snapshot-from-bmp--rfc-8671-post-policy-bmp-captures).
- `rbgp diff snapshot from-mrt` now reads the dump once, one record at a
  time, into a private temporary file that is copied to stdout only after the
  whole dump converted, instead of loading the whole file and every decoded
  route. Memory stays near one record; previously a
  21 MB dump could request a single 768 MiB allocation and abort instead of
  exiting 2. A record longer than 16 MiB, or a snapshot longer than 4 GiB,
  refuses the dump with exit 2 and nothing on stdout. Output bytes are
  unchanged. See
  [the MRT view contract](docs/how-to/ribdiff.md#rbgp-diff-snapshot-from-mrt-and-the---view-contract).
- FSM Error NOTIFICATIONs for unexpected messages identify OpenSent,
  OpenConfirm or Established with RFC 6608 subcodes 1, 2 or 3 and carry
  the unexpected message type. Malformed UPDATEs before Established
  now receive the same FSM Error; malformed headers and OPENs keep
  their existing error codes. Session teardown and route cleanup are
  unchanged.
- Native gRPC mTLS listeners accept an optional `tls_client_crl_file`: PEM
  certificate revocation lists checked against every client certificate
  chain at the TLS handshake. A revoked operator certificate was previously
  accepted until it expired. The CRL reloads with the other credentials on
  SIGHUP. Once configured it fails closed: a missing, empty, or unparsable
  file fails startup, `--check`, and the credential reload, and a CRL past
  its `nextUpdate` refuses every client until a fresh one is reloaded. A
  listener with a CRL offers no TLS session resumption, so a client cannot
  reuse a session from before an expiry or revocation.
  Listeners without the field are unchanged. See
  [client certificate revocation](docs/reference/configuration.md#grpc-client-certificate-revocation).
- gRPC credential files are now checked before they are read, at config
  load, startup, every SIGHUP credential reload, `--check`, and in
  `rbgp doctor`. A `token_file`, `tls_cert_file`, `tls_key_file`, or
  `tls_client_ca_file` whose target is not a regular file is refused, as is
  a world-writable token or private key; previously a FIFO at one of these
  paths could stall startup. A token or private key readable by every local
  user, owned by someone other than the daemon user or root, or open to a
  group other than the daemon's is still accepted, with one warning per load
  or reload that names the file, its mode and owner, and the remedy. The
  warning counts toward `--check --strict`, and doctor reports it as
  `credentials.<listener>.<field>`. Mode `0600`, or `0640 root:<daemon group>`,
  passes silently. See
  [credential file permissions](docs/reference/configuration.md#grpc-credential-file-permissions).
- `bgp_inbound_connections_dropped_total` HELP text names all six
  canonical drop reasons, including `rib_cleanup_pending` and
  `bfd_unavailable`. Metric names and label values are unchanged.
- Bound repeated inbound warnings for non-negotiated MP_REACH families,
  scoped link-local IPv4 body NLRI, strict-peer next-hop rejection (per
  reason), and policy OTC rejection. Each class logs independently at its
  first and power-of-two occurrences per connection; metrics and route
  handling remain unchanged.
- Bound the per-UPDATE warnings that RFC 7606 error handling logs for a
  malformed UPDATE. The treat-as-withdraw, `UPDATE validation error`, ASPA
  first-AS, and malformed-OTC warnings now share the malformed-attribute
  summary's gate: they are logged for the 1st, 2nd, 4th, 8th, … such UPDATE
  per TCP connection, and a new connection re-arms the gate.
  Attribute-discard UPDATEs and treat-as-withdraw UPDATEs count
  separately, so a stream of discards does not delay the warnings for a
  withdrawal. Previously a peer repeating one malformed UPDATE produced at
  least one WARN line per UPDATE while the session stayed up. Each of these
  warnings now carries the `malformed_updates` count. An UPDATE that resets
  the session still logs its cause. `bgp_update_malformed_total` and
  `bgp_update_malformed_causes_total` still count every malformed UPDATE,
  and `bgp_otc_routes_blocked_total` every rejected announcement.
- MRT `file_prefix` must be a nonempty filename component without path
  separators, NUL, `.` or `..`. Configuration validation and the dump
  writer reject invalid prefixes before creating the output directory,
  preventing a prefix from publishing a dump outside `output_dir`.
- An UPDATE received before the session is Established is no longer imported.
  A peer that completed TCP and sent an UPDATE before its KEEPALIVE, in
  OpenSent or OpenConfirm, had its routes imported under the configured
  neighbor before the OPEN was validated (peer ASN, role, hold time and
  capabilities). With no negotiated peer ASN the route was evaluated as
  internal, so an import policy that denies by remote ASN or external route
  type did not apply. The session then closed with an FSM Error NOTIFICATION
  but no peer-down, so the routes stayed selected and exported until the
  neighbor later completed a session and went down. A pre-Established
  End-of-RIB reached the RIB the same way, and a pre-Established UPDATE was
  mirrored to BMP collectors as Route Monitoring for a peer that never sent
  Peer Up. UPDATE, End-of-RIB and ROUTE-REFRESH received before Established
  now reach neither BMP nor the RIB: the session answers them with
  NOTIFICATION FSM Error (code 5) carrying the RFC 6608 subcode for its state
  (1 in OpenSent, 2 in OpenConfirm) and the message type, and closes.
- Update the protobuf build tooling's `pulldown-cmark` dependency to 0.13.6
  for RUSTSEC-2026-0433.
- Name the exact occupied `.unconfirmed-<id>` backup suffix when boot recovery
  refuses a collision, while keeping recorded configuration and state paths
  redacted.
- The RIB now discards End-of-RIB, Beginning- and End-of-RIB-Refresh and
  refresh-window timeouts from a session that has no registration for the
  peer. A peer whose routes were retained under Graceful Restart could
  otherwise reconnect and send an End-of-RIB before its KEEPALIVE. That
  marker completed the stale-route sweep, and the retained routes were
  removed before the restarted session re-advertised them. The transport no
  longer forwards such a marker before Established; this closes the same
  path in the RIB. The discards are counted in
  `bgp_rib_stale_session_message_ignored_total{kind="eor"|"refresh"}`.
- Bound the RPKI data an RTR cache can make the daemon hold. Previously the
  per-transaction record budget reset with every serial update, so a cache could
  keep growing its VRP set through successive updates until memory ran out.
  Records (VRPs plus ASPA provider ASNs) are now counted as each transfer is
  received, against a per-cache limit (`max_records_per_cache`, default
  4000000) and a limit across all caches (`max_records_total`, default
  10000000). A transfer that would exceed either limit is refused before it is
  stored or published. The cache keeps its last accepted data and reconnects to
  request a full table; data that never fits is discarded when it expires. See
  [record limits](docs/reference/configuration.md#record-limits).
- Bound the merged RPKI validation tables waiting for route selection. Every
  change to the VRP or ASPA data builds a new merged table, a complete copy of
  all caches' data that `max_records_total` does not count. Previously, while
  route selection was busy, each new table waited in its queue, so a cache
  sending distinct full tables in quick succession could make the daemon keep
  many complete copies in memory at once. Now one table of each kind is queued
  for route selection at a time, and tables that arrive meanwhile are combined
  into one waiting behind it: the newest table, with every change since the
  queued one, so no change is skipped. That path holds at most five tables of
  each kind at once, each no larger than `max_records_total`. A list of
  changed entries larger than its table becomes a full revalidation. See
  [record limits](docs/reference/configuration.md#record-limits).
- A `TestPolicy` or `ComparePolicy` candidate with many compile errors took
  time quadratic in its size to render. Each diagnostic re-indexed every
  source, and the work ran inline on a gRPC worker. One request near the
  4 MiB cap could hold a runtime worker for hours, so health, RIB and
  neighbor RPCs timed out. Rendering now indexes the sources once and shows
  at most 50 diagnostics and 256 KiB of text, then a count of what it left
  out. The same limits apply to `rbgp policy check` output and to config
  load errors. Typechecking was quadratic too: every unknown name ran a
  did-you-mean search against every candidate. It now keeps at most 256
  diagnostics and searches only for those, and only for names up to 64
  characters against at most 1024 candidates. A 4 MiB source dense with
  unknown references compiles in well under a second in a release build.
  These RPCs now compile and render on the blocking pool under
  a 30-second deadline. Each policy service runs at most two such compiles
  at once and answers further requests with `RESOURCE_EXHAUSTED`.
- Neighbor, policy, peer-group, and FIB-table mutations no longer reopen
  unchanged gRPC credential files on the peer-manager actor. Startup, checks,
  reloads, and full configuration candidates retain credential validation.
- Keep config history, persistence markers, FIB ownership state, pending
  commit-confirm files, and panic reports under the runtime directory opened
  at startup when an ancestor symlink changes. Confirmed apply refuses an
  unsafe pending directory or a recovery pathname that no longer names that
  directory. Staged configuration writes still refuse replaced config paths.
- `runtime_state_dir` validation now fails closed. The daemon refuses to
  start unless the directory is a real directory (not a symlink) owned by the
  daemon user and not group- or world-writable, reached through directories
  that only root or the daemon user can rewrite; previously it logged a warning
  and continued, and some state files were still written through the
  unvalidated path. The config last-persist marker, the general FIB
  ownership receipt and its `.stale` evidence copy, and panic reports are now
  published by renaming a fresh owner-only file into place, so a symlink at
  one of those paths is replaced instead of followed. `fib-owned.json`, which
  decides which kernel routes the daemon may replace or delete, is loaded only
  when it is a regular file owned by the daemon user and not group- or
  world-writable; anything else is ignored with a warning and the daemon owns
  no routes from it. See
  [`runtime_state_dir`](docs/reference/configuration.md#global).
- Avoid retaining shared outbound UPDATE buffers solely because a completed
  announcement batch is waiting to send End-of-RIB or release its route inventory.
- Keep outbound writer admission within its byte budget even when a route
  requires a large UPDATE. Paused peers retain their delivery cursor and resume
  in order when space becomes available, including shared update-group frames.

### Added

- `[[dynamic_neighbors]]` ranges take a `bfd = { profile = "..." }` block:
  every session accepted through the range runs single-hop, non-strict BFD
  (RFC 5880/5881) to its source address, for IPv4 and IPv6 global sessions.
  The session registers its BFD session when it is accepted and removes it
  when the session ends, and a genuine BFD Down tears the session down with
  Cease/10 as it does for a static neighbor. A SIGHUP that adds, edits or
  removes a range's `bfd` applies to the running sessions through the reload
  generation without resetting BGP, and a range that runs BFD is added or
  removed in one SIGHUP. A connection whose BFD session cannot be registered is
  counted as `bgp_inbound_connections_dropped_total{reason="bfd_unavailable"}`.
  Strict and multihop range BFD are rejected, a range still never
  inherits `bfd` from its peer group, and runtime range CRUD and config
  transactions cannot change it. The setting is outside the v1 inventory.
  See [Dynamic-range BFD](docs/reference/configuration.md#dynamic-range-bfd).
- `rbgp doctor` lists the idle dynamic neighbors that keep a
  `dynamic_neighbor_limit` slot for graceful restart retention, as the
  `dynamic_neighbors.retained` check: each neighbor's address, range, reason
  (`its_routes`, `our_routes` or `both`) and deadlines. It is informational,
  and yellow while the limit is full, no retained neighbor can give way, and
  inbound dynamic connections have been refused at it. The daemon publishes
  the same facts as the new
  `bgp_dynamic_neighbor_retained_until_timestamp_seconds{peer,range,retention}`
  gauge. See
  [Support bundles with `rbgp doctor`](docs/reference/operations.md#support-bundles-and-triage-checks-rbgp-doctor).
- `.rpol` asn-sets, ASN dataset files and test-block dataset overrides
  accept inclusive ranges (`64496..64511`) and `PRIVATE_AS`, the RFC 6996
  private-use ASNs (64512–65534 and 4200000000–4294967294). Exact members
  stay one hash probe; ranges add a binary search. A set that holds a range
  cannot be iterated with `for` and is a compile error there; probe it with
  `in`. See [ASN ranges](docs/reference/rpol-language.md#asn-ranges).
  rs-config-render now emits the invalid-ASN hygiene check as a loop over
  `route.as-path` probing the range set `rs-invalid-asns`, in place of an
  AS-path regex. It rejects the same ASNs in paths up to `max_as_path_len`;
  a longer path is rejected by `reject-long-as-path` alone, which is now its
  recorded reject cause even when it also holds an invalid ASN. Existing
  sources and dataset files are unchanged.
- `.rpol` policies can call other policies: `apply NAME` or
  `apply NAME(args)` as a statement runs the called policy's terms in
  place, the IOS-XR RPL policy-library idiom. Its `reject` denies the
  route; its `accept`, or falling off its end, returns to the caller,
  unless it declares `default-action reject`. Its writes stage into the
  caller while every condition reads the route as received. Calls work
  in term, `if` and `for` bodies, may nest, and share the `apply` cycle,
  depth and size limits. Inlined terms appear in explain, test hits and
  `rbgp policy stats` as `<term>.<n>/<call>:<called-term>`. `apply(NAME)`
  stays the predicate, and a policy that holds an `apply` statement cannot
  be one. A `let` that shadows a parameter can no longer be passed as an
  argument to either form; it used to pass the parameter's value. See
  [`apply` as a statement](docs/reference/rpol-language.md#apply-as-a-statement--calling-a-policy).
- `.rpol` community sets and community datasets accept patterns: a field
  may be `*`, an inclusive range `a..b`, or `PRIVATE_AS` (RFC 6996), as in
  `65000:*`, `*:666`, `65000:100..199`, `PRIVATE_AS:*`, `65000:1..9:*` and
  `RT:65000:*`, for standard, large and extended communities. Patterns
  match through `in`, including `<binding> in <set>`, and are rejected as
  `add`/`remove`/`has` values. Exact-only sets evaluate as before; a set
  whose patterns could cost more than 64 comparisons per route community
  is a load error. See
  [Community patterns](docs/reference/rpol-language.md#community-patterns).
- `.rpol` adds `else if` chains and nested `if` statements, which were
  previously excluded. `if a { ... } else if b { ... } else { ... }` runs
  exactly one branch, and a branch that only modifies continues with the
  rest of the policy. That is the IOS-XR RPL `elseif` behavior a term per
  branch could not express without hand-written negations. An `if` body
  may hold nested `if` statements up to four levels deep, like loops; an
  `else if` chain of any length counts as one level. Branches lower to the
  existing first-match terms, each guarded by its path condition, so
  explain names (`term.n`), hit counters and coverage are unchanged in
  kind. Existing files parse, format and compile exactly as before. See
  [Policies, terms, and evaluation order](docs/reference/rpol-language.md#policies-terms-and-evaluation-order).
- `.rpol` `exists <field>` tests whether a route carries an optional value:
  `route.origin-as`, `peer.asn`, `route.med`, `route.local-pref` or
  `route.next-hop`. Use `if !exists route.origin-as { reject }` to reject a
  route whose value cannot be told; `exists route.med` and
  `exists route.local-pref` are the only way to tell an absent attribute from
  its default. `exists` is contextual, so a binding or parameter named
  `exists` keeps working.
- `.rpol` `remove <kind> in D` and `remove <kind> not in D` accept a
  community dataset as well as a community-set, directly or through a
  `community-set` parameter. The scan reads the snapshot pinned at walk
  start and filters it by kind at runtime, so it follows the current
  contents literally: an empty snapshot, or one with no member of the
  action's kind, makes `not in` remove every value of the kind, apart from
  the well-known standard communities and, for `ext-community not in`, the
  extended communities that are not route targets or route origins.
  Dataset refresh validation is the guard, as a missing, unreadable or
  malformed file keeps the prior snapshot. A content swap reaches installed
  chains without recompiling them and refreshes the peers whose chains
  remove by the dataset. See
  [Removing by set membership](docs/reference/rpol-language.md#removing-by-set-membership).
- `.rpol` `remove <kind> in SET` and `remove <kind> not in SET` remove every
  arrived standard, large or extended community that is, or is not, a member
  of a community-set, patterns included: the RPL `delete community in` /
  `not in` forms. A well-known standard community is removed only by `in` and
  only when the set names it as an exact member, so an allow-list scrub keeps
  `NO_EXPORT`; likewise `remove ext-community not in` acts on route targets
  and route origins only, keeping encapsulation, color, EVPN and other
  extended communities. See
  [Removing by set membership](docs/reference/rpol-language.md#removing-by-set-membership).
- `.rpol` policy parameters now have types beyond `u32`: `prefix-set`,
  `community-set` and `asn-set` (a set or dataset name), `community` (a
  standard community) and `ip` (an address), as in
  `policy customer-in(lp: u32, pfx: prefix-set, tag: community, nh: ip)`.
  A `prepend` count may also be a `u32` parameter. Arguments are checked
  against the parameter types wherever a policy is instantiated:
  `apply(p(...))`, a test `expect`, and a configured chain reference such
  as
  `import_policy_chain = ["customer-in(200, cust-65001, 65000:100, 192.0.2.1)"]`.
  That includes the set's existence and kind, and the range of a parameterized
  `prepend` count or `set next-hop` address. Policies still compile to
  constants and interned sets, so there is no per-route cost. See
  [Parameters](docs/reference/rpol-language.md#parameters).
  `rbgp policy test --policy` and the policy dry-run RPCs accept the same
  call forms.
- The `l3vpn_ipv4_flowspec` family (IPv4 VPN FlowSpec, AFI 1 / SAFI 134,
  RFC 8955 §8) can be listed in `families` and `required_families`. It is
  advertised in OPEN only when configured and never with Add-Path. Under
  [ADR-0146](docs/adr/0146-vpn-flowspec.md), received VPN FlowSpec rules are
  decoded, then
  discarded before the Adj-RIB-In and counted in
  `bgp_vpn_flowspec_nlri_discarded_total{peer}` once the UPDATE passes
  validation. They are never stored, reflected or validated, and the daemon
  never sends a ROUTE-REFRESH for the family, so an inbound soft reset of it
  succeeds without the Route Refresh capability.
- The `vpnv4-flowspec` policy family matches local IPv4 VPN FlowSpec rules
  separately from global `ipv4-flowspec` and `ipv6-flowspec` rules. Existing
  extended-community actions can add and strip route targets, and
  `NO_ADVERTISE` is honored before and after export policy evaluation.
  The new family remains outside the v1 inventory under
  [ADR-0146](docs/adr/0146-vpn-flowspec.md).
- `bgp_rib_prefixes{peer="0.0.0.0",family="l3vpn_ipv4_flowspec"}` reports
  locally injected VPN FlowSpec rules separately from global rules, including
  deletion and lease expiry. `bgp_rib_loc_prefixes` retains its separate VPN
  family count. Received VPN FlowSpec remains decoded and discarded.
- Opt-in `l3vpn_ipv6_flowspec` negotiation, `vpnv6-flowspec` policy matching
  and per-family telemetry. Received VPN FlowSpec is decoded and discarded.
  `rbgp doctor` excludes both VPN families from inbound prefix-bound warnings.
  This adds no VRF import, reflection or forwarding guarantee. See the
  [controller API](docs/reference/api.md#vpn-flowspec-controller-api).
- IPv4 and IPv6 VPN FlowSpec controller origination with explicit Route
  Distinguisher identity and Route Target attributes. Plain, leased and
  guarded mutations, list views, lease pagination and export dispositions
  preserve the scope; unspecified listings still select global FlowSpec only.
  `rbgp flowspec` accepts VPN families, `--rd` and typed `--route-target` values.
  It rejects VPN scope on non-VPN mutations before sending an RPC, preventing
  older daemons from silently treating those requests as global rules.
  The new API fields and families remain outside the v1 inventory.
- `rustbgpd-wire` 0.28.0 adds `Safi::FlowSpecVpn`, the `VpnFlowSpecRule`
  NLRI type with `decode_vpn_flowspec_nlri` and
  `try_encode_vpn_flowspec_nlri`, and the `vpn_flowspec_announced` and
  `vpn_flowspec_withdrawn` fields on `MpReachNlri` and `MpUnreachNlri`, a
  breaking change for code that builds those structs. `rustbgpd-fsm` 0.15.0
  and `rustbgpd-rpki` 0.10.0 move to the new wire line.

### Changed

- Write the BLACKHOLE ownership receipt once per reconcile pass instead of once
  per installed or removed prefix. Each write re-encoded the whole receipt and
  ran two fsyncs on the actor, so a burst of host routes cost quadratic bytes and
  delayed withdrawals and the shutdown drain. A pass now writes the receipt at
  most once ahead of its installs, once after each batch of deletions, and once
  to drop candidates that were not installed; a crash at any point still leaves
  every daemon route receipted for adoption on restart. See
  [the BLACKHOLE discard reference](docs/reference/configuration.md).
- EVPN routes whose attributes an export policy modifies now share one stored
  attribute set across receivers and routes with equal policy outcomes,
  instead of keeping a separate copy per receiver and route. With many
  receivers on a community-tagging export policy, Adj-RIB-Out memory drops
  accordingly; other address families are unchanged.
- `rbgp gshut` and `SetGracefulShutdown` now return once the live sessions
  have accepted the toggle, instead of after every acknowledging peer's
  outbound routes were re-advertised. The re-advertisement follows in the
  background, one peer at a time, so the peers' own route updates, including
  withdrawals, are no longer held behind every replay; a slow or failed
  refresh is logged (`graceful-shutdown outbound refreshes complete` with
  its counts, and a warning per failed peer) instead of failing the command.
- An OPEN whose Add-Path, Multiprotocol, Graceful Restart, Long-Lived
  Graceful Restart, Extended Next Hop or Paths-Limit capability value is not
  a whole number of its tuples (for example an Add-Path length of 3), or
  whose Four-Octet AS capability is not 4 octets, is now refused with OPEN
  Message Error / Unspecific (2/0), as RFC 4271 §6.2 prescribes. Before, the
  capability was ignored, so an Add-Path peer could send path IDs that were
  read as prefixes, and a Four-Octet AS peer's `AS_PATH` was parsed as
  two-octet. See
  [RFC notes](docs/reference/rfc-notes.md).
- The Linux dataplanes now resolve the netlink stack as one coherent family:
  `rtnetlink 0.24`, `netlink-packet-route 0.34`, transitive
  `netlink-proto 0.14`, with `netlink-packet-core 0.9` and `netlink-sys 0.9`
  unchanged. The upstream parser now accepts an `RTA_MULTIPATH` attribute
  with no next hops and zero-pads a short `IFLA_STATS` payload instead of
  failing the whole message. No rustbgpd code or raw-netlink escape hatch
  changed.
- Reduce outbound distribution work by counting EVPN replacements without a
  second advertised-route lookup and keeping shared withdrawal and encoding
  handles on each update group's staged output. Outbound memory limits and
  attribute reclamation thresholds are unchanged.
- `.rpol` rejects well-known community names in every binding form: policy
  and function parameters, `let` bindings (including function bodies), and
  `for` variables. Sets and datasets use the same reservation. RFC-assigned
  future aliases `NOPEER`, `ACCEPT_OWN`, `LLGR_STALE`, `NO_LLGR` and
  `STANDBY_PE` are reserved without adding literal support. See
  [Reserved names](docs/reference/rpol-language.md#parameters).
- Retire the unreachable `.rpol` evaluation-error kinds `overflow`,
  `underflow` and `clamp-inverted` from the Rust `EvalErrorKind` enum,
  in-language `expect` vocabulary and `bgp_policy_eval_errors_total{kind}`
  vocabulary. The metric-consumer check now requires each remaining kind
  to have a runtime emitter; compile-time diagnostics and synthetic test
  values do not count.
- **Breaking:** an `.rpol` community-set probe reads only the kind of its
  field. `route.communities in S` matches standard communities against the
  set's standard members, and `route.large-communities` /
  `route.ext-communities` likewise; before, `route.large-communities in tags`
  with `tags { 65000:1 }` matched a route carrying the standard community
  65000:1. A named set member of another kind is now a compile error for that
  probe, and for `remove <kind> in S` / `not in S`. Sets that mix kinds, such
  as the standard and large twins of a route-server action community, use
  the new kind-agnostic forms `route.any-community in S` and
  `remove any-community in S`. Datasets and set parameters filter by kind at
  runtime. Each probe still makes one pass over the route's communities of
  its kind. Policy explain output renders a kind-agnostic probe of a set that
  mixes kinds, including a TOML community list that mixes kinds, as
  `route.any-community in S` instead of `route.communities in S`, and a
  community compared or bound in a value position as `65000:1` instead of
  its integer value.
- **Breaking:** `.rpol` values carry a type. `route.origin-as`, `peer.asn`
  and loop variables over `route.as-path` or an asn-set are ASNs: they
  compare with `==`, `!=`, `>=` and `<=` against an integer literal or u32
  parameter, so `route.origin-as >= 64512 && route.origin-as <= 65534` checks
  a private range, compare with another ASN by `==`/`!=`, probe asn-sets and
  can be set as a whole value, but take no arithmetic. A standard community
  literal such as `65000:1`, a `community` parameter and a loop variable over
  `route.communities` are communities: they compare with another community
  by `==`/`!=`, probe community-sets whose members are standard and are added
  or removed, but take no arithmetic, probe no asn-set and never equal an
  ASN or an integer. A `let` takes its initializer's type. Before,
  `for a in route.as-path { if a in tags ... }` matched ASN 64500 against the
  community 0:64500, and so did `if a == 0:64500`.
- **Breaking:** `.rpol` community actions apply in statement order, within a
  term, across terms and across chain members, and the later operation on a
  value wins: `add community X; remove community X` now leaves X absent, where
  both orders used to keep it. `remove community *`, the other strip-all forms,
  `remove large-community <asn>:*:*` and `remove <kind> in / not in` now also
  cancel matching additions that earlier statements or chain members staged,
  where they used to read only the arrived route; `remove community *` still
  keeps well-known communities, even ones the policy just added. Conditions
  still read the route as received. See
  [Actions](docs/reference/rpol-language.md#actions).
- `.rpol` conditions never fail. A comparison or probe whose operand is
  missing or cannot be computed is false, so `&&`, `||` and `!` combine plain
  true and false values and an operand's evaluation order never changes a
  verdict. Before, `if route.as-path matches "^65000" && route.origin-as + 0
  == 1 { reject }` denied an `AS_SET`-only route with `absent-operand` even
  though the regex was false (arithmetic on an ASN is now a compile error), and `route.origin-as == (64500)` denied where
  `route.origin-as == 64500` did not match. A `let` that cannot be computed
  now binds that state: conditions on it are false, and only an action that
  needs the value denies the route. Computed `set` values, computed prepend
  operands and community bindings still fail closed. The
  `optional-field-negation` lint now also flags a negated binding, binding
  probe or computed comparison over `route.origin-as` or `peer.asn`, which
  matches a route without the value. See
  [Conditions never fail](docs/reference/rpol-language.md#conditions-never-fail).
- Compile large valid `.rpol` sources using indexed dataset, policy, function
  and community-member lookups, preserving name resolution and diagnostics.
- **Breaking:** `.rpol` sets of every kind share one namespace, as datasets
  already did. A prefix-set, community-set and asn-set can no longer share a
  name; the collision is a compile error naming both definitions. Before,
  `x in shared` with an asn-set and a community-set both named `shared`
  probed the asn-set, so `for c in route.communities { if c in shared { reject } }`
  let a route carrying the community pass and rejected one carrying its
  digits as an ASN.
- **Breaking:** `.rpol` prepends accumulate in statement order, across terms
  and chain members, each later prepend to the left of the earlier ones, as
  IOS-XR RPL `prepend as-path` does: `prepend as 131077 3` then
  `prepend as 43646981 2` places `666.5 666.5 2.5 2.5 2.5` in front of the
  path. A later prepend used to replace an earlier one. A computed operand
  reads the path as it stands when its prepend runs, so
  `prepend as 65000 2; prepend as path-first 1` places `65000 65000 65000`.
  TOML `set_as_path_prepend` statements in different chain members
  accumulate the same way. One evaluation prepends at most 255 ASNs: the
  compiler adds up the prepends along every path to an `accept`, counting
  `if` branches that fall through together and a prepend inside a loop once
  per iteration, and
  rejects a policy, or a chain when it is attached, that could exceed that,
  so a prepend inside a loop over a route attribute is a compile error; a
  chain composed without the check fails the route closed with the new
  `prepend-limit-exceeded` evaluation error. The in-language test assertion
  `with prepend "666.5 666.5 2.5 2.5 2.5"` pins the whole prepended
  sequence, leftmost first, in asplain or asdot, and `with prepend as ASN
  COUNT` now also pins the whole sequence. See
  [Actions](docs/reference/rpol-language.md#actions).
- **Breaking:** `ExplainModifications.as_path_prepend` (field 12, repeated)
  carries the prepended ASNs, leftmost first, in `ExplainImportPolicy`,
  `ExplainAdvertisedRoute` and `TestPolicy` responses. It replaces
  `as_path_prepend_asn` and `as_path_prepend_count`, whose field numbers and
  names are reserved. The `rbgp` JSON output's `as_path_prepend` is the same
  array, replacing the two keys, and the text output prints the sequence.
- `.rpol` arithmetic saturates. `+`, `-` and `*` stop at 0 and 4294967295 in
  every value position instead of failing, so `set med route.med - 10` on a
  route with MED 4 sets 0, as in IOS-XR RPL, Junos and FRR, rather than
  denying the route. `clamp(x, lo, hi)` is `min(max(x, lo), hi)` and never
  fails. The divisor of `/` or `%` must be a non-zero constant or
  `max(e, k)` with a constant `k >= 1`, so division never fails at runtime.
  A literal-only expression that leaves u32 (`4294967295 + 1`) is still a
  compile error; an expression with a parameter folds with saturation, so an
  argument value never decides whether a policy loads. See
  [Saturating u32 value expressions](docs/reference/rpol-language.md#saturating-u32-value-expressions).
- **Breaking:** `.rpol` explain traces, `rbgp policy test` term hits and
  `rbgp policy stats` rows name each lowered term after the source statement
  it executes. One row of the term's final statement keeps the bare term
  name: the last row holding its own `accept` or `reject`, else its last
  row. Every other row is `<term>.<statement>`, with `.<k>` only when that
  one statement lowers to several terms. Names used to number every lowered
  term of a source term in order, so a compiler change to how one statement
  lowered renamed the rows of every later statement; now a lowering change
  that keeps the source term and its final statement never renames the
  bare row. A term name cannot contain `.`, so no source term can take a
  generated name. The decision corpus now pins every row's name, position
  and action. See
  [Term-name rulings](docs/reference/rpol-language.md#term-name-rulings).
- Keep grouped unicast withdrawals shared through outbound commit, copying them
  only when a receiver's export gates change the payload.
- Represent empty shared withdrawal payloads without retaining an allocation.
- Reduce unicast fanout work by skipping unrelated EVPN bookkeeping and
  local-source metadata writes when no old or new local provenance exists.
- The RIB now keys FlowSpec rules by family and Route Distinguisher, so an
  IPv4 VPN FlowSpec rule (`l3vpn_ipv4_flowspec`, SAFI 134) and a global rule
  with the same components are distinct, and each RD is its own rule. VPN
  rules are distributed only to peers that negotiated the family, as SAFI 134
  with their RD, and are never mixed into a SAFI 133 UPDATE, checked by RFC
  9117 validation or gated by RT-Constrain. A neighbor configured with
  `l3vpn_ipv4_flowspec` now lists it in its Graceful Restart and LLGR
  capabilities when those are enabled, as for `ipv4_flowspec`, so a planned
  restart's selection deferral now also waits for such peers'
  `l3vpn_ipv4_flowspec` End-of-RIB, within the deferral timeout.
  Collision failback does not wait for a refresh that the family's handling
  or the peer's negotiated capabilities prevent the daemon from requesting.
  `bgp_rib_loc_prefixes` and `bgp_rib_adj_out_prefixes` report the family
  apart from `ipv4_flowspec`. See
  [ADR-0146](docs/adr/0146-vpn-flowspec.md).

### Fixed

- A session ended by a transport-safety abort or by the expiry of its
  shutdown deadline now hands its unsent outbound routes to the same paced
  release as an ordinary teardown, instead of freeing the whole inventory in
  one turn of the worker thread.
- The per-prefix Add-Path receive cap now also covers VPNv4/VPNv6 (SAFI 128,
  per RD + prefix) and IPv4/IPv6 labeled unicast (SAFI 4), the other families
  `add_path.receive` advertises. Before, a peer could send any number of path
  IDs for one VPN or labeled NLRI: 32,000 IDs cost the RIB about 4.7 s of CPU,
  and the per-family `max_prefixes_*` bounds could not stop it because the
  paths collapse to one prefix. Past the cap the excess is withheld and
  counted in `bgp_add_path_receive_limit_attempts_total`, with the family
  label naming the VPN or labeled family. See
  [Add-Path configuration](docs/reference/configuration.md).
- IPv4/IPv6-unicast Add-Path receive now caps each prefix at 1024 retained
  path IDs when `add_path.receive_max` is unset or zero. Before, such a peer
  could announce any number of path IDs for one prefix, and each insert and
  withdrawal in the RIB scanned that prefix's whole path list, so 100,000 IDs
  for one prefix cost about two seconds of RIB work. Past the default cap the
  excess is withheld as `max_prefix_action = "block"` does, independent of
  the configured action, and counted in
  `bgp_add_path_receive_limit_attempts_total` with `action="block"`. No
  Paths-Limit capability is advertised for the default. See
  [Add-Path configuration](docs/reference/configuration.md).
- Report AS 0 in an `AS_PATH` (RFC 7607) when an earlier `AS_PATH` copy in
  the same UPDATE was rejected for its attribute flags. The earlier copy
  suppressed the AS 0 cause although it never recorded one, so
  `bgp_update_malformed_causes_total` and the warning omitted it.
- An operator drain on an `esi = "auto-lacp"` Ethernet Segment now survives
  its bond losing and regaining the LACP partner, for example across a
  carrier flap. The segment leaves the runtime while the bond is not ready,
  but the `operator` drain reason stays on its last derived ESI, so the
  segment returns drained instead of re-originating at once. A different
  partner is still a new segment and starts undrained, and removing the
  segment from the config still drops the drain
  ([ADR-0085](docs/adr/0085-evpn-es-interface-binding.md)).
- An `esi = "auto-lacp"` Ethernet Segment whose bond regains the same LACP
  partner now waits `recovery_delay_seconds` before it originates again, as
  after a carrier return. Before, the link coordinator treated the returning
  segment as a new binding and released it at once, so it attracted traffic
  before the segment had re-converged. That included an operator undrain
  made just after the partner returned. A different partner is still a new
  segment and originates without the wait. See the
  [ADR-0085 amendment](docs/adr/0085-evpn-es-interface-binding.md).
- A received OPEN, UPDATE or NOTIFICATION shorter than its RFC 4271 §6.1
  minimum, or a KEEPALIVE that is not exactly 19 octets, now gets
  NOTIFICATION Message Header Error / Bad Message Length (1/2) carrying the
  erroneous length. Before, a short OPEN or NOTIFICATION got OPEN Message
  Error 2/0 with empty data, a short UPDATE got 3/1, and a bad KEEPALIVE
  length got 1/2 without the length.
- The BFD runtime no longer keeps one timer entry per received control
  packet. Each packet re-armed the detection timer and left the superseded
  deadline queued until it was due, so a peer or on-link sender flooding
  packets with a long advertised interval grew memory by one entry per packet
  for up to about 71.6 minutes. Superseded deadlines are now dropped once they
  could outnumber the live ones, which bounds the queue by the session count.
- The peer's advertised Desired Min TX can no longer stretch BFD detection
  past five minutes. Before, one packet advertising the largest interval and
  multiplier set the detection time to about 71.6 minutes, so a peer that then
  failed went undetected for that long. The window is now at most the larger
  of five minutes and our `min_rx_interval` times the peer's multiplier. See
  [BFD configuration](docs/reference/configuration.md).
- A foreign kernel route at another metric for the same prefix no longer
  strands a daemon-owned RFC 7999 BLACKHOLE discard route. The reconciler
  used to drop ownership of its row as soon as a foreign row appeared, so the
  discard outlived the withdrawal and every restart until it was deleted by
  hand. The row now stays owned, an adopted row beside a foreign route is
  still reaped, and withdrawal removes only the daemon's row. IPv6 removal now
  names the discard route's metric, because the kernel's IPv6 delete ignores
  the route type and could otherwise remove a co-resident daemon's
  `proto bgp` unicast route for the same prefix.
- A failed BLACKHOLE ownership receipt write no longer strands the kernel
  discard route. Previously one write error (for example a full disk) after a
  successful install disabled every later kernel mutation: the route stayed in
  the main table after withdrawal, shutdown and restart, and a re-announcement
  reported `foreign_route_exists`. The receipt is now written before a route is
  installed and after it is deleted, so it always names every daemon route, and
  a write failure no longer stops withdrawal or shutdown from removing owned
  routes. A receipt that is unreadable or changed outside the daemon still
  fail-stops as `ownership_state_unavailable`. See
  [the BLACKHOLE discard reference](docs/reference/configuration.md).
- BLACKHOLE discard-route installs and withdrawals no longer stop until
  restart when an adopted route from a previous daemon lifetime disappears,
  or is replaced by a foreign route, between a failed startup receipt write
  and its retry. The adoption is now dropped together with the prefix's
  ownership, so the later reap no longer finds a pending route that the
  receipt does not name.
- Record boot config history on the blocking pool after preparing its private
  directory, allowing gRPC to bind while history storage is slow. Persisted
  config mutations and SIGHUP remain serialized behind the recording attempt,
  including when its async waiter is canceled. History remains best-effort.
- Startup no longer fsyncs the config last-persist marker before it binds
  gRPC. The marker is a hint for `rbgp doctor`'s freshness check, but since
  the runtime-state hardening it was written durably, with three fsyncs on
  the boot path. On a slow disk that delayed the gRPC listener by seconds,
  long enough for activation tooling such as `rs-config-render activate` to
  give up. The marker is still replaced without following a symlink at its
  name or at its stage. A refused `runtime_state_dir` now also prints the
  directory and the reason on stderr before the daemon exits, not only in
  the structured log.
- A second commit-confirm boot revert lost its unconfirmed candidate. Every
  revert saved the candidate as `<config>.unconfirmed`. When that file was
  left over from an earlier revert, the save was skipped and the restore
  overwrote the new candidate, while the boot banner pointed at the old copy.
  Each revert now saves its candidate as `<config>.unconfirmed-<id>`, with
  16 hex digits derived from that transaction, and the banner names the
  suffix. A restart that interrupted the same revert still finds its own
  save. If a different file already holds the name, boot is refused and the
  candidate, the file and the pending authority are left untouched. The
  daemon never deletes these copies; remove them after recovery.
  **Upgrade note:** scripts that look for `<config>.unconfirmed` must match
  `<config>.unconfirmed-*` instead.
- One Add-Path tuple for an address family rustbgpd does not model (for
  example AFI 1 / SAFI 200) no longer discards the peer's whole Add-Path
  capability. Before, the session negotiated no Add-Path at all while the
  peer still sent path IDs for the families it had listed, so those UPDATEs
  were misread as prefixes, giving bogus announcements or a session reset.
  Only the unmodeled tuple is now ignored (RFC 5492 §4, RFC 7911). Extended
  Next Hop, Long-Lived Graceful Restart, Paths-Limit and Outbound Route
  Filtering capabilities get the same per-tuple handling.
- A persisted runtime mutation (`rbgp config apply`, neighbor, policy,
  peer-group or FIB-table changes) could overwrite an operator's edit to the
  config file. The edit was lost if it was saved while the mutation applied,
  or at any point after the daemon's last read or write and before a SIGHUP.
  The daemon now checks the file's bytes before it publishes. A pending edit
  refuses the mutation with `FAILED_PRECONDITION` before anything changes.
  An edit that lands while a config transaction applies makes the
  transaction compensate and fail. The other mutations cannot undo their
  runtime change, so they fence the daemon (exit 70), and it restarts from
  the edited file. In every case the edit stays on disk; SIGHUP adopts it.
  The check is active from boot, also after a commit-confirm boot revert,
  and through a symlinked config path it reads the file the write replaces.
  A save in the brief interval between the last check and the rename can
  still be replaced.
  See [runtime changes rewrite the config file](docs/reference/operations.md#runtime-changes-rewrite-the-config-file).
- A TCP failure in OpenConfirm or Established no longer leaves the
  ConnectRetry timer running into Idle (RFC 4271 §8.2.2 sets it to zero).
  Its later expiry counted in `bgp_fsm_stale_timer_events_total`, whose
  help text treats a non-zero value as a daemon bug. Reconnects are
  unaffected; they use the session's own reconnect timer.
- An update-group member's exact-export rejection of a unicast or VPN route
  now outlives the route's last source while RFC 4724 selection deferral
  holds the Loc-RIB best. Previously the rejection retired when the source
  withdrew, or when any End-of-RIB inside the hold pruned rejections. If the
  source then re-announced the route unchanged, the member's advertised
  count, advertised-route listing and BMP Adj-RIB-Out statistics included a
  route it was never sent once the hold released. Ungrouped peers were not
  affected. The same applies to labeled unicast, where
  `rbgp rib --prefix P advertised PEER --explain` reported a rejected route
  as advertised; labeled routes on the wire were not affected. When the
  release removes a held unicast, VPN, labeled unicast or EVPN row, the
  release now retires that row's rejections in the same pass, instead of
  leaving them until the next bulk prune.
- `rbgp --help` and `rbgp doctor --help` now describe exit code `0` as "no
  red checks": a run with yellow warnings but no red check also exits `0`, as
  the [operations reference](docs/reference/operations.md) already stated.
  The exit codes themselves are unchanged.
- `rbgp doctor` now warns about a config file saved again while a SIGHUP
  reload was still applying. The daemon's last-persist marker records the
  file's mtime when the reload read it, not when the reload finished, so a
  second save in that window no longer reads as already applied.
- Removing a dynamic-neighbor range now releases its admin-disabled
  members, as its enabled members are released when their sessions next go
  Idle. Before, a disabled member kept its dynamic-neighbor slot, refused
  delete, dropped its inbound connections, and `enable` restarted it
  although no range covered its address. `enable` on a dynamic peer that no
  configured range admits now fails with `FAILED_PRECONDITION` and changes
  nothing. See the
  [ADR-0086 amendment](docs/adr/0086-dynamic-peer-group-reconfigure.md).
- A peer that fell behind on outbound updates while every route toward it
  went away now still receives its pending End-of-RIB and the answer to a
  ROUTE-REFRESH it sent meanwhile. Before, that refresh was dropped, and a
  Graceful Restart helper whose ORF-gated initial End-of-RIB waited for it
  never received the marker in that session, so it kept our withdrawn routes
  stale until its own timer expired.
- `EnableNeighbor` (`rbgp neighbor <addr> enable`) on a peer whose session was
  already connecting or up tore the session down. The session sent
  NOTIFICATION FSM Error (code 5, subcode 0), restarted and lost its
  NOTIFICATION backoff streak, so a repeated or scripted enable flapped a
  healthy peer. As RFC 4271 §8.2.2 specifies, a start event outside Idle is now
  ignored: the RPC still succeeds, and the session, its counters and its backoff
  streak are left unchanged. On an idle peer, `enable` still starts the session
  and clears the backoff.
- The EVPN dataplane now re-reads the target VXLAN device from the kernel
  before it writes a remote-MAC, flood or FDB nexthop-group row. Before,
  it took the device's ifindex from the link inventory dumped at the start
  of the reconcile pass. If that VXLAN was deleted during the pass and
  another device was created with the same ifindex, the row for one VNI
  could be written to the other device. Such a write now fails and is
  retried after the next link dump.
- An EVPN Type 3 (IMET) inject whose RIB acknowledgement timed out is now
  tracked as possibly installed, so the rollback of a failed L2VNI converge
  and the shutdown withdraw sweep withdraw it. Previously a backlogged RIB
  could apply the inject after the timeout and leave the Type 3 route
  advertised after its VNI was rolled back or the daemon stopped, so remote
  VTEPs kept sending BUM traffic toward it. A withdraw of a route the RIB
  never installed still counts as withdrawn.
- Correct EVPN Linux kernel feature labels and maintained test guidance:
  externally learned bridge/VXLAN FDB programming and broadcast flood control
  arrived in upstream Linux 4.12; per-port VLAN database dumps in 5.6 and
  their tunnel options in 5.7. Error classification and dataplane behavior
  are unchanged; these feature floors do not qualify older kernel releases.
- An EVPN VTEP now withdraws its Type 2 route when another segment
  advertises the same MAC with a higher MAC Mobility sequence, or with an
  equal sequence from a lower PE IP (RFC 7432 §15). It used to raise its
  own sequence above every such route, so two VTEPs advertising one MAC
  raised each other's sequence on every UPDATE exchange and peers
  reinstalled the MAC on each one. The sequence now rises only when the
  MAC is learned on a local port. A withdrawn MAC that is still local is
  advertised again once the contender is gone. See
  [operations](docs/reference/operations.md).
- Creating a managed EVPN netdev no longer leaves an unstamped link behind
  when another link already holds its ownership altname. The kernel
  rejects the stamp with `EEXIST`, which rustbgpd treated as
  already-stamped. The new link then stayed unstamped, was reported as
  `foreign-present` and was never reaped. rustbgpd now rolls the create
  back and retries it on backoff. The create succeeds once the other
  link's altname is removed.
- A managed fixed-VNI VXLAN under `[managed_netdevs]` is now created
  administratively up. It was created down, so the kernel dropped every frame
  for its remote FDB rows while the instance reported `Ready` and the link
  `owned-safe`. L2VNI readiness now requires the bridge and the selected VXLAN
  member to be administratively up, and a down managed link reports
  `owned-unsafe`. The next reconcile pass raises a down managed bridge,
  fixed-VNI or SVD VXLAN, VLAN upper, VRF, or L3VXLAN that carries exactly its
  stamp and matching protected attributes. See
  [managed netdevs](docs/reference/configuration.md#managed_netdevs).
- When a Non-DF segment or a single-active AC binding leaves the
  configuration, the EVPN dataplane restores the bridge ports it had
  suppressed or blocked, as before. It now restores a port only while
  the port still has the name it had when it was managed. Previously the
  restore targeted the remembered ifindex alone. If the port had been
  deleted and an unrelated bridge port had taken that ifindex, the
  restore rewrote the unrelated port's flood flags or set it forwarding.
- EVPN export attribute sharing now distinguishes unnumbered receivers that
  use the same link-local address on different interfaces. Equal policy
  outcomes from single-route updates share one allocation across those peers;
  repeated processing of one receiver still leaves its unique outcome uninterned.
- An EVPN Type 5 route whose ESI or Gateway Address is an overlay index is
  now imported when its label is 0. RFC 9136 §3.1 lets the sender zero the
  label of an overlay-index route and requires the receiver to resolve it
  recursively. rustbgpd dropped such routes as `l3vni_mismatch`, so the
  remote tenant subnet was never installed. The route now resolves through
  its overlay index under the IP-VRF's L3VNI. A label-0 route with neither
  overlay index, and a non-zero label that differs from the IP-VRF's L3VNI,
  are still dropped. See
  [EVPN VTEP troubleshooting](docs/how-to/evpn-vtep-troubleshooting.md).
- A peer-scoped `ExplainBestPath` (`rbgp rib --prefix P --explain
  --explain-peer PEER` on an Add-Path peer) now applies the same route-server
  control community, LLGR-stale and conditional-advertisement gates as live
  staging. A candidate one of those gates kept off the wire used to be
  reported with a non-zero `advertised_path_id`, as if the peer received it.
- A peer-scoped `ExplainBestPath` (`rbgp rib --prefix P --explain
  --explain-peer PEER` on an Add-Path peer) now applies the peer's
  Address-Prefix ORF filter, the RFC 5291 §6 initial refresh gate, RFC 9234
  OTC egress and the outbound prefix limit, as live staging does. Candidates
  those gates withhold used to be reported with non-zero
  `advertised_path_id`s. The IDs are the next staging decision: an ORF filter
  pushed with DEFER takes effect at the prefix's next change or the next
  ROUTE-REFRESH.
- FIB peer filters match both the retained address and interface, keeping
  same-address link-local neighbors separate in paged and unpaged responses.
  A scoped peer selector such as `fe80::1%eth0` now excludes rows with no
  recorded interface, including rows restored from owned-state files written
  before the peer interface was persisted; those rows match again once they
  are re-projected.
- FIB status publication prepares only the unfiltered order eagerly. Filter
  indexes are built on first use and reused within that publication, reducing
  publication latency and memory for unused filter combinations. The first
  filtered read after each publication sorts the full publication to build
  that filter's order; later reads of the same publication reuse it. If index
  preparation fails, the read returns `INTERNAL`.
- IPv6 FlowSpec prefix offsets encode only the matching bits, with RFC 8956
  bounds and padding handling for global and VPN rules. Injection rejects an
  IPv6 fragment value with DF (`0x01`, IPv4-only) or reserved bits set instead
  of accepting a value that matches every packet; received IPv6 rules ignore
  those bits. Injection rejects prefix lengths above the address-family limit
  instead of clamping them. Mixed IPv4/IPv6 VPN withdrawals keep separate wire groups.
- A forced outbound resync that was still waiting on a full outbound channel
  (for example after a graceful-shutdown toggle or an ORF IMMEDIATE) now ends
  with the session that owed it. Before this fix, if that session ended through
  graceful restart, a replacement session, or a collision failback, the new
  session received its full initial table and then the whole table again on
  the next distribution pass.
- A SIGHUP reload on the default generation route no longer holds the peer
  manager for one 500 ms command deadline per removed neighbor whose session
  has stopped reading commands, as a session waiting on a full RIB mailbox
  does. The removed neighbors' sessions now stop together, 64 peers at a
  time, so stuck sessions cost one delete deadline per 64 of them. If one
  removal fails, the neighbors already removed are still re-added when the
  reload rolls back. Replaced neighbors are still reshaped one at a time, so
  a failed replacement leaves every later neighbor untouched.
- After a planned Graceful Restart, interface-only (unnumbered) neighbors now
  take part in RFC 4724 selection deferral. Before, they received the Restart
  State bit and End-of-RIB grace but were never deferral waiters, so a spine
  whose Graceful Restart neighbors were all interface-only sent End-of-RIB to
  the first leaf before the other leaves' routes arrived, and that leaf
  removed the stale routes it held from us. Each one waits by interface and
  binds to the first session learned on it. An interface-only neighbor added
  at runtime now advertises Restart State 0, as a static neighbor added at
  runtime already did.
- The Graceful Restart marker written at shutdown with
  `warm_cache_checkpoint_on_shutdown = false` now takes its window from the
  committed runtime configuration. Before, it used the configuration loaded
  at boot or by the last SIGHUP, so a Graceful Restart neighbor added through
  gRPC or a config transaction left no marker (the next start was cold), and
  a `gr_restart_time` raised at runtime kept the shorter window.
- A static Graceful Restart neighbor rebuilt inside a planned restart's
  window, by a SIGHUP or a peer-group change, now keeps advertising the RFC
  4724 Restart State bit. Before, the rebuilt session sent Restart State 0
  while the neighbor stayed a selection-deferral waiter, so the peer could
  wait for our End-of-RIB while we waited for its, and deferral held until
  the selection-deferral timer. A static neighbor deleted and re-added inside
  the window still sends Restart State 0.
- A route-server client with `per_client_best` and RFC 7947 control
  communities now receives its own best eligible route when the best path is
  suppressed toward it. Before, a client sharing an update group got nothing
  for the prefix when the best path carried `0:PEER` / `RS:0:PEER` for its
  ASN, or `0:RS` / `RS:0:0` without an override. An ungrouped client got the
  runner-up. A grouped client now gets the same route an ungrouped client
  gets: the runner-up, a later path when the runner-up is the client's own or
  is also suppressed toward it, or a withdrawal when no eligible path
  remains. Per-target prepend and the control-community scrub apply to that
  route. The same applies on join, route refresh and resync, and when a tag
  arrives on an already advertised best path. When the route a client gets
  this way is a local RTBH route, removing it during a graceful-restart
  selection hold withdraws it at once, also from a client that reconnects
  as a GR helper. RFC 9234 OTC rejection reports, on join and route refresh
  too, name the route the client would have received.
- Route-server clients that share an update group no longer receive a few
  UPDATEs the per-session path never sends. A batched export-policy
  replacement that drops a route no longer withdraws it from the client that
  announced it, or from a client that RFC 7947 control communities had kept
  it from. A client no longer gets its runner-up re-announced when only
  control communities that are scrubbed toward it changed, or a
  `per_client_best` fallback re-announced for a next-hop action change that
  produces identical wire bytes. Routes received were already correct; only
  the redundant UPDATEs are gone.
- For a route-server client that enforces RFC 7947 control communities and
  shares an update group, the advertised-route listing, the advertised count,
  the per-family `bgp_rib_adj_out_prefixes` gauge and BMP stat 17 now report
  what the client was actually sent. They used to count and list a best path
  the control communities suppress toward the client and show shared rows
  without its prepends and community scrub, and a filtered listing tested
  the filter on those shared rows. With `per_client_best` they now
  show the client's fallback route. Ungrouped clients already reported this.
- Clearing graceful shutdown on all peers (`rbgp gshut --all --clear`) now
  also clears the intent held for a dynamic neighbor between sessions and for
  an unbound interface-only neighbor. Before, such a neighbor came back still
  advertising GRACEFUL_SHUTDOWN, with no peer left to clear it by name.
- Setting graceful shutdown on all peers (`rbgp gshut --all`) now also sets
  the intent held for a dynamic neighbor between sessions and for an
  interface-only neighbor with no bound endpoint, including one that has
  never bound. The all-peers clear reaches the same neighbors. Before, such a
  neighbor connected during the maintenance window without
  GRACEFUL_SHUTDOWN, and its routes were preferred again. A dynamic neighbor
  with no dead-letter entry still starts its next session without the intent.
- An all-peers RFC 8326 graceful-shutdown set no longer reaches an
  interface-only neighbor that configuration has deleted while its BFD
  cleanup is still pending. Before, a neighbor re-added on that interface
  before the cleanup finished started in graceful shutdown although it was
  not configured when the set ran.
- An iBGP UPDATE received over IPv6 transport with IPv4 body NLRI and no
  NEXT_HOP attribute is now treated as withdrawn (missing well-known
  attribute, RFC 4271 §5.1.3 and RFC 7606) instead of installing the routes
  with next hop 0.0.0.0. Over IPv4 transport an iBGP peer may still omit
  NEXT_HOP, and the session address is used.
- Received IPv4 FlowSpec that carries component type 13 (Flow Label) is now
  a malformed NLRI, as RFC 8955 §4.2 requires for an unknown component type:
  RFC 8956 defines the Flow Label for IPv6 only. Earlier releases accepted
  it in IPv4 (SAFI 133) rules; IPv4 VPN FlowSpec (SAFI 134) refuses it too.
- A session that rustbgpd closes with Cease / Out of Resources (subcode 8)
  now purges the peer's routes when the peer supports graceful restart but
  did not negotiate Notification GR (the RFC 8538 N bit). Before, these
  closes kept the routes as graceful-restart stale for the restart time. The
  closes covered are writer-queue saturation, an expired writer admission
  deadline, an outbound route that cannot be encoded, an export-snapshot
  invariant breach, and a Cease/8 raised while draining before a shutdown or
  reset. With the N bit negotiated, the routes are still retained, as RFC
  8538 specifies for Cease/8.
- A session closed by a locally sent Cease/Out of Resources (an outbound
  writer saturation, an exact-export invariant failure or a RIB admission
  stall) now escalates the reconnect backoff as every other sent
  NOTIFICATION does. Before, it reconnected after the base
  `connect_retry_secs` wait without advancing the streak, so a peer whose
  sessions kept ending this way re-sent its table at the shortest interval.
  From the second consecutive Cease/8, the neighbor's inbound connections
  are also held for the wait, so `BgpInboundNotificationBackoffDrops` can
  fire for a Cease/8 loop. An administrative reset whose close drain raises
  the Cease/8 now clears the streak, as an administrative reset does;
  before, it left the streak unchanged.
- Close two gaps in the coalescing of max-prefix warnings. While the peer
  manager resolved a collision and set other peers' notifications aside,
  each later crossing of a scope's warning threshold added another warning
  to that backlog. The backlog now holds one warning per session scope,
  counting every crossing. After the peer manager stopped, a crossing could
  also be added to a warning that would never be delivered, with no log
  line. It is now reported as a failed max-prefix warning notification.
- Outbound UPDATEs now encode MP_REACH_NLRI as the first path attribute, as
  RFC 7606 §5.1 requires, instead of the last. A receiver that finds a later
  attribute malformed can then still locate the NLRI to treat as withdrawn.
  Receivers accept any attribute order, so this changes only byte layout.
- Outbound distribution to a peer with a prefix-ORF list (RFC 5292,
  `prefix_orf_receive = true`) no longer scans every installed entry for
  each prefix. With the 4,096-entry cap installed, distribution to that peer
  ran about 12 times slower than to a peer without ORF in the benchmark
  shape; it is now no slower. The filter is indexed by entry
  prefix, with the same first-match result. A DEFER ORF message no longer
  copies the installed list; the index is rebuilt on the first lookup after
  a change.
- A receiver whose outbound row credit is spent no longer falls back to a
  whole-peer resync for the families it holds in its own Adj-RIB-Out
  (ungrouped unicast, labeled unicast, private VPN and EVPN). The RIB records
  which routes it owes, keeps one entry per route however often the route
  changes, and drains older owed keys first from current state once the
  receiver drains, checking returned credit every 10 ms. A full outbound
  channel retains the debt without repeatedly staging it. Local host and
  BLACKHOLE route withdrawals and local FlowSpec revocations continue to
  drain during graceful-restart selection deferral. A route-reflector client
  with grouped unicast and private EVPN therefore keeps its grouped unicast
  on the shared path while its EVPN backs up. End-of-RIB, route-refresh markers and an
  operator replay's terminal are sent only after the routes the receiver was
  owed in their family, including after a failed absorption falls back to
  resync. Owed-set capacity is capped using a quarter-table byte estimate
  with a 64-key floor; above it, the family is sent by one diff instead.
  Queue and membership-map allocations shrink independently as keys drain.
  FlowSpec, BGP-LS and RT-Constrain always take that path. Global and VPN
  FlowSpec and the two BGP-LS families keep separate debt and refresh ordering.
  Mixed-family updates record debt only for negotiated families. Canceling
  superseded debt no longer rescans every rejection or pending OTC record for
  each key. Shutdown makes a
  best-effort flush of owed withdrawals ahead of the Cease. A graceful-restart
  helper's carried withdrawals are sent in chunks admitted one at a time
  against the receiver's credit.
- Receivers that stop reading while sources churn no longer hold an unbounded
  backlog of superseded route versions. Updates for a peer's private families
  (those it holds in its own Adj-RIB-Out, such as EVPN and ungrouped unicast)
  are admitted against a per-peer row credit sized from the number of
  registered peers; a peer that stays stalled past it is marked dirty and
  later resynchronizes from current state. With every peer private that is
  about 10 s of RIB work at 16–2,048 peers; in a fleet of mostly grouped
  peers a private peer tolerates proportionally less. A peer holds at most one whole-table update at a time (initial dump,
  refresh or replay answer, resync, complete EVPN feed); a refresh request
  that arrives meanwhile is answered once it has been sent. An operator
  replay is accepted for all its families and its terminal or refused with
  nothing sent. At shutdown, withdrawals no longer wait on spent credit, and
  shutdown waits at most 5 s to tell the RIB it has begun.
  Update-group members share one copy of the group's withdrawals.
- A peer that stops reading no longer lets its session's outbound writer
  queue gigabytes of encoded UPDATEs. Each session caps its writer's
  unwritten bytes at 655,358 B (just under 640 KiB). Before building each
  frame it requires room for the negotiated maximum message size, or a
  shared frame's exact size, so admission pauses below the cap and resumes
  as the peer reads, and the RIB's outbound row credit bounds what waits
  behind it. A peer whose writes keep completing is not
  torn down; one that stops reading altogether is still closed by the
  RFC 9687 send hold timer or, with `send_hold_time = 0`, by the admission
  deadline (Cease/8). Slow-peer detection also counts the writer's unwritten
  bytes, since the byte budget now holds a lagging peer's queue well below
  its frame threshold.
- Preserve withdrawals when a receiver with deferred private routes leaves an
  update group after an export-policy change, including when recovery capture
  reaches its limit.
- Defer private route updates before staging when grouped updates fill a
  receiver's outbound channel, avoiding unnecessary whole-peer recovery.
- Compile ordinary fanout separately from owed-route drains to avoid adding
  drain-path overhead to healthy grouped receivers.
- Deleting a neighbor no longer stops the peer manager while the RIB mailbox
  is full. Operator deletes, reconcile, dynamic-neighbor auto-removal and
  retained-identity expiry used to wait for mailbox room before handling
  anything else, so a RIB that stopped draining also stopped inbound accepts,
  session notifications and neighbor commands while readiness stayed green.
  The deletion's RIB cleanup now waits in order behind the full mailbox while
  the peer manager keeps working, including the removal of an interface-only
  neighbor. Every later RIB update sent through the peer manager's ordered
  path still goes after that cleanup. Re-adding the deleted neighbor waits
  until its cleanup is admitted, so a static re-add still waits for mailbox
  room. An interface-only neighbor's binding never waits for mailbox room: a
  binding learned from Router Advertisements is retried on the reconcile
  timer while its own cleanup is queued or the mailbox has no room for its
  move to the new address, and the unbound neighbor reports
  `rib_cleanup_pending` as its last error meanwhile.
- A neighbor's metric series no longer disappear or drop to zero when the
  previous identity at the same address is cleaned up late. When the RIB was
  behind, a deleted neighbor's RIB cleanup could run after a new neighbor at
  that address had started: a static neighbor re-added at once, a static
  neighbor replacing a dynamic neighbor kept for graceful restart, or a
  dynamic neighbor reconnecting. The cleanup then removed the new neighbor's
  `peer`-labelled series, such as `bgp_peer_admin_enabled`, `bgp_peer_info`
  and its session state. It now removes only the series the RIB itself
  writes, and the new neighbor's zero `bgp_exact_export_rejections_total`
  series are seeded again, for every family it is configured for, when its
  session is registered. A dynamic neighbor
  kept for graceful restart that reconnected from another AS had a related
  problem: tearing down the kept identity, or its restart timer expiring
  first, set `bgp_rib_prefixes`, `bgp_rib_adj_out_prefixes` and the
  graceful-restart gauges for the address to the kept identity's values or to
  zero, and removed its outbound prefix-capacity and `bgp_peer_update_group`
  series, while the new session was up or itself restarting. The address's
  series now stay the new session's. A static neighbor that replaces a kept
  dynamic neighbor also keeps the series it seeds at start, and the kept
  neighbor is deleted only once the new session has started, before the add
  completes, so none of its RIB counts carry over to the new neighbor. A
  static add whose session fails to start leaves the kept neighbor, its
  retained routes and its RIB gauges in place.
- Sweeps over many peers no longer hold the peer manager for one command
  deadline per peer whose session has stopped reading commands, as a session
  waiting on a full RIB mailbox does, and they keep answering readiness
  probes while they wait. Dynamic-peer resets after a peer-group change and
  the all-peers graceful-shutdown toggle send their command to every peer at
  once and take one 500 ms window however many sessions are stuck; a reset
  that purges routes sends two commands per peer and takes up to two
  windows (1 s). On a
  SIGHUP reload that takes the sequential route (one that also changes
  TCP-AO keys or listener MD5/GTSM settings), the route purges for changed
  neighbors whose discard list changes are likewise all sent at once. The
  rollback reap of dynamic peers, RPKI/ASPA revalidation, and that reload's
  neighbor removals and replacements run each peer's chain of commands 64
  peers at a time, so stuck sessions cost one chain's deadlines per 64 of
  them. A SIGHUP reload on the default generation route still replaces
  neighbors one at a time.
- The VRP and ASPA forwarders no longer hold the next cache delta's RIB
  update until the previous delta's revalidation pass ends. Each keeps one
  pass in flight and merges the deltas that arrive meanwhile into the next
  one.
- A connection that ended before Established no longer affects the next
  session on the same neighbor. A Cease/Hard Reset NOTIFICATION received or
  sent before Established, or another NOTIFICATION teardown there, disabled
  Graceful Restart retention when the next Established session later went
  down. The previous connection's NOTIFICATION also became the next session's
  BMP Peer Down reason, reported as a local NOTIFICATION instead of, for
  example, a remote close without one.
- BGP message length diagnostics now identify the violated per-type bound,
  including KEEPALIVE's exact 19 octets and the minimum OPEN, UPDATE,
  NOTIFICATION and ROUTE-REFRESH lengths. Enhanced Route Refresh markers
  report their exact 23-octet bound. Wire error responses are unchanged.
- Buffered RTR responses cannot renew data at or after its expiry. The client
  discards the response and flushes that cache's VRPs and ASPAs.
- `bgp_unnumbered_ra_conflicts_total` no longer depends on how far the peer
  manager falls behind Router Advertisement discovery. A foreign router's
  first binding beside an Established peer learned from an inbound
  connection was counted by the peer manager from the binding change, which
  the coalesced discovery queue could replace before delivery. Discovery now
  learns the Established peer's address and counts each router once: when a
  conflict first names it, or, for one whose RA arrived before discovery
  learned of the peer, when it does. Only a foreign router that was
  discovery's first binding can go uncounted: one that expired before
  discovery learned of the peer with no conflict naming it, or one named
  only beside another foreign router, which that conflict counted instead.
  Once discovery knows the peer, an RA from the peer's own address is not a
  conflict. Before that, the peer's RA beside a foreign binding still
  raises one, and that conflict counts the foreign router. Before discovery
  knows the peer, an address whose RAs lapse and return beside an address a
  conflict already named it with is not counted at once. Each such return
  is counted when discovery learns of the peer, unless the address is the
  peer, provided one of the two addresses is still advertising then; a
  return is never counted if no session reaches Established. A foreign
  router that stays live is no longer counted a second time when the peer's
  RAs lapse and return first. Conflicts queued together reach the peer
  manager as one `multiple_routers_on_link` log record, whose `conflicts`
  field gives how many it stands for, and are added to the counter in one
  step.
- A ROUTE-REFRESH answer to a peer that fell behind on outbound updates now
  includes the withdrawals it still owed that peer for the refreshed family.
  Before, an enhanced route refresh (RFC 7313) purged those routes at the
  peer, and a later catch-up update withdrew them again.
- Replace linear per-key Add-Path index searches with logarithmic lookups
  for IPv4/IPv6 unicast, VPN and labeled unicast. A single path stays
  inline, and keys with up to 16 paths use a binary-searched sorted vector
  with the same per-key memory as before. A key above 16 paths moves to an
  ordered tree, which uses up to about three times that key's previous
  heap, and returns to a vector at 8 paths. LLGR session cycling can still
  retain IDs beyond the current session's receive cap until End-of-RIB or
  the original stale deadline; this change bounds index work without
  changing retention or adding a cap.
- Keep retirement checkpoints and covered-prefix validation continuation
  bounded when a prefix holds many Add-Path IDs.
- Avoid excess iterator copying during single-path unicast best-path selection.
- Discard and count RIB route messages from sessions that never registered,
  protecting retained Graceful Restart routes from late announcements or
  withdrawals. Deferred session registration continues to accept ingress.
- A gNMI `CommitSetRollbackDuration` after a failed automatic rollback now
  reports the transaction as pending at the new deadline. Status previously
  kept reporting `AUTO_REVERT_FAILED` and asking for manual action while the
  reset had already re-armed the automatic retry. A retry that fails again
  reports the failure again, and a restart before the retry still notes the
  earlier failed rollback in the boot-revert banner.
- An RTR v1 cache that announces a VRP with host bits set and later withdraws
  the same prefix in canonical form no longer leaves the VRP authorizing that
  prefix. Each cache's VRPs are now keyed by the canonical prefix, as validation
  reads them, so `bgp_rpki_vrp_count` also no longer counts one VRP twice.
- Settle the RIB actor, synthetic peers, handshakes, collectors and transport
  sessions before the rrtransport smoke harness exits, including failed runs.
  Unexpected task panics and shutdown errors now fail the run; ordinary smoke
  reports success only after cleanup completes. Wire checks, deadlines and
  resource thresholds are unchanged.
- A v1-only RTR cache that answers rustbgpd's v2 query with a v1 response no
  longer receives a fatal "Unexpected Protocol Version" Error Report. The client
  closes the connection and reconnects at v1 without the report.
- RTR cache data now expires on time while a query is in flight or a reconnect
  is still connecting. Previously a cache that accepted a query and then stalled
  kept its expired VRPs and ASPAs in use until the 5-minute transaction deadline,
  and a connection attempt that never completed kept them indefinitely. A query
  write is bounded the same way, so a cache that stops reading cannot hold it
  past the expire interval.
- An RTR cache that serves BGPsec router keys no longer breaks RPKI validation.
  The client rejected the RTR Router Key PDU (type 9) as an unsupported PDU type,
  which failed every transaction that carried one. StayRTR sends router keys by
  default whenever its input holds them, so rustbgpd accepted none of that
  cache's VRPs or ASPAs. Router Key PDUs are now decoded with their framing
  checked and then ignored, because BGPsec path validation is not implemented.
- An RTR cache that fell back to protocol v1 now returns to v2 when it supports
  it. Previously any failure before the first End of Data, such as one connection
  reset at startup, kept that cache at v1, without ASPA, until the daemon
  restarted. A v1 session entered by fallback now reconnects to probe v2 at its
  first refresh at least an hour later. A cache that refuses v2 is resumed at v1
  at once, with its held data and serial. See
  [ASPA conformance](docs/reference/aspa-conformance.md).
- A neighbor created at runtime in a peer group that runs BFD now gets its BFD
  session, and a strict member is withheld until that session is Up; before,
  it ran without BFD until a restart. Deleting a strict-BFD neighbor and
  re-adding it without BFD, for example to change its ASN at runtime, no longer
  leaves BGP held behind the old strict session. The first BFD session in a
  socket family opens that family before the peer is added; if the BFD actor
  does not acknowledge it, the create reports an ambiguous outcome and BFD is
  fenced as after an uncertain reload. Config transactions that change BFD
  membership are still rejected. See
  [the reload matrix](docs/reference/reload-matrix.md).
- A session whose inbound UPDATEs are held by a full RIB ingest channel
  keeps draining routes to its peer, enforces its hold timer and acts on
  shutdown at once. Before, the whole session task waited for the RIB, so a
  saturated RIB stopped outbound delivery for every peer, filling each
  per-peer outbound queue, and delayed a closing session's Cease. Inbound
  backpressure is unchanged: the session still stops reading its socket
  until the RIB accepts the held batch, and delivers its messages in order
  ([ADR-0078](docs/adr/0078-inbound-rib-backpressure.md)).
- `slow_peer_threshold_pct` now measures writer bytes against the level at
  which outbound admission waits: the writer byte budget less one
  maximum-size UPDATE. Because admission stops before the full budget, a
  value above about 90 with Extended Messages, or about 99 without, could
  never start a slow-peer episode or isolation. A value of 100 now means the
  writer is byte-blocked. See the
  [neighbor reference](docs/reference/configuration.md#neighbors).
- Use existing prefix lookups and family indexes for exact-prefix and
  family-only route pages, preserving filtered totals, row ordering, and
  continuation tokens. Family totals come from maintained counters, except
  that an update-group member's Advertised total still visits that member's
  export rejections. High-exclusion views, cold Best indexes, and dirty
  Advertised baselines can still require table-sized work.

### Documentation

- Document upstream Linux feature floors for fixed-VNI and SVD EVPN L2,
  optional neighbour suppression and FDB nexthop groups, and the distinction
  between topology readiness and kernel write support. Include SVD iproute2
  requirements and distribution-backport caveats in the
  [VTEP setup guide](docs/how-to/evpn-vtep-setup.md#linux-kernel-feature-floors).
- The v1 stable-surface inventory classifies every `.rpol` construct the
  decision corpus names, `v1` or `outside_v1` with a reason, and the
  [`.rpol` reference](docs/reference/rpol-language.md#v1-construct-inventory)
  mirrors it as a table. The stable-surface check fails when a new construct
  is unclassified, when an entry names a construct that no longer exists, or
  when the table differs from the inventory.
- The `.rpol` reference gains
  [Migrating from IOS-XR RPL](docs/reference/rpol-language.md#migrating-from-ios-xr-rpl):
  a construct mapping, the three places where a line-by-line RPL port
  behaves differently (default disposition, saturating `set med +N/-N`,
  the static prepend bound), and compiled, tested forms
  for RPL constructs that have no direct `.rpol` spelling yet.

### Upgrade notes

- An Add-Path receive peer without `add_path.receive_max`, or with
  `receive_max = 0`, no longer has unlimited IPv4/IPv6-unicast paths per
  prefix. Path IDs beyond 1024 for one prefix are withheld and counted; the
  session stays up. A peer that legitimately sends more paths per prefix
  needs an explicit `receive_max` (up to 65535), which also advertises the
  experimental Paths-Limit capability and follows `max_prefix_action`.
  `"block"` withholds and `"shutdown"` sends Cease/1 at the cap.
  `max_prefix_action = "warning"` has a hard ceiling of
  `max(receive_max, 1024)` path IDs per prefix, past which IDs are now
  withheld instead of accepted. So it warns only for IDs between
  `receive_max` and 1024; with `receive_max` of 1024 or more it blocks at the
  cap without warning, and `receive_max = 65535` admits up to 65,535 paths
  per prefix.
  Watch
  `bgp_add_path_receive_limit_attempts_total{action="block"}` after the
  upgrade to find such peers.
- An Add-Path receive peer for VPNv4/VPNv6 or labeled unicast now has the
  same per-prefix path cap as unicast: 1024 path IDs per RD + prefix or
  labeled prefix by default, or `add_path.receive_max` when set. Past the
  default cap the excess is withheld and counted; past an explicit
  `receive_max`, `max_prefix_action` applies as it does for unicast. Raise
  `receive_max` for a peer that legitimately sends more paths per prefix in
  those families.
- The "Add-Path receive limit exceeded" WARN log now names the NLRI in a
  `key` field instead of `prefix`, for every family (unicast included), and
  adds a `family` field. A VPN key prints as `RD prefix`, with the RD in its
  `ASN:nn` or `IP:nn` form. Update log queries that match the `prefix`
  field.
- RPKI caches are now limited to 4000000 records each and 10000000 across all
  caches, counting VRPs plus ASPA provider ASNs. A cache that exceeds a limit is
  refused, and its last accepted data is kept until it expires. The global RPKI
  publishes about 1.03 million VRPs, so a complete cache is far below either
  limit. If you run private or test caches with larger sets, raise
  `max_records_per_cache` and `max_records_total` in `[rpki]` before
  upgrading. See [record limits](docs/reference/configuration.md#record-limits).
- A BFD peer whose advertised Desired Min TX times its multiplier exceeds
  both five minutes and our `min_rx_interval` times its multiplier now has
  its detection window clamped to the larger of those two. If the peer really
  transmits that slowly, its regular packets keep the session up only while
  the gap between them fits inside the clamped window, and then fewer missed
  packets are tolerated. A peer whose transmit interval itself exceeds the
  window times out even with no loss: for example, a 600 s Desired Min TX
  against a 300 ms local `min_rx_interval` and multiplier 3 expires at the
  five-minute clamp. Lower the peer's transmit interval, or raise the local
  profile's `min_rx_interval` so the window covers the peer's multiplier.
- `rustbgpd --check --strict` now exits 1 when a gRPC `token_file` or TLS
  private key is readable by every local user, owned by someone other than
  the daemon user or root, or open to a group other than the daemon's. A
  pipeline that ran the strict check cleanly on such a file now fails, and
  the daemon logs the same warning at startup and on each credential reload
  while still loading the file. To restore a clean check, run `chmod 600` on
  the file and make the daemon user its owner, or use mode `0640` owned by
  `root:<daemon group>`. A token bind-mounted into a container keeps its
  host owner and mode, so stage a copy with those permissions inside the
  container. See
  [credential file permissions](docs/reference/configuration.md#grpc-credential-file-permissions).
- Nonzero IPv6 FlowSpec prefix offsets now use RFC 8956 pattern framing in
  both global and VPN rules. A peer still using the former full-prefix
  framing, including pinned GoBGP 4.11.0 and a rustbgpd that has not been
  upgraded yet, sends a different pattern octet count for a nonzero offset
  unless both framings round to the same number of octets. When the counts
  differ, the receiver misreads the next component, the MP_REACH_NLRI or
  MP_UNREACH_NLRI attribute fails to decode, and the session resets with
  NOTIFICATION 3/9. The reset drops every family on that session, not only
  FlowSpec, and repeats each time the rule is sent again. When the counts
  match (for example length 32, offset 1), the rule decodes cleanly but
  matches a different, bit-shifted pattern. An established session therefore
  does not prove compatibility. Before upgrading, withdraw every IPv6
  FlowSpec rule with a nonzero prefix offset, global or VPN, on both sides,
  and keep such rules off until every peer uses RFC 8956 framing.
  Offset-zero IPv6 and IPv4 rules are unaffected.
- **Rename bindings that use well-known community names.** A policy or
  function parameter, `let` or `for` variable, set or dataset named
  `NO_EXPORT`, `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED`, `BLACKHOLE`,
  `GRACEFUL_SHUTDOWN`, `OV_VALID`, `OV_NOT_FOUND`, `OV_INVALID`, `NOPEER`,
  `ACCEPT_OWN`, `LLGR_STALE`, `NO_LLGR` or `STANDBY_PE` now causes a compile
  error. Previously, a local name such as `NO_EXPORT` could mean its bound
  value in `set med NO_EXPORT` but the community literal in
  `add community NO_EXPORT`. Rename the binding and its intended references,
  for example to `tag`, while retaining `NO_EXPORT` where the literal is
  intended. No runnable repository example needs migration.
- `.rpol` reserves some names that a policy parameter or set could
  previously take. A file that uses one now fails `rbgp policy check`,
  `rustbgpd --check` and a reload, with a diagnostic naming the
  collision. Rename the parameter or set. The reserved names are:
  - for parameters, an enum value of `route.rpki`, `route.aspa`,
    `route.route-type` or `route.family` (such as `valid`, `internal`,
    `ipv4-unicast`);
  - for parameters, the `prepend as` operands `origin` and `path-first`.
    A `u32` parameter of either name used to mean its argument in
    `prepend as origin`; the name now always means the operand;
  - for parameters and for prefix-sets, community-sets, asn-sets and
    datasets, a well-known community name, as listed in the previous note.

  With every name read one way, an argument can no longer reach a
  position that reads it as something else. No `.rpol` file in this
  repository or its documentation used a reserved name. See
  [Parameters](docs/reference/rpol-language.md#parameters).
- A `runtime_state_dir` that the daemon cannot create or open, that is not
  owned by the daemon user, or that is group- or world-writable now stops
  startup with exit code 1 and the log line `refusing to start:
  runtime_state_dir must be a directory owned by the daemon user and not
  group- or world-writable`. Earlier releases logged `runtime-state
  marker/checkpoint storage unavailable` and ran without the graceful-restart
  marker, warm checkpoint, and BLACKHOLE receipt. Before upgrading, check the
  directory (default `/var/lib/rustbgpd`) with `stat`, then `chown` it to the
  daemon user and `chmod 0700` it. Container deployments that override the
  image user need a host bind mount owned by that user. Every directory above
  it must also be owned by root or the daemon user and not writable by other
  users unless sticky; the startup error names the first one that is not.
- **Remove retired arithmetic error expectations and dashboard selectors.**
  `expect p == error overflow`, `error underflow` and `error clamp-inverted`
  now cause compile errors with a migration hint. Expect the verdict and
  saturated modifications instead, for example `accept with med 4294967295`.
  Remove `kind="overflow"`, `kind="underflow"` and `kind="clamp-inverted"`
  selectors for `bgp_policy_eval_errors_total` from alerts and dashboards;
  there is no replacement error series for saturated arithmetic. Rust
  consumers must remove the corresponding `EvalErrorKind` match arms.
  Invalid literal-only arithmetic remains a compile error. A file with a
  reserved binding or retired expectation is rejected by `rbgp policy
  check`, `rustbgpd --check`, startup and reload, regardless of
  `require_passing_tests`; a rejected reload keeps the running policy.
- **`.rpol` community-set probes and removals are per kind.** A policy that
  probes a set mixing kinds with `route.communities in S` (or the large or
  extended list), or removes from it with `remove community in S` or
  `remove community not in S` (or the large or extended form), no longer
  loads; the error names the member of the other kind.
  - A probe that should match every kind becomes `route.any-community in S`.
  - A removal keeps its behaviour when the set is split by kind and each
    removal keeps its kind and its `in` or `not in` over its own part.
    `remove any-community in S` also replaces an `in` removal that should
    take the listed values of every kind; there is no `not in` form,
    because a `not in` allow-list is per kind and `any-community` would
    remove the allowed values instead.

  Datasets and set parameters filter by kind at runtime instead:
  `route.large-communities in D` used to ignore its field and match a route
  whose standard communities were in `D`; it now reads only large
  communities.
- **`.rpol` ASNs and communities are typed values.** These forms no longer
  load:
  - arithmetic on `route.origin-as`, `peer.asn`, an AS-path or asn-set loop
    variable or a `let` of one (`route.origin-as + 0 == 64500`,
    `route.origin-as % 2`), or one of them passed to a builtin or function;
  - two ASNs ordered against each other (`>=`, `<=`), or an ASN compared
    with a runtime u32 value (`let m = route.med; if route.origin-as >= m`);
  - an ASN or community probing a set of the other kind, any u32 probing a
    community-set (a `u32` parameter, or `let x = 4259840001; if x in tags`),
    and a runtime u32 probing an asn-set;
  - an ASN in `add`/`remove community`;
  - a community compared with an integer or u32 parameter
    (`c == 4259840001`), ordered with `>=`/`<=`, or set with `set med` or
    `set local-pref`;
  - a community literal in arithmetic, compared with an ASN, probing an
    asn-set or returned by a function (`set med 65000:1 + 1`,
    `if a == 0:64500`).

  Compare an ASN directly (`route.origin-as == 64500`, or `>=`/`<=` against
  a constant for a range) and probe an asn-set; write a community as a
  literal (`c == 65000:1`, `let x = 65000:1`) or declare its parameter
  `community` instead of `u32`.
- `.rpol` policies that add a community and later remove it, or the reverse,
  in the same term change outcome: the later statement now wins. A scan run
  after additions, in the same policy or in a later chain member, now cancels
  the additions it selects: a strip-all form cancels every earlier addition of
  its kind except well-known standard communities, which `remove community *`
  keeps, and `remove … in` / `not in` cancels only the additions its set
  selects. Move an addition after the scan to keep it. For example, a chain
  whose first member adds `65000:1` and whose second member runs
  `remove community *; add community 65000:100` now ends with only
  `65000:100` and the well-known communities, as IOS-XR RPL
  `set community` does. Run `rbgp policy check` on the policy files:
  in-language tests that pinned the old outcome fail.
- **`.rpol` guards no longer deny a route through an evaluation error.** In
  v0.81.0 a condition whose operand was missing (`route.origin-as` on an
  empty or `AS_SET`-only path, an unknown `peer.asn`), or whose arithmetic
  overflowed or underflowed, denied the route with an evaluation error. Now a
  missing operand makes the condition false, and `+ - *` saturate at 0 and
  4294967295, so the guard evaluates:
  - on MED 4, `route.med - 100 <= 5` used to deny with `underflow`; it now
    matches, as it does for every MED below 100;
  - on MED 4294967295, `route.med + 50 <= 1000` used to deny with
    `overflow`; it is now false, and the route falls through to the next
    term;
  - on an origin-less route, `route.origin-as + 0 == 64500` used to deny
    with `absent-operand`. Arithmetic on an ASN is now a compile error (see
    the typed-value note above), so a file with that guard fails
    `rbgp policy check`, `rustbgpd --check` and reload until it is rewritten
    as `route.origin-as == 64500`, which is false on such a route.

  Review guards that compare a computed expression. To keep only the values
  the old guard could match, give the range both bounds:
  `route.med - 100 <= 5` becomes `route.med >= 100 && route.med <= 105`. To
  keep v0.81.0's deny for the rest, reject them ahead of it:
  `if route.med <= 99 { reject }`. Where a route without the value must still
  be rejected, add a presence test: `if !exists route.origin-as { reject }`.
- **`let` bindings and actions.** A `let` that cannot be computed no longer
  denies the route unless an action uses it. An action that needs a missing
  value (`set med route.origin-as`, a computed prepend operand, a community
  binding) still denies the route. A `set` or `let` that used to fail on
  overflow or underflow now applies the saturated value, so a route it used
  to deny is accepted with MED or local-pref 0 or 4294967295. Where a peer
  must not see 4294967295, which RFC 4451 notes some implementations treat as
  "infinity", cap it: `set med min(route.med + 50, 4294967294)`.
- **Conditional advertisement.** A guard that used to fail in a
  `condition_policy` or `advertise_policy` now decides like any other guard,
  and the policy's final verdict decides the outcome. A missing operand makes
  the condition false, so the policy moves on to its next term. Saturated
  arithmetic gives a value, and the guard decides on that value: on MED 4,
  `if route.med - 100 <= 5 { accept }` now accepts. A candidate that used to
  make the condition `unknown`, which held the applied state, can therefore
  match or miss, and a route that an `advertise_policy` error used to
  suppress fail-closed is now suppressed when the policy permits it and
  passes when the policy rejects it.
- **Division needs a divisor that cannot be zero.** `route.med / x` with a
  field, binding or parameter divisor is now a compile error, so the config
  load is refused whatever `require_passing_tests` says: the daemon does not
  start, and a SIGHUP reload is rejected and keeps the running policy. This
  includes a policy that only a `test` block exercises. Rewrite the divisor,
  for example `route.med / max(x, 1)`. A test that expected
  `error divide-by-zero` or `error remainder-by-zero` needs its policy
  rewritten this way; changing the expectation is not enough.
- **In-language tests that expect a missing-operand guard error now fail.**
  `error absent-operand` from a guard no longer matches: a missing operand
  makes the guard false, so the policy returns a verdict. `rustbgpd --check`
  reports the failure, and with `require_passing_tests = true` the config
  load is refused, as above, until the test is updated. The arithmetic
  error kinds are retired entirely; their separate upgrade note covers the
  resulting compile errors.
- **`optional-field-negation` flags more forms.** A negated binding, binding
  probe or computed comparison over `route.origin-as` or `peer.asn` is now
  flagged with a new message, so `rbgp policy check --deny-lints
  optional-field-negation` can fail on a policy that passed before.
- **`.rpol` set names must be unique across kinds.** A policy file that
  defines, for example, an `asn-set customers` and a `community-set
  customers` no longer loads, and with `rbgp policy check` or
  `rustbgpd --check` the error names both definitions. Rename one of them
  and update its `in` references.
- **Prepends now add up.** A chain, or a policy, that prepends more than once
  on a path now places every prepend, where only the last used to take
  effect. A "default 1× prepend, then a per-peer 3× override" chain, with
  `prepend as 65000 1` in one member and
  `if peer.asn == 64500 { prepend as 65000 3 }` in the next, now prepends 4
  ASNs for AS 64500 instead of 3. Make the two exclusive in one policy so
  exactly one applies:
  `if peer.asn == 64500 { prepend as 65000 3 } else { prepend as 65000 1 }`.
  Two TOML policies with `set_as_path_prepend` in one chain add up the same
  way. A policy or chain whose prepends could exceed 255 ASNs, including any
  prepend inside a loop over `route.communities` or `route.as-path`, no longer
  loads. `rbgp policy check` names a policy over the limit on its own; a
  chain that goes over only once its members' prepends add up, or a policy
  whose parameter argument takes it over, is reported by `rustbgpd --check`
  and refused at config load or reload. In-language tests
  that pinned the replaced prepend with `with prepend as ASN COUNT` fail and
  need the whole sequence, for example `with prepend "65000 65000 65000 65000"`.
- **gRPC and `rbgp` JSON clients** reading `as_path_prepend_asn` and
  `as_path_prepend_count` from explain and test results read the
  `as_path_prepend` ASN list instead: `{asn: 65000, count: 2}` is now
  `[65000, 65000]`.
- **Some `.rpol` term rows are renamed.** A term whose only row comes from
  its final statement keeps its name, and so does the common
  modify-then-accept term `term tag { add community 65000:1; accept }`.
  The renamed rows fall into four groups:
  - A final statement after earlier statements that lower to rows of their
    own takes the bare name:
    `term t { set med 10; if A { accept } }` gave `t.1` and `t.2` and now
    gives `t.1` and `t`.
  - A final statement that lowers to several rows gives the bare name to
    its last `accept` or `reject`, else its last row:
    `term t { if A { accept } else { reject } }` gave `t.1` and `t.2` and
    now gives `t.1` and `t`, and the last branch of a four-branch
    `else if` chain changes from `t.4` to `t`.
  - An earlier statement that lowers to several rows numbers them under
    the statement:
    `term pad { set med padded(route.as-path.len); accept }`, whose
    function call lowers to six rows, gives `pad.1.1` to `pad.1.6` and
    `pad` instead of `pad.1` to `pad.7`.
  - A final statement that lowers to no row, such as an `if` with an empty
    body and no `else`, leaves no bare row even when the term has one row:
    `term x { set med 5; if route.med >= 9 { } }` gave `x` and now gives
    `x.1`.
- **A name that still exists can now name a different row.** `.<n>` is now
  a statement number, not a row position. In
  `term t { set local-pref 500; let x = route.med - 100; set med x; accept }`
  the `let` was `t.1` and the `accept` was `t.2`; now the `let` is `t.2`,
  its statement number, and the `accept` is `t`. A dashboard or alert
  keyed on `t.2` keeps resolving but reads another row, so check every
  selected name against `rbgp policy stats` after the upgrade, not only
  the missing ones.
- The new names appear wherever a lowered term is named: explain traces,
  `rbgp policy test` term hits, `rbgp policy stats` and `GetPolicyStats`
  rows, the evaluation-error text `... in policy P term T`, and the
  config-reload reason `import|export rpol policy P term T changed`.
- A session whose RIB admission stays blocked for about three hold times
  since its last processed peer message is now closed with Cease/Out of
  Resources (6/8) as a local overload. Within one wait the first hold expiry
  is deferred, and the second only for newly read bytes, so
  `bgp_hold_timer_rearmed_pending_input_total` can rise while the RIB is
  saturated. `bgp_inbound_rib_backpressure_total` now counts park episodes:
  a route batch held behind a full channel, not every batch that queues
  behind it.
- While a deleted neighbor's RIB cleanup waits for mailbox room, inbound
  connections that would create a new RIB identity are refused: a new
  dynamic neighbor (also when it evicted a dynamic neighbor kept for graceful
  restart), or a collision candidate beside one. A connection that would
  start a session under a deleted neighbor's `peer` label is refused until
  that neighbor's cleanup is admitted. A connection that would bind an
  interface-only neighbor is refused under that label, or while the mailbox
  has no room for a neighbor that keeps its RIB identity across addresses. A
  dynamic neighbor kept for graceful restart can still reconnect. Refusals
  are counted as
  `bgp_inbound_connections_dropped_total{reason="rib_cleanup_pending"}`, a
  new series exported at 0 from startup, and the neighbor reconnects on its
  own timer.
- A route-server client with `per_client_best` and RFC 7947 control
  communities now receives routes for prefixes whose best path is suppressed
  toward it, where a client sharing an update group used to receive nothing.
  Prefixes whose paths carry no suppression community keep the existing
  shared update-group emission.
- `bgp_update_malformed_causes_total` now reports a duplicated attribute
  type, and a prohibited AS-set in repeated `AS_PATH` or `AS4_PATH` copies,
  once per UPDATE rather than once per occurrence.
- `rbgp rib blackholes` keeps reporting a BLACKHOLE discard prefix that also
  has a foreign kernel route at another metric as `installed/owned` instead
  of `failed/foreign_route_exists`. While the ownership receipt cannot be
  written, new discard installs report `failed/receipt_write_failed` and are
  retried on the next pass.
- New outbound backpressure series: an `owing` outcome on
  `bgp_rib_dirty_resync_total`; counters `bgp_rib_outbound_owing_flips_total`
  and `bgp_rib_outbound_owing_fallback_total`; an `outbound_credit` reason on
  `bgp_outbound_commit_refusals_total`, which is now exported at zero for
  every registered peer; and gauges `bgp_peer_outbound_writer_bytes{peer}`,
  `bgp_outbound_writer_bytes`, `bgp_rib_outbound_credit_rows` and
  `bgp_rib_outbound_operations_live` (see the
  [operations reference](docs/reference/operations.md)).
- `rbgp policy check` gains the `unreachable-branch` lint for a branch whose
  constant-folded guard can never match, or that follows a branch whose
  guard is always true. A bare `--deny-lints`, which denies every lint, now
  includes it.
- A configured `.rpol` chain reference with a bad argument for a typed
  policy parameter fails `rustbgpd --check` and is rejected at reload.

## [0.81.0] — 2026-11-01

### Security

- Update the protobuf build tooling's `pulldown-cmark` dependency to 0.13.5
  for RUSTSEC-2026-0414.

### Added

- Export route explain responses and `rbgp rib advertised --explain` expose
  validation-state codes for the deciding export-policy deny term.
- FlowSpec injection and read-back accept direct target-IP redirect/copy
  actions for IPv4 and IPv6, distinct from the existing VRF redirect action.
  The IPv6 target uses path attribute 25, with lossless 20-octet raw values
  exposed in `ipv6_extended_communities`; `rbgp flowspec` renders the typed
  targets and includes nonempty raw values in JSON. Ordinary eBGP export
  filters non-transitive 20-octet values under the existing community policy,
  preserving received Partial flags; empty attribute 25 values cannot be
  encoded. BMP unicast snapshots retain attribute 25 in `unknown_attrs`,
  preserving value order, duplicates and received Partial flags. See the
  [API contract](docs/reference/api.md#list-flowspec-routes) and
  [ADR-0143](docs/adr/0143-flowspec-direct-ip-actions.md). Controllers need
  an implementing daemon release; an older server may ignore new fields.
  This does not add bounded lease mutations, qualify router forwarding, or
  enable a scrubber controller.
- Guarded FlowSpec mutations
  ([ADR-0144](docs/adr/0144-guarded-flowspec-mutations.md)):
  `InjectionService` gains `IssueMutationWindow`, `AddGuardedFlowSpec`,
  `DeleteGuardedFlowSpec` and `RenewGuardedLease`. A guarded add or renewal
  commits only inside a server-issued mutation window (at most 120 s; 64
  live windows per owner). A guarded add never shortens the owner's lease:
  it caps any extension at its window and keeps a later deadline set under
  another window. A guarded renewal sets the lease to exactly
  `now + lease_seconds`, capped at its window, so it can shorten the lease
  of every rule the owner holds. The owner's lease
  never outlives the latest-expiring window it used, so a request delayed
  before its handler, in the RIB queue or behind RIB work cannot revive a
  diversion after the owner's windows end; a controller reads the deadline
  back rather than inferring it from one window. Each guarded add carries
  a nonzero revision, and a guarded delete removes the rule only at its
  revision, so a late delete cannot remove a newer admission of the same
  key. Guarded owners live in their own namespace, reported as
  `guarded:<owner>`, which the leased and unleased methods cannot reach;
  `DeleteFlowSpec` with `override_owner` stays the break-glass. Read-back
  adds `admission_revision` to `FlowSpecRouteEntry` and `LeasedKey`, and
  `ListLeasedKeys` accepts a guarded owner name. All four methods are
  `operator_only`; successful window issues and guarded renewals audit at
  INFO. The methods and fields are outside the v1 contract; see
  [guarded FlowSpec mutations](docs/reference/api.md#guarded-flowspec-mutations).
- `bgp_rib_actor_turn_duration_seconds{kind}` times every RIB actor turn,
  the synchronous handling of one inbound RIB message, labelled by message
  kind (`routes`, `peer_up`, `peer_down`, `query`, and nine more). Every
  series is exported at zero from startup, and a new message type cannot
  build until it is assigned a kind. A turn of 200 ms or longer logs one
  `slow RIB actor turn` WARN with the kind, duration, and the peer, route
  or member count where one applies, at most once per 10 seconds with a
  count of suppressed turns. See the
  [operations reference](docs/reference/operations.md#key-metrics-to-watch).

### Changed

- FlowSpec rules injected through `AddFlowSpec` or `AddLeasedFlowSpec` are
  now selected and sent to Established peers at once after a planned
  restart, instead of waiting out RFC 4724 selection deferral. A configured
  neighbor that has not re-established a session does not hold selection.
  Received FlowSpec rules and the FlowSpec End-of-RIB still wait for the
  deferral to release; when it releases, the ordinary best-path order decides
  between a local and a received rule with the same key. Locally injected
  IPv4 `/32`, IPv6 `/128` and BLACKHOLE unicast routes also bypass selection
  deferral; other unicast injections remain deferred while the gate is active.
  See the
  [ADR-0141 amendment](docs/adr/0141-injection-owner-lease.md#amendment-injected-flowspec-skips-selection-deferral-2026-10-26).
  The v1 contract and the End-of-RIB grace window documentation now describe
  the unicast deferral window and state that `MarkReplayComplete` does not
  shorten it.
- After a planned restart, Graceful Restart selection deferral waits only
  for eligible peers that have re-established a session. A configured
  neighbor that stays down no longer holds selection for the full restart
  window. The existing marker-derived upper bound remains.
- Activating a hold preserves each current session's admitted routes while
  RTBH updates continue. Missing initial routes replay before End-of-RIB
  after release, and conditional advertisement settling restarts with its
  full interval. Controller replay grace remains a separate completion gate.
- Neighbor diagnostics distinguish dormant startup rosters from released
  selection-deferral families.
- Limit the unicast Graceful Restart selection-deferral bypass to locally
  injected IPv4 `/32`, IPv6 `/128` or BLACKHOLE `65535:666` routes. Untagged
  defaults, aggregates and other non-host injections wait with received
  candidates. Removing BLACKHOLE from a non-host injection withdraws its old
  advertisement without exposing a received fallback before selection resumes.
  The existing injected FlowSpec exemption is unchanged. See the
  [injection contract](docs/reference/api.md#unicast-injection-contract).
- Clean VPN update-group members with identical announcement views share one
  payload and UPDATE encoding. Source and RT-Constrain exceptions, recovery
  and differing transport profiles retain per-member delivery. VPN labels,
  next hops, withdrawal order and terminal markers are preserved.
- Outbound Add-Path path IDs for unicast now stay with a path while it is
  sent, instead of following rank order. A new path takes the lowest free
  ID, and rank decides only which paths fit `send_max`. A rank change no
  longer re-announces every path below it. Received paths keep their
  source peer's IDs, lowest first in rank order; when one peer contributes
  several paths, one leaving can still move a survivor to that peer's
  lowest ID, and two of its paths swapping rank swap their IDs.
- The guarded FlowSpec mutation contract
  ([ADR-0144](docs/adr/0144-guarded-flowspec-mutations.md)) moves into the
  v1 inventory: `IssueMutationWindow`, `AddGuardedFlowSpec`,
  `DeleteGuardedFlowSpec` and `RenewGuardedLease`, the `admission_revision`
  read-back on `FlowSpecRouteEntry` and `LeasedKey`, and the
  `guarded:<owner>` name in lease listings. They were outside the v1
  inventory when added. The contract pins window-checked commits, the
  window cap on the lease deadline, revision-fenced adds and deletes, the
  guarded owner namespace and the definitive refusal statuses. Like the
  FlowSpec controller boundary, it pins the API shape only; forwarding,
  timing after controller loss and GR/LLGR retention stay outside the
  guarantee. See the
  [v1 contract](docs/reference/v1-stable-contract.md#guarded-flowspec-mutations).
- Published crates: `rustbgpd-wire` 0.26.1 → 0.27.0 (breaking),
  `rustbgpd-fsm` 0.13.1 → 0.14.0 and `rustbgpd-rpki` 0.8.1 → 0.9.0. Wire adds
  the IPv4 direct target-IP `FlowSpecAction::RedirectToIp` and the lossless
  twenty-octet `Ipv6ExtendedCommunity` with IPv6 target-IP helpers, and
  decodes path attribute 25 as `Ipv6ExtendedCommunities` or
  `Ipv6ExtendedCommunitiesPartial` instead of `Unknown`. FSM and RPKI move to
  wire 0.27 with no other API change.

### Fixed

- An Add-Path receiver no longer briefly loses an RTBH path when a
  blackholing path that its session cannot send replaces it in the same
  pass as one it can. An example is a path whose attributes push a single
  UPDATE past a 4096-byte receiver's message ceiling. The unsendable path
  could take over the departing RTBH path's ID. The rejection then withdrew
  that ID before the sendable path's announcement. Path ID planning now
  checks such paths with the session's encoder whenever the prefix already
  has a blackholing row on the wire. A path the encoder rejects never keeps
  or takes a blackhole path ID, so the sendable path replaces the RTBH path
  in place. Prefixes with no blackholing row do no extra work.
- An Add-Path receiver no longer briefly loses an RTBH path when another
  path for the same prefix is announced above it or deleted. Path IDs
  followed rank order, so these changes renumbered the RTBH path, and the
  transport's withdraw-first UPDATE order or a separate re-announcement
  left a window with no blackhole for that prefix. Each Add-Path update now
  also sends its blackholing rows before any ordinary row, so a receiver
  that kept our routes across a session flap never sees an ordinary path
  replace its RTBH path first. A path that starts carrying BLACKHOLE (a
  received update or export policy) in the same pass as an RTBH path is
  deleted takes over that path's ID in place.
- Service RIB readiness queries while constructing and replacing inbound
  Enhanced Route Refresh stale inventories. Bound inventory growth by hash
  shard while preserving family isolation and exact stale-route counts.
- Allow metrics snapshots up to 64 MiB in `rbgp doctor`, `metrics`, `top`,
  and `evpn diagnose`, so per-peer metrics above gRPC's default 4 MiB limit
  remain available. Doctor retains the full metrics file in its diagnostic
  bundle and explicitly marks the system section partial if collection fails.
- `ListPathExportDispositions` and `ExplainAdvertisedRoute` now compare a
  route-server client's advertised route in that client's own form, after
  its route-server control communities are scrubbed and any prepend
  applied, for grouped members and per-client-best peers. An unchanged
  route that carries a control community reads `COMMITTED` instead of
  `not_yet_committed`, including a route frozen during Graceful Restart
  selection deferral. During deferral, explain reports an ORF installed
  during the hold that would filter a frozen injection as
  `selection_deferred` rather than `orf_filtered`. In each such
  explanation, `selection_deferred` is the single deciding stop and reason;
  the gate that would apply after release is named only in its detail. See
  the [injection contract](docs/reference/api.md#unicast-injection-contract).
- Reject superseded-session route updates and completion markers while an
  established peer's outbound registration is still deferred. The current
  session's received routes remain authoritative before its initial table is
  sent. An older session's teardown preserves that current state without a
  reset or replay request. Unregistered legacy emitters retain their existing
  behavior.
- Keep an idle `[[dynamic_neighbors]]` peer's RIB identity, and its
  `dynamic_neighbor_limit` slot, while graceful restart may still hold routes
  on either side: the GR or LLGR stale routes we retain for it, and, when its
  last session made it our helper (any GR capability, including a
  helper-only one listing no family), ours it may retain, for our restart time
  plus our LLGR stale time when both sides advertised LLGR, plus a hold time.
  A session that ended with a Hard Reset, or a NOTIFICATION without the
  RFC 8538 N bit, leaves nothing of ours held. Its automatic removal used to
  delete it at once, which purged the retained routes and gave a reconnect a
  new identity: the reconnect no longer resumed the restart, and its
  ORF-gated initial End-of-RIB went out before the gated table, so the peer
  dropped the routes it kept. A reconnect from the address now becomes the
  same neighbor once an OPEN from the same AS validates, without a second
  `PEER_ADDED`. An ordinary failed reconnect that never reaches Established
  leaves the retention unchanged. An administrative reset or BFD Down can
  still purge the routes rustbgpd retains before Established if the reconnect
  has already resumed the old neighbor identity. A neighbor that never
  returns is deleted, with `PEER_REMOVED`, once both retentions lapse.
  Retention checks share one RIB query and never wait in the peer manager.
  At the limit, a neighbor kept only while it may hold our routes gives its
  slot to a new address. Removing its range, a rollback
  without the range, or a static neighbor at the address still deletes it,
  and a staged transaction's ranges wait for its commit or rollback.
- A reconnect to a retained dynamic neighbor whose OPEN comes from a
  different AS is a new speaker: it gets a new RIB identity, and the GR or
  LLGR routes retained for the last one, and that one's hold of ours, are
  purged with the old identity. Its counters start afresh; a reconnect from
  the same AS continues them.
- An interface-only neighbor's binding retirement no longer forgets that the
  ended session may still hold our routes stale, so a rebind to the same
  endpoint keeps its ORF-gated End-of-RIB behind the table.
- Bound the RIB actor's work for one received EVPN UPDATE on a route
  reflector. The UPDATE's private EVPN fanout to every receiving peer now
  pauses at a peer boundary once it has used its 25 ms share and resumes on
  the next actor turn, before any later UPDATE is applied; while any receiver
  is in an owned EVPN update group the fanout still runs in one step.
  Previously, peers that learn the same table resized their advertised EVPN
  tables in the same step: with 75 clients learning 37,500 EVPN routes one
  step held the actor for about 300 ms, and with 150 clients learning 75,000
  routes for about 1.2 s.
- Answer `/readyz` during private EVPN route distribution. One received EVPN
  UPDATE is committed to every receiving peer's Adj-RIB-Out in a single RIB
  actor step, and receivers that learn the same table resize their EVPN route
  maps in the same step. With 75 route-reflector clients learning 37,500 EVPN
  routes, one step held the actor for over 300 ms and `/readyz` returned 503
  (`rib_timeout`) during initial load. The readiness lane is now served at each
  receiver boundary, as VPN and unicast distribution already do.
- During Graceful Restart selection deferral, `ExplainAdvertisedRoute` no
  longer reports `selection_deferred` for an RTBH route admitted before the
  hold whose injection has since become ordinary. Deferral lets that route's
  withdrawal go out; while the withdrawal waits on the session writer,
  explain now describes the pending export instead of claiming the peer
  keeps the row until release.
- An identical FlowSpec re-add through `AddFlowSpec`, `AddLeasedFlowSpec` or
  `AddGuardedFlowSpec` returns `UNCHANGED` without re-inserting or
  re-selecting the rule, as unicast injection already did. With FlowSpec
  validation disabled, each such re-add previously rescanned every FlowSpec
  row, so a controller reconciling N rules did O(N²) work in the RIB actor.
  Leased re-adds still join and extend the owner's lease, and nothing is sent
  to peers in either case.
- During Graceful Restart selection deferral, an ordinary injected unicast
  route that a peer already held before the hold now reads back as
  `COMMITTED` in `ListPathExportDispositions`, and `ExplainAdvertisedRoute`
  explains that frozen row in every export mode instead of `no_best_route`,
  a candidate-less ORR or per-client result, or a denied RTBH sibling. A
  route not yet admitted, or changed since, still reports
  `selection_deferred`; explain reports such a change as deferred rather
  than as a pending announcement or a denial. When a held receiver's
  recovery proof is refused, an export-policy change that denies a
  still-injected RTBH route now withdraws it, as delete, expiry and
  BLACKHOLE removal already did; an RTBH path that only moves to another
  Add-Path rank stays advertised. See the
  [injection contract](docs/reference/api.md#unicast-injection-contract).
- Bound the table resizes that can land inside one UPDATE while a full table
  is learned in other families too. The selected unicast, labeled-unicast and
  EVPN route maps, the received labeled-unicast key index, the per-route
  advertised next-hop overrides and the global attribute intern set now split
  into 16 hash shards past 16,384 entries, as the VPN maps already did, so a
  resize rehashes one shard instead of the whole table. Previously one insert
  near a million unicast prefixes rehashed the whole selected-route map and
  held the RIB actor for that time.
- Withdraw an RTBH or host route deleted during a graceful-restart selection
  hold from a GR-capable peer whose session ended cleanly before the hold
  armed, once its new session is caught up. Previously the peer kept the
  deleted route as stale until End-of-RIB reached it or its own stale-route
  timer expired, when its new session had not sent its table and End-of-RIB
  before the hold armed. A deleted route whose prefix still has another
  candidate follows the [GR-helper RTBH limitation](docs/reference/known-issues.md#open-issues);
  selection release is not a withdrawal deadline.
- Withdraw an RTBH or host route that a GR-capable peer kept stale across a
  clean session end while replay grace holds our End-of-RIB toward it, even
  after the selection hold released or when the session ended outside any
  hold. Previously the peer could keep a route deleted while the session was
  down until End-of-RIB reached it or its own stale-route timer expired. A
  deleted route whose prefix still has another candidate follows the
  [GR-helper RTBH limitation](docs/reference/known-issues.md#open-issues).
  The grace window's end is not a withdrawal deadline: an ORF hold, a queued
  refresh, or outbound backpressure can extend the wait for End-of-RIB.
- Withdraw an RTBH or host route deleted during a graceful-restart selection
  hold from a GR-capable peer whose session ended cleanly, once its new
  session has resent its table. Previously the peer kept the deleted route as
  stale until End-of-RIB reached it or its own stale-route timer expired. A
  deleted route whose prefix still has another candidate can remain until a
  replacement reaches the same key, End-of-RIB reaches the peer, or its
  stale-route timer expires. Selection release is not a withdrawal deadline;
  see the [GR-helper RTBH limitation](docs/reference/known-issues.md#open-issues).
- Service RIB readiness queries throughout graceful-restart entry, End-of-RIB
  stale resolution (from both the GR and the LLGR phase) and GR expiry
  without LLGR. Marking, clearing and purging retained routes, re-selection,
  distribution and attribute reclamation now run under the same readiness
  owner as LLGR promotion and expiry, instead of holding readiness until the
  whole table had been walked.
- Keep `GetHealth` (and so `rbgp doctor`'s `daemon.healthy` check) inside its
  200 ms deadline on a CPU-starved daemon right after a reload. `GetHealth`
  counted Established peers by sending a state query to every session and
  joining the replies. With 1,000 route-server clients on four threads, the
  task joining those replies could still be waiting when the deadline passed,
  up to two seconds after a reload settled, and the RPC failed with
  `peer manager probe timed out (200ms deadline)`. Each session now publishes
  whether it is Established on every FSM transition and clears it when it
  ends, and the peer manager counts from that published state without querying
  any session. The deadline is unchanged.
- Use one 200 ms deadline for the core probes in `GetHealth` (and so
  `rbgp doctor`'s `daemon.healthy` check) and `/readyz` while sessions deliver
  a reload's new exports. Previously `GetHealth` queried each session through
  the peer manager, delaying readiness pings behind that work, and the RIB
  probe waited for the peer-manager probe before starting. The two core
  probes now run concurrently under the shared deadline.
- When Graceful Restart selection deferral starts, an Add-Path receiver
  that already holds an RTBH path and an ordinary path for one prefix keeps
  both at their path IDs. Previously the RTBH path was renumbered in one
  update whose withdrawal went out before its re-announcement, briefly
  leaving the prefix without a blackhole, and the ordinary path was
  overwritten before selection resumed. During the hold, Add-Path path IDs
  stay put; a new RTBH path reuses a departing path's ID or, at the send
  limit, takes over a held ordinary path's ID.
- Prevent debug daemon worker stack exhaustion during inbound session
  establishment by keeping owned policy-change state out of the command
  dispatcher.
- Reloading `local_ipv6_nexthop` avoids a second table encode when only an
  IPv6-unicast unlock needs exporting. Changes affecting already-sendable
  routes, including scoped IPv4 Extended Next Hop, still refresh them.
- Bound the actor stall when one receiver's advertised EVPN or labeled-unicast
  table grows past about 115k routes. The table now splits into shards instead
  of rehashing every route inside one insert. The worst single insert at 1M
  routes falls from about 190 ms to about 26 ms. Smaller tables keep their
  previous layout and memory use.
- Service RIB readiness queries throughout LLGR stale-time expiry: the purge,
  selection, distribution, ORR rebuild and attribute reclamation now run under
  the same readiness owner as LLGR promotion, instead of holding readiness
  until the whole sweep finished. This covers Add-Path path-list scans while
  removing many paths of one prefix, the selection sets of FlowSpec, EVPN,
  BGP-LS, VPN, labeled-unicast and RT-Constrain recomputes, and RT-Constrain
  membership matching when a re-established VPN group member's membership is
  rebuilt.
- Service RIB readiness queries throughout LLGR promotion, non-LLGR family
  cleanup, selection and attribute reclamation. Bound local stale-tag growth
  by hash shard and reserve affected-route inventories before filling them,
  while preserving route counts, local community ownership and family timers.
  When ORR is configured, the BGP-LS topology rebuild, SPF and replaced-state
  cleanup also service readiness queries.
- Skip shared wire-payload construction for a memberless export-policy
  destination during churn. Its staged routes and reconciliation journal
  remain current for the later transition, without changing actor scheduling
  or reply deadlines.
- An Address-Prefix ORF update with When-to-refresh `DEFER` no longer lifts
  the RFC 5291 §6 initial-advertisement gate. Only a plain ROUTE-REFRESH or an
  `IMMEDIATE` ORF opens a gated family, so selection release and outbound
  churn no longer send a table the peer has not asked for.
- A family withheld from an ORF peer now gets its empty End-of-RIB at
  selection release instead of waiting for that family's ROUTE-REFRESH. When
  a withheld ORF-gated family becomes sendable on a fresh non-GR peer, the
  empty End-of-RIB queued at session start is the only initial marker, however
  full the outbound queue was; the table follows the peer's refresh.
- Hold an Address Prefix ORF family's initial End-of-RIB behind its gated
  table toward a peer whose previous session advertised Graceful Restart, so
  it does not delete the routes it kept stale from that session before the
  peer's ROUTE-REFRESH brings them back. Previously the End-of-RIB went out at
  once and the peer dropped every stale route of the family, RTBH routes
  included, until the filtered table arrived. Peers that are neither GR
  restarters nor possible stale-route holders keep immediate End-of-RIB
  unless another hold applies.
- Keep each pending initial End-of-RIB behind its own ORF-gated table during
  selection release and dirty recovery. A refresh or recovery for another
  address family no longer completes it early.
- Keep an owed initial End-of-RIB behind its family's ORF gate when a
  negotiated family becomes sendable during selection or replay grace.
  Its own ROUTE-REFRESH sends the table before completing that family.
- Service RIB readiness queries while installing outbound prefix limits on
  existing update-group members. The admitted-prefix inventory reserves its
  family capacity before filling and releases old entries between checkpoints,
  preserving the existing advertised routes and prefix accounting.
- Export-policy reloads refresh each member's retained policy-rejection
  history from the smaller of the reload scope and that history, instead of
  probing every table prefix once per member. A dirty resync now revisits
  prefixes with retained rejection history, so a denied route withdrawn while
  its target's resync waited on a full channel, or while its send failed,
  emits a new `PolicyFiltered` event when it is denied again. A prefix with
  one retained denial no longer allocates a set.
- Clean incremental distribution again runs synchronously and opens a RIB
  readiness owner only for members with replay or policy-rejection work.
  Readiness queries served during clean ingest are recorded under the
  `actor_loop` seam of `bgp_rib_readiness_query_wait_seconds` again, rather
  than `policy_transition_fence`.
- Bound temporary export-policy rejection inventories by candidate identities
  during initial export, refresh, incremental distribution and policy replay.
  Dedicated RIB readiness queries can run between candidate transfers, set
  rebuilds and cleanup while route counts and rejected-path events stay exact.
- Avoid rescanning unrelated export-policy rejections when individual routes
  change, while preserving rejection events and their source/path identities.
- Keep advertised counts and listings accurate across late graceful-restart
  activation for private peers, and preserve old withdrawal ownership when
  recovery proof allocation is refused.
- Release the outbound updates still queued for a session when it goes down
  through the same paced release as its active update, one slice per step on
  a separate task. Before, the teardown dropped the whole queue in one
  session turn, so a slow peer left holding the last reference to a queued
  full-table inventory freed every route at once. The close drain keeps its
  250 ms budget, and the queued updates are still discarded unsent. The
  paced release now also covers FlowSpec, BGP-LS and RT-Constrain payloads
  and OTC-blocked routes, which were previously freed in one step after the
  last slice.
- When a held receiver's Graceful Restart recovery proof is refused,
  deleting the higher-ranked of two Add-Path RTBH paths on one prefix now
  withdraws the deleted path immediately instead of leaving it advertised
  until selection resumes. The surviving RTBH path stays on its existing
  path ID until release. A single-best RTBH replacement still keeps the
  previous route advertised, so the prefix is never left without a
  blackhole.
- During a GR selection hold, a private receiver whose recovery proof was
  refused in the same retry that advertised an RTBH route now counts that
  route. Its advertised count, the prefix limiter and the public advertised
  counts no longer report one row short for the rest of the hold, and an
  RTBH route deleted through the API is withdrawn inside the hold instead of
  dropping traffic until the hold released.
- Build the release tarballs and the `.deb` and `.rpm` packages from the
  shipped packages only (`rustbgpd`, `rbgp`, `rs-config-render`,
  `birdwatcher-adapter`) instead of the whole workspace. The workspace build
  also selected the scale benchmark harnesses, and Cargo feature unification
  compiled the shipped daemon with the RIB's benchmark instrumentation. A
  release gate and a pull-request check now fail if the release build
  resolves the `bench-internals` feature for any package.
- A SIGHUP reload or config transaction that keeps every configured neighbor
  and starts no session no longer waits for a RIB acknowledgement before it
  settles. That acknowledgement queued behind the reload's own post-commit
  export work: in a 200-peer, 100,000-prefix policy reload it held settlement
  for 34–46 ms after `config reload complete`, and larger tables queue more
  work ahead of it. Reloads that add, remove or re-key a neighbor, or start a
  session, still wait for the RIB.
- Remove deleted, expired or BLACKHOLE-demoted RTBH advertisements during
  Graceful Restart selection deferral even when recovery-proof allocation
  fails. Other pending advertisements and End-of-RIB remain held. If
  incomplete Add-Path state cannot prove the last path at a prefix left,
  outbound capacity remains unknown until recovery completes.
- Config diagnostics identify an IPv6 link-local neighbor by interface and
  point at the matching record when neighbors share an address.
- Service RIB readiness while retaining selection-deferral identities for all
  route families, including EVPN and RT-Constrain. Sharded identity storage
  bounds each insertion's resize work while preserving duplicate accounting,
  retained-key limits, overflow fallback and family release ordering.
- Release a completed or torn-down unicast, VPN or EVPN update-group payload
  in bounded batches on the session that holds its last reference, instead of
  dropping the whole inventory in one session turn. Members completing at
  the same moment hand the inventory to exactly one of them. A session that
  shuts down or is removed hands what remains to a separate paced release, so
  its exit neither waits for nor performs the whole drop. At about one
  million routes the single drop measured up to about 60 ms (unicast) and
  96 ms (VPN) when the payload owned its attribute sets.
- Expire graceful-restart, long-lived graceful-restart, enhanced
  route-refresh, ORF and RT-Constrain End-of-RIB and conditional
  advertisement timers one deadline at a time. When the work queued at one
  peer's deadline took long enough to drain that a second peer's later
  deadline passed, the second peer was expired in the same turn, before its
  own End-of-RIB, re-advertisement or ROUTE-REFRESH queued ahead of its
  deadline was processed. The peer's routes were then withdrawn and
  announced again, or an End-of-RIB went out ahead of its table. A timer
  now expires only the deadlines that had passed when it was first seen
  due, once the work queued by then drains; a later deadline drains the
  work queued when it is first seen due before it expires.
- Avoid scanning every admitted sibling when a unicast Add-Path initial
  table inserts increasing path IDs. Existing route and next-hop-action
  identities remain exact through replacement, withdrawal and slot reuse.
- Bound hash-table growth in update-group source attributes, runner-up routes,
  policy-denial residue, export memoization and policy-transition inventories.
  Route storage in Adj-RIB-In, Adj-RIB-Out and update-group tables now grows
  in fixed segments instead of copying the whole table when it doubles; at
  full-table size each copy stalled the RIB actor. This matters most for a
  group whose members are up before the feed arrives.
  Regroup snapshots reserve next-hop override storage sized to the overrides
  they can hold, and VPN denial updates visit the changed keys instead of
  scanning all denials.
- Bound the queue from Router Advertisement discovery to the neighbor owner.
  While the owner was busy, a link that kept changing its advertising
  sources queued one event per change without limit. The queue now holds,
  per interface, the latest binding change and the latest conflict with the
  number of conflicts it stands for, served in turn, so a conflict can
  arrive ahead of a binding change queued between two conflicts. Coalesced
  conflicts report the latest addresses, and every conflict discovery
  raises is delivered. `bgp_unnumbered_ra_conflicts_total` is exact while
  the peer manager keeps up. If it falls behind by more than a candidate
  lifetime, a foreign router's first binding beside an Established peer
  learned from an inbound connection can be replaced before delivery and go
  uncounted. Learned and expired candidates are no longer queued:
  discovery logs them itself, so those two log lines now come from the
  `rustbgpd::ra_discovery::runtime` target.
- Bound two per-session queues that a peer could grow. A connection whose
  peer stopped reading queued one ROUTE-REFRESH request per max-prefix
  block episode that ended, with no limit when `send_hold_time = 0`. It now
  queues at most one request per address family; a later request for a
  family whose request is still queued is not sent again. A peer moving
  across a max-prefix warning threshold while the peer manager was busy
  queued one notification per crossing. Each scope now queues one, which
  carries the crossing count, and the peer manager publishes one
  `MaxPrefixWarning` event for it whose reason gives that count.
  `bgp_max_prefix_warning_total` still counts every crossing.

### Documentation

- Correct the benchmark overview's default Cargo build membership and
  distinguish it from release tarball and container image contents.
- Clarify that Graceful Restart hold expiry does not guarantee End-of-RIB
  delivery or remote RTBH removal, and align the stable health description
  with published Established-state counting.

### Upgrade notes

- The release tarball, `.deb` and `.rpm` binaries of 0.74.0 through 0.80.1
  were built with the RIB and transport benchmark instrumentation enabled.
  Those daemons run extra bookkeeping during RIB replacement work and log
  additional INFO lines from it, such as `replacement readiness scope
  finished` and `replacement capacity maximum`. Upgrade to a release built
  without it. The container image was built from the shipped packages only
  and is unaffected.
- `.rpol` `remove community *` now keeps standard communities in the RFC 1997
  well-known range, `65535:0` through `65535:65535`: `NO_EXPORT`,
  `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED`, `NOPEER`, `BLACKHOLE`,
  `GRACEFUL_SHUTDOWN` and the rest. Previously it removed them, so the replace
  idiom `remove community *; add community X` dropped `NO_EXPORT` and could
  advertise a route beyond the scope its sender set. IOS-XR RPL `delete
  community all` also keeps well-known communities. A policy that relied on
  the scrub to remove a well-known value must now name it, for example
  `remove community BLACKHOLE`; `for c in route.communities { remove
  community c }` still removes every value. The `removes community *` test
  assertion now checks only the values outside that range. `remove
  large-community *:*:*` and `remove ext-community *` are unchanged.
  [Actions](docs/reference/rpol-language.md#actions) has the details.
- Controllers adopting the guarded FlowSpec methods treat
  `DEADLINE_EXCEEDED`, `UNAVAILABLE` or a dropped connection as an unknown
  outcome and resolve it by reading the admission revision back, never by
  retrying through the leased or unleased methods.
- During Graceful Restart selection deferral after a planned restart,
  `ListFlowSpecRoutes` reads a FlowSpec rule re-injected through `AddFlowSpec`
  or `AddLeasedFlowSpec` as `selected: true`, and
  `ListFlowSpecExportDispositions` reports it `COMMITTED` rather than
  `PENDING`/`selection_deferred`.
- Outbound unicast Add-Path path IDs now stay with a path while it is sent
  instead of following rank order. Advertised-route readback and best-path
  explain show these IDs, so path ID 1 is no longer always the best path.
- `GetHealth` `active_peers` counts a session that is Established but busy
  writing exports, even when its `ListNeighbors` observation is unavailable.
  It previously excluded a session that did not answer its state query within
  100 ms, so the count could dip during a reload.
- Every End-of-RIB held for an ORF-gated table now has a 60-second ORF hold
  cap. At that cap, a family for which no plain ROUTE-REFRESH or IMMEDIATE ORF
  request has arrived releases its marker to the ordinary pending queue.
  Selection deferral or replay grace may still hold it. A family whose table
  refresh is already queued keeps its marker behind that refresh's table, even
  past the cap. Queued updates and pending resynchronization can delay
  transmission after every hold ends, so the cap is not a deadline for
  End-of-RIB delivery or remote stale-route removal. See the
  [GR-helper RTBH limitation](docs/reference/known-issues.md#open-issues).
- A RIB actor turn of 200 ms or longer now logs a `slow RIB actor turn` WARN,
  at most once per 10 seconds. The per-kind p50 and p99 of
  `bgp_rib_actor_turn_duration_seconds{kind}` show which message kind holds
  the actor, for example serial peer-down teardown, without matching log
  timestamps.
- Embedders of the published crates: `rustbgpd-wire` 0.27.0 decodes path
  attribute 25 as `Ipv6ExtendedCommunities` or
  `Ipv6ExtendedCommunitiesPartial` where 0.26 returned `Unknown`, and adds
  `FlowSpecAction::RedirectToIp`. Both enums are non-exhaustive, but code that
  matches exact decoded variants must account for the new ones.
  `rustbgpd-fsm` 0.14.0 and `rustbgpd-rpki` 0.9.0 move to wire 0.27 with no
  other API change; upgrade the three together.
- This release ships on its per-change regression tests and main CI; no new
  24-hour route-server flagship soak receipt covers it.
- A `MAX_PREFIX_WARNING` session event can stand for several threshold
  crossings when a peer's prefix count moves across the threshold while the
  peer manager is behind. Its reason then ends with `; N threshold crossings
  since the last report`, and its usage, bound and threshold are those of
  the first of them. When the peer manager keeps up, each crossing still
  gets its own event with the reason unchanged.
  `bgp_max_prefix_warning_total` counts every crossing either way.

## [0.80.1] — 2026-10-25

### Fixed

- A burst of route-server client session downs no longer withdraws slowly.
  With `rs_control_communities` enabled, the default for
  `route_server_client`, the RIB checked each departing session's
  withdrawals separately for every remaining client, so concurrent downs
  queued behind one another. In the scale benchmark's flap-storm cell (700
  clients, 400,400 prefixes, 50 clients down at once), withdraw p50 fell
  from about 3.5 s on v0.80.0 to about 0.25 s. Withdrawals now share the
  update-group path unless a withdrawn route carries a control community
  for the client's route-server ASN; those keep the per-client check, so a
  client a route was suppressed toward is still not sent its withdrawal.

## [0.80.0] — 2026-10-24

### Security

- Updated `rustls-webpki` to 0.103.16 for RUSTSEC-2026-0382, which rejects
  certificate paths through distrusted emSign intermediates whose private keys
  are public. `rustbgpd` uses it to verify gRPC mTLS client certificates and
  gNMI dial-out collector certificates, and `rbgp` uses it to verify the
  daemon's gRPC server certificate. Both verify against the operator-configured
  CA bundle, not a bundled root store, so exposure requires a configured trust
  anchor that chains to an emSign root.
- Updated `webpki-roots` and `webpki-root-certs` to 1.0.10 for
  RUSTSEC-2026-0381 and RUSTSEC-2026-0383, which remove the `emSign ECC Root
  CA - G3` root. Only the `rs-config-render` tool's HTTPS fetches use these
  bundled roots; the `rustbgpd` and `rbgp` binaries do not link them.

### Added

- `[[bmp.collectors]] on_identity_conflict = "exclude"` lets a neighbor whose
  link-local address another BMP-monitored neighbor already holds, on a
  different interface, establish with its session left out of BMP instead of
  being refused. The default, `"refuse"`, keeps the earlier behaviour; any
  refusing collector refuses. An excluded neighbor is reported in
  `NeighborState.bmp_identity_excluded`, `rbgp doctor` (as
  `interface_only.<if>.bmp` for an interface-only neighbor, which also
  reports a learned address refused with `bmp_identity_conflict`) and
  `bgp_bmp_identity_excluded_neighbors`, and admissions are counted in
  `bgp_bmp_identity_conflicts_total{outcome}`. See the
  [configuration reference](docs/reference/configuration.md).
- `ListConditionalAdvertisements` reports each attached neighbor as an
  `attached_neighbors` row, with a bare `peer_address` and the
  `peer_interface` of an IPv6 link-local neighbor. The bare-address
  `attached_peers` list is unchanged and now superseded.
  `rbgp policy conditional-advertisements` shows a link-local neighbor as
  `fe80::1%eth0`, and its `--json` output adds `attached_neighbors` beside
  `attached_peers`.
- `InjectionService.BatchListPathExportDispositions` reads the export
  dispositions of up to 1000 locally injected unicast route keys per paged
  walk. It lists keys in request order, and a key with no local route when
  its page is read appears with `found = false` instead of the call failing
  with `NOT_FOUND`. A page holds at most `page_size` entries: each peer row is
  one, so one key's rows can span several pages. Each entry costs at most one
  export explain. A resumed page returns `ABORTED` when any named key's route
  content or presence, the Established peer set or their export policy
  differs from the first page. A route added and removed again between pages
  is not detected. See
  [batch read-back](docs/reference/api.md#batch-read-back).
- `ListPathExportDispositions` and the batch form take `include_configured`.
  It also lists every managed peer without an Established session, with the
  new disposition `PATH_EXPORT_DISPOSITION_NOT_ESTABLISHED` and reason
  `not_established`, so a controller no longer joins the result with
  `ListNeighbors`. A neighbor added or removed between pages, or a listed peer
  becoming Established, returns `ABORTED`.
- `ListPathExportDispositions` rows carry `deny_validation`: for a
  `policy_denied` row, one `rpki_<state>` or `aspa_<state>` code for each
  validation state the deciding export-policy statement's match tests, so a
  controller can tell a route-origin-validation deny of an RPKI-Invalid
  blackhole from any other policy deny without parsing `detail`. Other rows
  leave it empty. See
  [export read-back](docs/reference/api.md#export-read-back).
- Fast external failover: a directly connected eBGP session now closes as soon
  as the kernel confirms that the interface carrying it lost carrier, went
  administratively down, was removed, or lost the session's local address,
  instead of waiting for the hold timer. A session qualifies only when its own
  connection proves it: the local address is on that interface and the peer is
  inside its connected prefix, or the peer is a link-local neighbor on that
  interface. Multihop, loopback-sourced and iBGP sessions are untouched. The
  stop sends no NOTIFICATION, retains no routes under Graceful Restart or LLGR,
  and the session reconnects normally. A netlink overrun is treated as unknown
  and stops nothing. `fast_external_failover` turns it off per neighbor or peer
  group (hot-applied) or in `[global]` (restart-required); see
  [the configuration reference](docs/reference/configuration.md#fast-external-failover).
  **Operator-visible:** the teardown cause names the interface and reason
  (`fast external failover: interface eth1 (ifindex 4) carrier lost`) in the
  neighbor's last error and the session-lost event, `bgp_session_down_total`
  counts it as `local_no_notification`, and
  `bgp_netlink_subscription_overruns_total` gains the
  `actor="fast_external_failover"` label value.
- Interop leg M126 runs the official FastNetMon Community 1.2.9 package
  against `rustbgpd-gobgp-bridge`, rustbgpd and FRR 10.7.1: a replayed
  attack bans and unbans an IPv4 /32 and an IPv6 /128, which reach FRR with
  BLACKHOLE (65535:666) and a next-hop-self address, through a rustbgpd
  restart, a bridge restart and an unban while rustbgpd is stopped. The
  `rustbgpd:dev` image now includes the bridge binary. See the
  [M126 receipt](tests/interop/m126-fastnetmon-rtbh/README.md).
- [`examples/flowspec-controller/`](examples/flowspec-controller/config.toml)
  is a FlowSpec controller backend profile: border-router neighbors that carry
  only `ipv4_flowspec` / `ipv6_flowspec`, with rules injected over gRPC. From
  the first release that ships it, the v1 upgrade chain archives it beside the
  route-server and route-reflector examples, so a later release that stops
  accepting that configuration fails the archived-fixture parse test.
- `InjectionService.ListFlowSpecExportDispositions` reports the per-peer
  export disposition of one locally injected FlowSpec rule, named by its
  `AddFlowSpec` key, with the rows, reasons, `include_configured`, paging and
  `ABORTED` check of `ListPathExportDispositions`. A received rule with the
  same key never counts as the local rule's export. The RPC is a
  `sensitive_read`, and this new diagnostic RPC is outside v1. See
  [FlowSpec read-back](docs/reference/api.md#flowspec-read-back).
- gNMI `state/peer-as` reports the AS the session negotiated for a neighbor
  with `remote_asn = "external"` or `"internal"`, and omits the leaf while
  that session is not Established, instead of reporting 0. A `SAMPLE`
  subscription deletes the leaf when the session goes down. Numeric neighbors
  are unchanged. See [the gNMI reference](docs/reference/gnmi.md).
- Opt-in planned-restart End-of-RIB grace window: `gr_eor_grace_time` on a
  neighbor or peer group (default off) holds End-of-RIB toward a Graceful
  Restart helper after a marker-backed restart until one deadline fixed at
  daemon start, so injection controllers can replay routes before the helper
  removes its stale copies. Routes and withdrawals keep flowing; every
  End-of-RIB path respects the hold. Release is timer-driven and logged, and
  `bgp_gr_eor_grace_released_total{peer,reason}` counts it with
  `reason="deadline"`. The window closes the observed gap only when replay
  completes before release; see
  [the configuration reference](docs/reference/configuration.md#planned-restart-end-of-rib-grace-window).
  **Operator-visible:** an explicit outbound replay ends in a wire End-of-RIB,
  so it is now refused while the grace window holds that peer's family, as it
  already was during restart selection deferral; retry after the window ends.
- Replay-complete signal for the planned-restart End-of-RIB grace window:
  list injection controllers in `[global] gr_eor_replay_owners`, and each
  calls the new `InjectionService.MarkReplayComplete(owner, incarnation)`
  after it replays its desired state into the current daemon incarnation.
  The held End-of-RIB is released as soon as every listed controller has
  signalled, counted as
  `bgp_gr_eor_grace_released_total{peer,reason="replay_complete"}`; the
  window's deadline still releases it otherwise, with a WARN log naming the
  controllers that never signalled. The signal is ordered behind the
  controller's earlier injections, so the window closes the gap when every
  listed controller signals before the deadline. A stale incarnation is
  `FAILED_PRECONDITION` with `ErrorInfo` reason `INCARNATION_MISMATCH`. The
  RPC is `operator_only` and outside the v1 inventory. An empty list keeps
  the timer-only window.
- `rustbgpd-gobgp-bridge` signals replay complete as `gobgp-bridge` after a
  post-restart reconcile pass finishes without a failure. See
  [the configuration reference](docs/reference/configuration.md#planned-restart-end-of-rib-grace-window).
- `ttl_security` (GTSM, RFC 5082) is accepted on interface-only neighbors.
  When the neighbor binds a learned address, the BGP listener enforces Hop
  Limit 255 on connections from that address on that interface before the
  peer can be matched for inbound, and removes the selector only after that
  endpoint's peer is retired. A connection learned from an inbound SYN gets
  the same check, and active opens send Hop Limit 255. The IPv6 listener
  answers with Hop Limit 255 from startup, or from the reload or config
  transaction that introduces interface-only GTSM, before the neighbor can
  bind, and never lowers it; a GTSM peer that sends no RAs and dials in is
  therefore learned. Turning `ttl_security` on or off reloads as a session
  settings edit, and a deleted neighbor's selector is removed after its peer.
  A connection accepted under a selector that a reload has since turned off
  has its Hop Limit minimum cleared before the new session takes it.
  The selector matches by address and interface, so it never applies to a
  neighbor on another link that shares the address. `ttl_security_hops` above 1 is rejected,
  since the peer is directly connected. See
  [Interface-only neighbors](docs/reference/configuration.md#interface-only-neighbors).
- An interface-only neighbor now also learns its peer's link-local address
  from the peer's BGP connection arriving on its interface, so a peer that
  sends no Router Advertisements (FRR with `no bgp ipv6-auto-ra` and a static
  `neighbor fe80::…%eth1`) establishes instead of waiting for discovery
  indefinitely. The connection is matched by its arrival interface, never by
  address, binds through the same admission check as an RA binding, and is accepted only while the neighbor has no Established
  session ([ADR-0142](docs/adr/0142-interface-only-unnumbered-neighbors.md)).
  **Operator-visible:** a learned connection is no longer dropped as
  `unconfigured`; the log records `unnumbered: peer address learned from an
  inbound connection`. A refused one is still counted in
  `bgp_inbound_connections_dropped_total`, as `notification_backoff` when the
  neighbor's NOTIFICATION reconnect wait holds it and as `unconfigured`
  otherwise, and a connection from a second router on the link is logged
  with reason `multiple_routers_on_link`.
- Interface-only `[[neighbors]]` (`interface` with no `address`) now reload
  live. SIGHUP and config transactions add, delete and edit them, including
  `remote_asn = "external"`/`"internal"` and peer-group membership, and the
  other neighbors keep their sessions. A deleted neighbor's session ends, its
  routes are purged and the learned address it held is released. An edited
  one is rebound under the new settings. The change that adds the first such
  neighbor is refused before any effect without `CAP_NET_RAW`, and removing
  the last one closes the Router Advertisement sockets. `[global.unnumbered]`
  and a neighbor's effective `tcp_mss` stay restart-required. See the
  [reload matrix](docs/reference/reload-matrix.md#interface-only-neighbors).
  **Operator-visible:** `rustbgpd --diff --json` reports
  `interface_only_neighbors_changed` under `reload_applied` and the new
  `unnumbered_changed` under the restart-required keys, and counts a rebound
  interface-only neighbor in `summary.sessions_will_reset`.
- `rbgp doctor` checks interface-only neighbors by interface:
  `interface_only.<if>.discovery` is red for a missing interface, yellow for a
  down link, and yellow with FRR hints (`no bgp ipv6-auto-ra`, `v6only`,
  `router_advertisements = false`) when no peer address has been learned
  after three RA intervals. `interface_only.<if>.multiple_routers` and
  `unnumbered.ra_socket` report a second router on the link and failed
  discovery socket opens. A bound neighbor's session is checked under its
  learned address, and an unbound one is no longer reported as a stuck
  session. See
  [Support bundles with `rbgp doctor`](docs/reference/operations.md#support-bundles-with-rbgp-doctor).
- Interface-only neighbors are labelled `peer="interface:<name>"` in every
  per-peer metric family, with `interface="<name>"` on the identity gauges.
  The value, and the neighbor's counters, carry across a change of learned
  address, carrier loss and interface removal; removing the neighbor's stanza
  removes them. New families: `bgp_unnumbered_peer_address_info{peer,
  interface,address}` (the bound address), `bgp_unnumbered_address_changes_total`,
  `bgp_unnumbered_ra_conflicts_total` (a second router seen on the link, from a
  Router Advertisement or an inbound connection),
  `bgp_unnumbered_ra_dropped_total{reason}` and
  `bgp_unnumbered_ra_socket_open_failures_total`. See
  [Interface-only neighbor metrics](docs/reference/operations.md#interface-only-neighbor-metrics).
  **Operator-visible:** the `PeerAdded` and `PeerRemoved` session events of an
  interface-only neighbor's endpoint end with the reason
  (`peer_address_learned`, `peer_address_changed`, `link_down`,
  `interface_removed` or `session_exited`), and the daemon logs
  `unnumbered: peer address changed` when it binds a new address.
- `AddNeighbor` and `DeleteNeighbor` add and delete interface-only neighbors
  at runtime. An empty `address` with an `interface` names the neighbor, and
  `remote_asn_mode` `EXTERNAL`/`INTERNAL` is carried on the add. A
  `SetPeerGroup` edit that changes an interface-only member's session
  settings rebinds that member instead of being refused, and the new
  `interface` field of `SetNeighborPeerGroup` and `ClearNeighborPeerGroup`
  moves an interface-only neighbor between groups. See
  [interface-only neighbors](docs/reference/api.md#interface-only-neighbors).
  **Operator-visible:** the first interface-only neighbor added without
  `CAP_NET_RAW` or the link monitor returns `FAILED_PRECONDITION` with nothing
  changed. A static link-local add at an interface-only neighbor's learned
  endpoint, its address on the same interface, bound or still reserved,
  returns `ALREADY_EXISTS`. One at that address on another interface is
  accepted unless the pair hits a shared-address restriction, which returns
  `FAILED_PRECONDITION`: `bmp_identity_conflict` while a BMP collector
  refuses identity conflicts, or the name of the address-keyed feature that
  cannot be shared. Deleting an interface-only neighbor's bound peer by address now
  returns `FAILED_PRECONDITION` naming the interface selector, instead of
  asking for a restart. A neighbor `interface` containing whitespace is now
  rejected when the configuration loads, and the RPCs trim the interface they
  are given.
- Interface-only unnumbered neighbors (ADR-0142): a `[[neighbors]]` entry may
  name only an `interface`, with no `address`, as FRR's
  `neighbor swp1 interface remote-as external` does. The daemon learns the
  peer's IPv6 link-local address from the Router Advertisements it sends on
  that link, advertises itself there so the peer can do the same, and opens
  an ordinary scoped link-local session to the learned address. Discovery
  never ends an Established session: a changed address is taken up only after
  the session fails, and the move purges the routes learned from the old
  address. Confirmed carrier loss, admin down or removal of the interface ends
  the session at once without Graceful Restart retention; an operator disable
  or a max-prefix shutdown stays in force across it. `[global.unnumbered]` sets
  `ra_interval_secs` (default 10 s; Router Lifetime is three times it) and
  `router_advertisements = false` to stop sending. See
  [the configuration reference](docs/reference/configuration.md#interface-only-neighbors).
  **Operator-visible:** an interface-only neighbor needs `CAP_NET_RAW`;
  `rustbgpd --check` and startup fail with an error naming it when it is
  missing. Single-hop BFD runs on the learned endpoint, created when an
  address is bound, replaced when it changes and removed when the binding
  ends; strict mode holds BGP until BFD is Up on the current binding.
  Outbound prefix maxima, on the neighbor or its peer group, apply to every
  address learned on the interface, and so does a per-neighbor `log_level`,
  keyed by the session span's `peer=interface:<name>` field. Conditional
  advertisements apply to the learned endpoint, gated from the session's
  first UPDATE. TCP-AO, MD5, GTSM with `ttl_security_hops` above 1,
  multihop BFD and explicit `listen_addresses` are rejected on these
  neighbors. Operator deletion of a discovery-owned peer is refused with
  `FAILED_PRECONDITION`.
- `remote_asn` accepts `"external"` (any ASN except `global.asn`) and
  `"internal"` (`global.asn`) on every static neighbor, in addition to a
  number. Both are checked against the ASN the peer sends in OPEN; a mismatch
  is refused with Bad Peer AS.
- Every injection lease ownership or generation refusal now carries a
  `google.rpc.ErrorInfo` detail (`domain: "rustbgpd"`) whose `reason` tells
  the cases apart: `OWNER_MISMATCH` when another owner holds the key,
  `KEY_UNOWNED` when no owner holds it, and `GENERATION_NOT_LIVE` when
  `RenewLease` is refused. It applies to `AddLeasedPath`,
  `AddLeasedFlowSpec`, `AddPath` and `AddFlowSpec` on an owned key,
  `DeletePath`, `DeleteFlowSpec` and `RenewLease`. The status code stays
  `FAILED_PRECONDITION`; the reason is contract and the message text is not.
  See [leased injection](docs/reference/api.md#leased-injection).
- `InjectionService.ListLeasedKeys` lists the injected keys one lease owner
  holds, as the keys `DeletePath` and `DeleteFlowSpec` take, with each key's
  lease generation and remaining time, paged in a fixed key order. Another
  owner's keys and unowned entries never appear. A controller that restarts
  while the daemon runs can now keep exactly the keys it still wants and
  delete the rest. Each page names the owner's live generation, absent when
  it has no live lease, and a walk that crosses a daemon restart or a new
  generation returns `ABORTED` instead of finishing early. It is a
  `sensitive_read` in the v1 inventory with the rest of the lease
  lifecycle. See [reconcile an owner's keys](docs/reference/api.md#reconcile-an-owners-keys).
- The gRPC API reports the interface of an IPv6 link-local neighbor beside
  its bare `peer_address`: `peer_interface` on `Route`, `RouteSourceIdentity`,
  `PathExportDispositionEntry`, `OrrExplainCandidate`,
  `ExplainBestPathResponse`, `ExplainImportPolicyResponse`,
  `ImportExplainMatch`, `ListRejectedRoutesResponse`, `SessionEvent`,
  `NotificationEvent` and `PolicyEvent`; `peer_interface`,
  `previous_peer_interface` and `target_peer_interface` on `RouteEvent`; and
  `peer_interface` plus `route_peer_interface` on
  `ExplainAdvertisedRouteResponse`. The address and interface together
  identify the neighbor; the interface is empty for numbered neighbors. Route
  rows and route events report the interface recorded when the route was
  learned or the event was recorded, so retained routes and the history of a
  deleted neighbor keep it. See
  [scoped neighbor identity](docs/reference/api.md#scoped-neighbor-identity).
- The gRPC API reports `peer_interface` beside a bare `peer_address` on more
  outputs: `FibRouteStatus`, `BlackholeDiscard`, `DataplaneRouteEvent`,
  `BfdSession`, `BfdSessionEvent`, `PolicyChainStats` and `TcpAoKeyState`, and
  beside `peer` on `TestPolicyDiff` and `TestPolicyRejectedRoute`. The
  interface is empty for numbered neighbors. FIB and blackhole rows take it from the route they
  describe, and FIB owned state keeps it across a restart. `GetBfdSessions`
  with a scoped selector returns only the session on that interface. `rbgp`
  prints these rows' neighbors in the scoped `fe80::1%eth0` form, and the
  birdwatcher adapter example sends the scoped selector for link-local
  neighbors. EVPN, VPN, labeled, RTC, BGP-LS and FlowSpec route entries
  still report a bare address. See
  [scoped neighbor identity](docs/reference/api.md#scoped-neighbor-identity).
- `rbgp policy check` reports compiler-stage finding codes (`lex-error`,
  `parse-error`, `resolve-error`, `typecheck-error`, `lower-error`) and the
  gateable `optional-field-negation` lint for negated equalities that match
  an absent optional field. JSON keys, format version and exit precedence
  are unchanged; consumers selecting all compile errors should use finding
  severity rather than the older generic `compile-error` value.
- The neighbor API carries the configured `remote_asn` mode and the session's
  actual ASN. `NeighborConfig.remote_asn_mode` (`NUMERIC`, `EXTERNAL`,
  `INTERNAL`) round-trips `remote_asn = "external"` and `"internal"`: reads
  report `remote_asn = 0` for a non-numeric mode, and `AddNeighbor` requires
  0 with one. `NegotiatedSessionState.remote_asn` reports the ASN the peer
  sent. Interface-only neighbors are listed by interface, with an empty
  `address`, `learned_peer_address` and `discovery_state`, including before an
  address is bound, and an empty address with an `interface` selects one. See
  the [API reference](docs/reference/api.md#remote-asn-mode-and-the-session-asn).
  **Operator-visible:** `rbgp neighbor <addr> add --remote-asn` accepts
  `external` and `internal`; `rbgp neighbor swp1` selects an interface-only
  neighbor; tables show `swp1 (fe80::2)` (or `swp1 (-)` until bound) and the
  configured mode in the ASN column; detail adds `Learned Address`,
  `Discovery`, and the session ASN beside a non-numeric mode; JSON adds
  `remote_asn_mode`, `learned_peer_address`, `discovery_state` and
  `negotiated_session.remote_asn`.
- The RIB publishes `bgp_rib_outbound_registration_pending_peers`, the number
  of Established sessions that have a live-session record but no outbound
  registration, and `bgp_rib_outbound_registration_pending_oldest_seconds`,
  the age of the oldest such wait measured from its `PeerUp`. The count comes
  from the session records rather than the deferral queue, so a registration
  lost inside the RIB stays visible and keeps ageing.
  **Operator-visible:** `rbgp doctor`'s `peer.<addr>.outbound` advisory
  reports the RIB's count and oldest wait instead of an unknown duration when
  its metrics scrape includes them; it remains a warning. The route-server,
  route-reflector and EVPN route-reflector soak analyzers record the maximum
  sampled age and fail a run above 300 seconds. Readiness does not use the age. See
  [delayed outbound registration](docs/reference/operations.md#delayed-outbound-registration).
- `.rpol` can express the NLNOG "many communities" filter practice.
  `route.communities.len`, `route.large-communities.len` and
  `route.ext-communities.len` are u32 fields usable in comparisons and
  arithmetic, and `remove community *`, `remove large-community *:*:*` and
  `remove ext-community *` remove every arrived value of that kind. The
  counts read only the route, so they never disqualify update-group
  sharing; a strip-all fails the route closed above the attribute's wire
  bound, like `remove large-community GA:*:*`. In-language tests can pin
  the result with `removes community *` and the other two forms. See
  [the language reference](docs/reference/rpol-language.md#routes-that-carry-too-many-communities)
  for the summed (BIRD) and per-kind (OpenBGPD) shapes.

### Changed

- `ControlService.CheckLiveness` now returns the daemon's `incarnation`: a
  random, non-zero value drawn once at start (the same value as a lease
  generation's `incarnation`) that changes on every start. A client that
  probes periodically can tell that the daemon restarted even when no probe
  failed. The field is additive and outside the narrow v1 contract; an older
  daemon reports zero. `rustbgpd-gobgp-bridge` uses it to replay its tracked
  bans after a restart quicker than one liveness probe, which previously
  waited for the next reconcile pass. See the
  [bridge README](tools/gobgp-bridge/README.md#restart-behaviour).
- `rustbgpd-gobgp-bridge` probes the daemon with `CheckLiveness` every half
  second and replays its tracked bans as soon as the daemon answers again
  after an outage, instead of waiting for the next reconcile pass, which
  stays as the backstop. After a planned rustbgpd restart, a Graceful Restart
  helper upstream loses the blackholes for a moment instead of up to one
  reconcile interval; see the
  [bridge README](tools/gobgp-bridge/README.md#restart-behaviour).
- Interface-only neighbors that learn the same link-local address on
  different interfaces may now use different GTSM (`ttl_security`) and
  `log_level` settings, so enabling GTSM on one of several parallel links to
  a device leaves the others up. Each neighbor's GTSM selector
  matches its arrival interface as well as the address, and its log level
  matches its interface label. A static link-local neighbor at the same
  address must still agree with them. See the
  [configuration reference](docs/reference/configuration.md#interface-only-neighbors).
- Interface-only neighbors on different interfaces may now learn the same
  link-local address, for example parallel links to one device that reuses
  its router MAC on every port. While a `[bmp]` collector is configured
  without `on_identity_conflict = "exclude"`, a learned address that another
  neighbor holds is still refused before the session starts, now with reason `bmp_identity_conflict`, and the
  neighbor admitted first keeps its session. The refused neighbor shows the
  reason as its last error in `rbgp neighbor`. See the
  [configuration reference](docs/reference/configuration.md).
- A neighbor's `updates_received` / `updates_sent`, `otc_routes_blocked` and
  `import_policy_routes_permitted` / `import_policy_routes_denied` (API
  `NeighborState`, `rbgp neighbor`, and the gNMI
  `state/messages/{sent,received}/UPDATE` leaves) no longer reset when the session re-establishes. Like `flap_count`,
  `notifications_*` and `messages_*`, they now count for the daemon's lifetime
  per neighbor: a reconfigure keeps them, and only a daemon restart or
  deleting the neighbor clears them. Previously the import-policy totals reset
  on every session-down, and all five restarted at 0 whenever the session
  re-established on a new session actor (an inbound reconnect, for example),
  so their scope depended on which side reconnected. Use `uptime_seconds` and
  `flap_count` to tell sessions apart.
- A neighbor's `export_policy_routes_permitted` / `export_policy_routes_denied`
  (API `NeighborState` and the `rbgp neighbor` Policy Stats block) no longer
  reset when the session goes down. They now count for the daemon's lifetime
  per neighbor, like the import-policy totals: a reconfigure keeps them, and
  only a daemon restart or deleting the neighbor clears them. The totals
  belong to the neighbor (its address, plus the interface for a scoped
  address) rather than to a bare address. With this, every `NeighborState`
  counter is daemon-lifetime per neighbor. The `bgp_policy_routes_total`
  labels are unchanged.
- Under a `RUST_LOG` quieter than `info` (`warn` or `error`), a session's
  events now carry the session's `peer` span fields, such as `peer_addr`,
  `remote_asn`, `peer_group` and an interface-only neighbor's `peer`
  label. This also holds for events a per-peer `log_level` enables on a
  session that was already running when a reload set the level.
  **Operator-visible:** with `warn` or `error`, warn and error events from
  inside a session gain the JSON `span`/`spans` objects and the text
  `peer{…}:` prefix that `info` output already had. Output under the
  default `info` is unchanged.
- Published crates: `rustbgpd-wire` 0.26.0 → 0.26.1, `rustbgpd-fsm` 0.13.0 →
  0.13.1 and `rustbgpd-rpki` 0.8.0 → 0.8.1, all additive within their current
  lines. FSM adds `PeerConfig::remote_asn_external`, the OPEN check behind
  `remote_asn = "external"`: any peer ASN except `local_asn` is accepted, and
  the local ASN is refused with Bad Peer AS. The field defaults to `false`,
  which keeps the existing check. Wire and RPKI change only their rustdoc,
  including the RPKI cache inventory and ASPA verdict contracts. All three
  crates now warn on undocumented public items.
- The RIB now identifies each neighbor by a compact generational handle
  instead of its address, so each stored route is 8 bytes smaller (104 bytes).
  A neighbor keeps its handle across a reconfigure; a deleted and re-added
  neighbor gets a new one, and messages from the deleted neighbor's sessions
  are dropped. The final best-path tie-break compares the peer address, then
  the interface name of a scoped IPv6 link-local neighbor, then the Add-Path
  identifier, so two neighbors on one link-local address select the same
  winner whatever order they were configured or connected in.
  **Operator-visible:** a route-listing page token now names the neighbor's
  handle; a token issued before the neighbor was deleted and re-added is
  rejected as belonging to another scope.
- One IPv6 link-local address may now name a neighbor on each of several
  interfaces, for example `fe80::1` on both `eth0` and `eth1` toward a
  router that uses one MAC on every port. Each neighbor keeps its own
  routes, metrics series, MRT entries, FIB peer-group filtering, policy and
  peer-group changes, transaction plans and RFC 9117 FlowSpec originator. An equal-route tie between them
  is broken by interface name, so the winner does not depend on
  configuration or connection order. Such neighbors may not use BFD, TCP
  MD5 or TCP-AO. When the sharing set includes a static neighbor, they may
  not use differing `log_level` values or differing effective GTSM
  (`ttl_security`, `ttl_security_hops`) settings. A `[bmp]` collector is
  refused while a pair exists unless every `[[bmp.collectors]]` entry sets
  `on_identity_conflict = "exclude"`. See the
  [configuration reference](docs/reference/configuration.md).
- Config diff and transaction plan output names an interface-scoped
  neighbor with its interface: `--diff` text shows `fe80::1%eth0`, the JSON
  `added`, `changed` and `effective_neighbor_impact` rows gain an
  `interface` field for such neighbors, and `update_group_impact` rows read
  `fe80::1%eth0` in `peer`. Rows for numbered neighbors are unchanged.
- Prometheus series for an IPv6 link-local neighbor now carry its scoped
  address as the `peer` label value, for example `peer="fe80::1%eth0"`, in
  every per-peer family: session, RIB, policy, max-prefix, BFD and BMP. The
  scope is always present, even when no other neighbor uses the address.
  Numbered neighbors keep their bare address, and label names are unchanged.
  See [the `peer` label](docs/reference/operations.md#the-peer-label).
- Every gRPC request field that selects a neighbor by address now requires
  the scope of an IPv6 link-local address, as `fe80::1%eth0` or as the bare
  address plus the request's interface field. A bare link-local selector
  returns `INVALID_ARGUMENT` naming the scoped neighbors configured on that
  address, even when only one neighbor uses it; a scope on a numbered address
  is also `INVALID_ARGUMENT`. The scope is part of page-token identity.
  Numbered selectors are unchanged. RFC 4007 permits a default zone; rustbgpd
  deliberately requires the scope so a selector keeps its meaning when another
  neighbor shares the address.
  **Operator-visible:** `rbgp` sends link-local neighbors in scoped form, and
  prints the scoped form from the daemon's interface fields in every unicast
  route view, explanation and route-event view, including the unscoped
  best-route listing and history.
- The ADR-0141 injection lease lifecycle joins the v1 inventory as a whole:
  `AddLeasedPath`, `AddLeasedFlowSpec`, `RenewLease`, `ListInjectionLeases`
  and the new per-owner key listing `ListLeasedKeys`; the `owner` and
  `override_owner` delete fields; and the `injection_owner`,
  `lease_generation` and `lease_remaining_ms` read-back. The first four RPCs
  were outside the v1 inventory in 0.79.0. The contract pins that a renewal
  never resurrects a lease, that a daemon restart invalidates every
  generation, that expiry removes only the expired owner's local intent, that
  a leased add never becomes permanent, and that a key listing crossing a
  restart or a new generation aborts instead of finishing early. Remote
  withdrawal timing and dataplane enforcement stay outside the guarantee. See
  the [v1 contract](docs/reference/v1-stable-contract.md#injection-lease-lifecycle).

### Fixed

- A session promoted from an inbound connection collision now starts with
  the neighbor's current import and export policy, graceful-shutdown setting
  and prefix limits. Previously it kept the values copied when the inbound
  connection was accepted. A policy or knob change made while that
  connection was pending was lost after promotion, and the neighbor was
  exported to and imported from under the old policy, even though the change
  had reported success.
- A connection collision no longer closes a session that reached Established
  while the collision was being resolved. When the peer's higher BGP
  Identifier picked the inbound connection, the outbound session could
  receive the peer's KEEPALIVE before the Cease/7 (Connection Collision
  Resolution) reached it, and was then torn down as the loser. RFC 4271
  §6.8 says an Established connection wins, so that session is now kept and
  the inbound connection is closed instead. The check and the Cease are one
  step in the session's own task.
  **Operator-visible:** after a link flap where both sides dial at once, the
  neighbor establishes once rather than two or three times, and every
  `bgp_session_established_total` increment is matched by a
  `bgp_session_flaps_total` increment when that session ends.
- An administrative stop, reset or daemon shutdown now sends the outbound
  UPDATEs the RIB had already queued for the session before its Cease,
  within the existing close flush budget. Previously updates still waiting
  in the session's queue when the close arrived were dropped, so EVPN
  withdraws that shutdown drains just before closing sessions could miss the
  peer, and a Graceful Restart peer could keep those routes as stale.
- An export-policy deny explained by `ExplainAdvertisedRoute`,
  `rbgp rib --prefix P advertised PEER --explain` or
  `ListPathExportDispositions` now takes its `"<policy>:<term>"` label from
  the evaluation that denied the route. The label previously came from a
  second walk of the policy, so a dataset refresh between the two walks could
  name a different `.rpol` term than the one that decided, beside
  `deny_validation` codes that described the deciding term.
- A paged `ListPathExportDispositions` walk no longer resumes across a change
  that makes its pages disagree. When the route's content changes or the route
  is removed, a peer joins, leaves or flaps out of the Established set, or an
  Established peer's export policy or a dataset it reads changes between
  pages, the next page returns `ABORTED` and the client restarts the walk.
  A dataset refresh that lands while any page is being evaluated also returns
  `ABORTED` for that page, so no page mixes dataset contents.
  Previously a route deleted mid-walk returned the same `NOT_FOUND` as a key
  that never existed, and a session change could skip or repeat a peer.
  Removing the route and restoring identical content between pages leaves the
  walk valid. The page token is now opaque and bound to the route key and
  daemon process: a token for another key, an altered token or one from
  before a restart returns `INVALID_ARGUMENT`. See
  [export read-back](docs/reference/api.md#export-read-back).
- A paged `ListPathExportDispositions`, `BatchListPathExportDispositions` or
  `ListFlowSpecExportDispositions` walk now returns `ABORTED` when a listed
  peer's export settings change between pages without a session reset: its
  outbound prefix limits, an attached conditional advertisement, its peer
  group, its Add-Path send limits, a withheld family becoming exportable,
  its ORF filter or gate, or its session's outbound encoding profile. Before,
  a walk spanning such a reload could mix rows from before and after it.
  Rewriting a setting to its current value does not abort a walk. See
  [export read-back](docs/reference/api.md#export-read-back).
- A FlowSpec numeric component injected as `<>80` was read back as `!=80`
  and one injected as `<>=80` as `?80`, and `DeleteFlowSpec` and
  `AddFlowSpec` rejected both, so a controller could not delete such a rule
  by passing back the components `ListFlowSpecRoutes` returned. The API now
  accepts `!=` as not-equal, and the read-back renders not-equal-or-equal as
  `<>=`.
- Interface-only neighbor policy-chain edits now persist and update the
  selected binding. Mixed peer-group edits wait for live policy convergence
  before reporting success.
- Interface-only neighbors retain late max-prefix shutdowns and lifetime
  counters across binding replacements, and report the retained
  administrative state while unbound. Membership edits preserve unchanged
  hold-downs; duration edits reschedule an armed hold-down when configuration
  changes, including while unbound.
- An interface-only neighbor that loses its Router Advertisement binding while
  its link stays up now releases its last address once nothing retains it.
  While Graceful Restart or LLGR stale routes from the old session remain, the
  neighbor keeps redialing that address and it stays reserved, as before; when
  the stale timer retires them, or at once when the session ended without
  retention, the peer is removed with reason `binding_expired` and another
  link may admit the address
  ([ADR-0142](docs/adr/0142-interface-only-unnumbered-neighbors.md)).
  **Operator-visible:** a silent peer on a link that stays up no longer keeps
  a parallel link to the same device refused after its retained routes are
  gone.
- Report disabled IPv6, missing or unusable link-local addresses, and unsafe
  RA default-route acceptance on neighbor interfaces at startup, during runtime,
  in `--check`, and in local `rbgp doctor` diagnostics. Plain checks remain
  advisory; `--strict` fails on warnings. Count RA/RS send failures by errno
  class and warn once per interface link generation.
- Keep monitoring running interface-only ports after reload, and avoid local
  namespace probes in doctor when the daemon connection is unavailable.
- A static IPv6 link-local neighbor now reconnects after its interface is
  deleted and recreated under the same name. Each outbound connection attempt
  and each inbound match resolves the neighbor's `interface` to its current
  index instead of the index found when the configuration was loaded, a
  configured BFD session moves to the new index (on the link monitor's
  report, or within 5 seconds by interface name when the monitor is not
  running), and routes learned on the
  new session carry the new index as their next-hop scope. Previously the
  session kept dialing the deleted interface's index ("Network is
  unreachable") until a reload or restart. While no interface has the name,
  connection attempts fail and are retried; see
  [scoped neighbor identity](docs/reference/configuration.md#scoped-neighbor-identity).
- Apply link notifications queued during a netlink resync before publishing
  the snapshot. An already queued recovery no longer appears as a transient
  link failure, and another overrun keeps the monitor state unknown until a
  successful resync.
- A per-neighbor or peer-group `log_level` edit applied by SIGHUP now
  reaches sessions that are already running. Before, the reload swapped in
  a new log filter that matched only sessions started after it, and every
  reload dropped the override from running sessions until they restarted.
  A neighbor written with a non-canonical IPv6 address, such as
  `2001:DB8::0002`, now also gets its level.
  **Operator-visible:** the `RUST_LOG` base level and per-peer span
  directives written in `RUST_LOG` behave as before, and are no longer
  reset for running sessions by a reload; JSON and text output are
  unchanged.
- A config transaction whose live policy re-apply failed, and whose restore
  of the sessions it had already changed also failed, reported a clean
  failure and admitted further config mutations while a session could still
  run the candidate policy chain. It now fences as known divergence: a
  confirmed transaction keeps its revert journal, and further mutations are
  refused until restart. A failure whose sessions were all restored still
  rolls back and reports a clean error. See
  [The Settlement Watchdog](docs/how-to/settlement-watchdog.md).
- A neighbor's `flap_count` and `notifications_received` / `notifications_sent`
  (API `NeighborState`, `rbgp neighbor`, and the gNMI `established-transitions`
  leaf) no longer drop back to 0 when a reset session re-establishes on a new
  session, for example after the peer sends a Hard Reset and reconnects
  inbound. Each neighbor now keeps them for the daemon's lifetime, counting
  the same events as `bgp_session_flaps_total` and
  `bgp_notifications_{received,sent}_total`, separately per interface for
  scoped link-local neighbors. A reconfigure keeps them; only a daemon
  restart or deleting the neighbor clears them.
  **Operator-visible:** the Cease 6/7 sent to drop the losing side of a
  connection collision is now also counted in `bgp_notifications_sent_total`.
- A NOTIFICATION is now the final frame rustbgpd writes on a connection. An
  ordinary close (administrative stop or reset, daemon shutdown, a purge
  reset, a collision dump, or an error NOTIFICATION) previously wrote the
  Cease ahead of UPDATEs still queued for the peer and then sent those UPDATEs
  after it. Queued UPDATEs, including the EVPN withdraws shutdown drains
  before closing sessions, are now written first for up to 250 ms from the
  close; anything still queued then is discarded and the NOTIFICATION
  follows, so a slow peer still receives its Cease within the per-peer
  shutdown deadline. The Cease/Out of Resources teardown still discards its
  backlog. A shutdown that gives up on a peer which stopped reading also
  stops that peer's writer.
- A per-neighbor outbound prefix maximum set for one unicast family no
  longer drops the other family's peer-group maximum. Each family now
  resolves on its own: a neighbor with only `max_prefixes_out_ipv4_unicast`
  keeps its group's `max_prefixes_out_ipv6_unicast`, as the commit-confirm
  rollback check already assumed.
  **Operator-visible:** such a neighbor's IPv6 (or IPv4) family is now
  capped by its group instead of unlimited, and a reload that would lower
  that cap below current usage is refused
  ([ADR-0113](docs/adr/0113-outbound-prefix-limits.md)).
- `bgp_peer_outbound_queue_depth` now returns to 0 when a peer's connection
  closes, including after the Cease/Out of Resources teardown or an aborted
  write. It previously kept the last backlog sample, and an administratively
  stopped peer could show a queue that no longer existed.
- A reload or policy edit that changes export policy no longer fails, or
  fail-stops the daemon with exit status 70, when a peer has just
  re-established but the RIB has not finished registering it for outbound
  updates. That window is common after a max-prefix restart on a large table.
  The change now skips the unregistered peer. Its registration installs the
  policy its session accepted, so the peer's first UPDATE already carries the
  new export policy. Dataset-driven export re-evaluation skips such a peer the
  same way. A rollback that finds no registration for a peer whose session
  state it observed now settles cleanly. An unknown session state still fails
  closed.
- An export-policy reload under steady route churn again stages the shared
  destination update group before the RIB transition fence. The RIB advanced
  that unfenced staging only while no UPDATE was queued, so churn that kept
  the queue non-empty could delay it past its 5 s reply deadline. The fenced
  transition then repeated the full staging walk while queued UPDATEs waited
  behind the fence. Queued UPDATEs now keep priority for one 25 ms poll
  budget, after which the staging walk takes its next slice.
- `rs-config-render activate`, `status` and `recover rollback` now bound
  reading an `--rbgp` or strict-checker child's output by the same settle or
  probe deadline as the child itself. A wrapper that exited while a
  background process kept its stdout or stderr open used to hold the tool
  until that process exited; the cut-off read now counts as an invalid probe
  (refused, `recovery_required` or `daemon: invalid`), never as success.
- Preserve the link provenance of Graceful Restart routes when an inbound
  reconnect replaces the session actor, so carrier loss during the new
  handshake purges routes retained from the lost connection. A promoted
  candidate that has already progressed keeps its own retention state.
- Honor planned-restart End-of-RIB grace for interface-only neighbors,
  including a late first binding, without extending the startup deadline.
- Retry failed BFD removal acknowledgements during interface-only neighbor
  deletion and endpoint changes, including a neighbor that never completed
  its first binding. A replacement waits for confirmed cleanup, and a
  deleted neighbor's held operator state does not enter a re-added stanza.
- Scoped EVPN, dataplane and BFD event filters match the recorded interface,
  keeping neighbors on the same link-local address separate. EVPN events
  retain both current and previous interfaces in history and CLI output.
- Event history remains readable for removed scoped neighbors after another
  interface starts using their address. Bare link-local selectors still need
  an explicit interface.
- MRT `TABLE_DUMP_V2` snapshots give each neighbor its own
  `PEER_INDEX_TABLE` entry, so two neighbors on one link-local address are
  written as two entries. Each route references its own neighbor's entry, as
  FRR and GoBGP write them. A snapshot taken before an interface-only neighbor
  learns a new address files that neighbor's routes under the address that
  held them. `rbgp rib --prefix P --explain` names the interface when it
  decides the final tie, for example
  `peer fe80::1%eth0 < fe80::1%eth1 (scope tie-break)`; the reason code stays
  `lower_peer_address`. Explain replies and route pages render the addresses
  their rows were learned on, even when converted after such an address
  change. MRT and BMP output for ordinary peers is unchanged.
- Preserve scoped link-local neighbor identities in MCP peer/rejection listings
  and import, export, and best-path explanations. Doctor now recognizes scoped
  and interface-only metric labels for GTSM advice and keeps each policy event's
  recorded interface in support bundles.
- Outbound prefix-limit messages name a link-local session by its scope.
  This covers a refused lowering, the export explain reason, and the
  limit-reached and recovered log lines. A link-local session appears as
  `fe80::2%swp1`, and an interface-only neighbor as `interface:swp1`,
  instead of the bare address that sessions on several links can share.
  **Operator-visible:** the `peer` value in these messages and log events
  changes for link-local and interface-only sessions; other neighbors still
  appear by address.
- Every emitter of `peer`-labeled series (RIB, session, policy and BFD) now
  passes the neighbor's own value, scoped as `fe80::1%eth0` for an IPv6
  link-local neighbor. Previously a shared map turned a bare link-local
  address into the scoped value of whichever neighbor registered it last.
  When a reload moved a link-local neighbor to another interface, RIB gauge
  and counter writes queued for the old neighbor could land on the
  replacement's series, and counters stayed misattributed until restart.
  `peer` values in steady state are unchanged.
- Policy reads selected by a scoped link-local neighbor (`fe80::1%eth0`) no
  longer return another interface's data when a reload moves that address to
  a different interface while the request is queued. `GetNeighborPolicyChains`,
  `ExplainImportPolicy`, `ListRejectedRoutes`, `TestPolicy` and
  `ComparePolicy` check the scope against the state that supplies the answer
  and return `NOT_FOUND` on a mismatch, as neighbor mutations already did.
  `GetPolicyStats` parses the selector and selects the import row by address
  and interface from one roster snapshot. Numbered selectors are unchanged.
- A scoped selector such as `fe80::3%swp1` now selects the interface-only
  neighbor on `swp1` for any link-local address, bound or not, in
  `GetNeighborState` and the neighbor action RPCs, as ADR-0142 describes.
  Before, it found the neighbor only when the address was the one it had
  learned, so a selector copied from a log line after an address change was
  not found. A neighbor that matches the selector exactly is still selected
  first.
- Daemon shutdown, including fail-stop after a component failure, no longer
  exits before an Established session's Cease/Administrative Shutdown
  NOTIFICATION is written. A session now finishes only after its writer has
  flushed the NOTIFICATION, within the existing per-peer shutdown deadline.
  **Operator-visible:** peers see an administrative shutdown instead of a bare
  TCP close, which a peer could treat as a failure and start Graceful Restart
  retention or wait out its hold timer.

### Documentation

- Document the `CAP_NET_RAW` requirement for interface-only neighbor
  discovery, including when RA sending is disabled. Add an opt-in systemd
  capability drop-in that composes with the dataplane example, while keeping
  the default unit's capability set unchanged.
- Add the dated IPv4 policy-reload proof to the curated interop index
  and link it from the policy quickstart, with its original peer pin
  and scope limits.
- Document RPKI cache inventory and ASPA verdict semantics for embedders, and
  enforce public API documentation in the wire, FSM, and RPKI crates.
- [`SECURITY.md`](SECURITY.md) now accepts vulnerability reports by email
  at `lance@lance0.com` as well as through GitHub private vulnerability
  reporting, and defines a four-level severity scale. A crash, hang or wedged
  RIB caused by BGP peer, RPKI cache or BFD input is High. The 72-hour
  patch-and-release commitment still covers remote crashes and session
  hijacking, and now covers every Critical issue. Other High issues are
  prioritized for the next patch release.
- `.oss-scanner/` holds a build and threat model for automated security
  scanning: an offline-capable image that builds the workspace and fuzz
  targets and runs the test suite as an unprivileged user.
- Clarify that IPv6 unicast over IPv4 eBGP without `local_ipv6_nexthop`
  remains a valid configuration with an export-suppression warning. Plain
  `--check` succeeds with that warning; `--check --strict` fails. Document
  how to validate fixtures that intentionally exercise the suppression.
- Corrected interface-neighbor discovery, single-hop BFD, live peer-group and
  deletion guidance, shared-address GTSM restrictions, scoped policy statistics,
  conditional-advertisement status, and stable interface-neighbor metric labels
  in the operator documentation.

### Upgrade notes

- Update strict ProtoJSON event consumers to accept `peerInterface` and
  `previousPeerInterface` on `EvpnRouteEvent`. These additive fields (protobuf
  numbers 11 and 12) identify the current and previous neighbor's interface.
  Binary protobuf clients remain wire-compatible; ProtoJSON decoders that
  reject unknown fields need updated bindings or unknown-field handling.
- Fast external failover is on by default. Directly connected eBGP sessions
  (static link-local neighbors and numbered single-hop peers on a connected
  subnet) now drop as soon as their link loses carrier, goes down, is removed,
  or loses the session's source address, and their routes are withdrawn rather
  than kept under Graceful Restart. Previously they stayed up until the hold
  timer or BFD expired. A flapping link now flaps those sessions; dampen carrier
  at the link (for example the bond's `downdelay`), or keep the previous
  behavior with `fast_external_failover = false` in `[global]`, a peer group, or
  a neighbor. Such a teardown is counted in `bgp_session_down_total` as
  `local_no_notification`, and `bgp_netlink_subscription_overruns_total`
  gains the `actor="fast_external_failover"` label value.
- `gr_eor_grace_time` is off by default, so a planned restart sends End-of-RIB
  exactly as before. When enabling it, keep the window a few seconds above
  the controller's measured replay time and well below the upstream helper's
  own stale-route limit (FRR 10.7.1 defaults to 360 s, Junos documents 300 s),
  which `--check` cannot see. While End-of-RIB is held, stale routes the
  restarted daemon cannot withdraw (for example a ban lifted during the
  outage) also stay at the upstream until release. An explicit outbound replay
  toward a held peer family is refused until the window ends.
- A neighbor's `updates_received` / `updates_sent`, `otc_routes_blocked`,
  `import_policy_routes_*`, `export_policy_routes_*`, `flap_count` and
  `notifications_*` (API `NeighborState`, `rbgp neighbor` and the matching
  gNMI leaves) now count for the daemon's lifetime per neighbor and no longer
  reset when a session goes down or re-establishes. Tooling that read them as
  per-session values should use `uptime_seconds` and `flap_count` to tell
  sessions apart. `bgp_notifications_sent_total` now also counts the
  Cease 6/7 sent to drop the losing side of a connection collision.
- A neighbor that sets an outbound prefix maximum for only one unicast family
  now inherits its peer group's maximum for the other family instead of being
  unlimited there. A reload that would set that inherited cap below current
  usage is refused.
- A neighbor `interface` value containing whitespace is now rejected when the
  configuration loads.
- Log consumers: under `RUST_LOG=warn` or `error`, events from inside a
  session now carry the JSON `span`/`spans` objects and the text `peer{…}:`
  prefix that `info` output already had. Outbound prefix-limit messages and
  log events name a link-local session as `fe80::2%swp1` and an interface-only
  neighbor as `interface:swp1` in `peer`, instead of the bare address.
- `rbgp policy check` reports compiler-stage finding codes (`lex-error`,
  `parse-error`, `resolve-error`, `typecheck-error`, `lower-error`) where it
  reported `compile-error`. Consumers that select every compile error should
  match on finding severity.
- The config schema's `Neighbor` shape changes, an amendment to the pinned
  pre-v1 stable-surface inventory; the inventory is frozen at the v1.0 tag.
  `address` is no longer in the schema's `required` set (it may be omitted
  only when `interface` is set), and `remote_asn` changes type from an
  integer to an integer or one of the strings `"external"` and `"internal"`.
  Existing configurations stay valid and behave identically. Tools that
  validate configs against
  [the published schema](docs/reference/rustbgpd.schema.json), or that
  read `remote_asn` as an integer, need to accept the new forms.
- `NeighborService` gains additive fields (`NeighborConfig.remote_asn_mode`,
  `NegotiatedSessionState.remote_asn`, `NeighborState.learned_peer_address`
  and `discovery_state`), an amendment to the pinned pre-v1 stable-surface
  inventory. An unset `remote_asn_mode` means `NUMERIC`, so existing clients
  keep their behavior. A neighbor configured with `remote_asn = "external"`
  or `"internal"` reads `remote_asn = 0` with the mode set; read the session's
  ASN from `negotiated_session.remote_asn`. `ListNeighbors` can return
  interface-only neighbors with an empty `config.address`, including rows with
  no session before an address is learned; a client that keys rows on the
  address alone must key on the interface for those rows. `rbgp neighbor ARG`
  treats an argument that is not an IP address as an interface name.
- Configuration that binds one IPv6 link-local address to more than one
  interface, which earlier releases rejected with "not supported in this
  release", is now accepted. BFD, TCP MD5 and TCP-AO on such a pair stay
  refused. Differing `log_level` values or effective GTSM settings are
  refused when the sharing set includes a static neighbor; interface-only
  neighbors sharing a learned address may differ. A `[bmp]` collector is
  refused while such a pair exists unless every `[[bmp.collectors]]` entry
  sets `on_identity_conflict = "exclude"`. Each refusal names the neighbors
  involved.
- Tools that parse config diff or transaction plan output for an
  interface-scoped link-local neighbor see its interface: in the `--diff`
  text, in a new `interface` JSON field on neighbor diff and effective-impact
  rows, and in the `update_group_impact` `peer` value (`fe80::1%eth0`).
- Link-local neighbors' metrics move to new series. A changed `peer` value
  starts a new series in Prometheus, so recording rules, alerts and dashboards
  that select a link-local neighbor by exact value (`peer="fe80::1"`) stop
  matching after the upgrade; change them to the scoped value
  (`peer="fe80::1%eth0"`). `by (peer)` joins between rustbgpd families are
  unaffected, and numbered neighbors' series do not change.
- Bare IPv6 link-local neighbor selectors stop working: a gRPC client that
  sends `fe80::1` as a neighbor address now gets `INVALID_ARGUMENT` and must
  send `fe80::1%eth0` or the structured address and interface. Numbered
  neighbors are unaffected. Page tokens from an earlier daemon expire on
  restart as before.
- New `peer_interface` response fields are additive. Binary protobuf clients
  ignore them; strict ProtoJSON consumers that reject unknown fields must be
  updated before they read responses from this release.
- Session, notification and policy events (`WatchEvents`,
  `ListSessionEvents`, `ListPolicyEvents`) now carry a scoped neighbor's bare
  address in `peer_address`, on the payload and the `BgpEvent` envelope, with
  its interface in the payload's new `peer_interface`. They used to put
  `address%interface` in `peer_address`; a consumer matching that string must
  join the two fields instead. `rbgp` output is unchanged.
- gNMI `Get` and `Subscribe` paths key an IPv6 link-local neighbor as
  `neighbor-address=fe80::1%eth0`, and render that key and the
  `state/neighbor-address` leaf in the same scoped form. A bare link-local
  key is now `INVALID_ARGUMENT`; numbered neighbors are unchanged.

## [0.79.0] — 2026-10-20

### Added

- `rbgp rib delete` and `rbgp flowspec delete` take `--owner <name>` and
  `--override-owner` for entries added under an injection lease, so an
  operator can remove a stuck blackhole or filter whose controller is gone.
  Without them, deleting an owned entry fails with exit status 1, names the
  owner and points at both flags. `rbgp rib` route tables gain a `Lease`
  column, and `rbgp flowspec received 0.0.0.0` lines a `lease` suffix, when
  an entry is owned; `--json` rows gain a `lease` object (`owner`,
  `generation`, `remaining_ms`). Output for unowned entries is unchanged.
- `tools/gobgp-bridge` adds `rustbgpd-gobgp-bridge`, a separate tool outside
  the daemon and the v1 contract. It serves GoBGP v3 `AddPath` with binary
  IPv4 or IPv6 unicast NLRI and attributes on loopback, so RTBH detectors that
  drive GoBGP can announce and withdraw blackholes through rustbgpd's
  injection API without client changes. Other GoBGP methods return
  `UNIMPLEMENTED`. Injected routes do not survive a daemon restart; see the
  [bridge README](tools/gobgp-bridge/README.md) for the supported subset,
  the security warning and restart behaviour.
- `rustbgpd-gobgp-bridge` keeps the bans it has announced in memory and
  re-adds them on a reconcile pass (`--reconcile-interval-secs`, default 30),
  so a rustbgpd restart no longer ends mitigation for detectors that announce
  each ban once. A withdrawal the daemon could not acknowledge is retried on
  each pass and stops the ban from being replayed. The bridge tracks at most
  65,536 paths and refuses new bans beyond that with `RESOURCE_EXHAUSTED`.
  The set does not survive a bridge restart; see the
  [bridge README](tools/gobgp-bridge/README.md#restart-behaviour).
- Owner-scoped leases on injected routes and FlowSpec rules
  ([ADR-0141](docs/adr/0141-injection-owner-lease.md)), so a stopped
  controller's state expires instead of living until the daemon restarts.
  `InjectionService.AddLeasedPath` and `AddLeasedFlowSpec` add under an
  owner's lease and return its generation; `RenewLease` renews it and returns
  `FAILED_PRECONDITION` for a generation that is not live, including one from
  before a restart; `ListInjectionLeases` lists the table. When a lease runs
  out, the daemon withdraws all of the owner's entries in one RIB turn, logs
  a WARN line, and counts it in the new `bgp_injection_lease_expiries_total`
  counter; the new `bgp_injection_leases` gauge reports the owners in the
  table. An unexpected exit of the lease expiry task is a component failure:
  the daemon shuts down and exits 1. `DeletePath` and `DeleteFlowSpec` gain
  `owner` and `override_owner`, and local route and FlowSpec read-back report
  `injection_owner`, `lease_generation` and `lease_remaining_ms`. Unowned
  injection is unchanged. At most 64 owners hold a live lease, each with at
  most 16,384 entries. The new RPCs and fields are outside the v1 inventory
  for now. See [leased injection](docs/reference/api.md#leased-injection).
- `SelectionDeferralFamilyState` carries a canonical `family` label next to
  its numeric `afi`/`safi`, and `rbgp neighbor` JSON and detail output show it.
  The field is empty from an older daemon.
- `InjectionService.AddPath` accepts an unspecified next hop (`0.0.0.0` or
  `::`) as next-hop self, resolved per session at export to the session's
  local address (IPv6: the neighbor's `local_ipv6_nexthop`, else the
  session's local IPv6 address) on eBGP, iBGP and route-server-client
  sessions. This is the default next hop of many RTBH controllers. An IPv6
  route with no local IPv6 next hop on a session is refused for that peer
  with the exact-export reason `missing_ipv6_next_hop` instead of being sent
  with `::`, and `[[fib_tables]]` rejects the route with the new reason
  `next_hop_unspecified`. `AddPathResponse.outcome` reports `CREATED`,
  `REPLACED` or `UNCHANGED` against the previous local route, and
  `DeletePathRequest.allow_missing` returns `OK` with outcome `NOT_PRESENT`
  for an absent route, mirroring the FlowSpec controller contract. The
  [API reference](docs/reference/api.md#unicast-injection-contract)
  documents the contract, restart re-injection and the transports for
  clients without TLS support.
- The [v1 inventory](docs/reference/v1-stable-contract.md) now pins
  `NeighborService.ResetNeighbor` and the everyday command paths:
  `rbgp neighbor add`, `delete`, `enable`, `disable`, `reset`, `refresh-in`
  and `refresh-out`; `rbgp peer-group list`, `get`, `set`, `delete`,
  `attach` and `detach`; `rbgp neighbor-set list`, `get`, `set` and
  `delete`; `rbgp dynamic-neighbor list`, `add` and `delete`; and
  `rbgp policy chain` with its `show`, `set-import`, `set-export`,
  `clear-import` and `clear-export` subcommands.
  **Operator-visible:** `rbgp neighbor <addr> softreset` is now
  `rbgp neighbor <addr> refresh-in`, pairing with `refresh-out` and
  `replay-out`; `softreset` remains accepted as an alias. Its `--json`
  result reports `"action": "refresh_inbound"` (previously `"softreset"`),
  matching `refresh_outbound` and `replay_outbound`.
- `RouteEvent` and `BgpEvent` carry a typed `int64 timestamp_unix_ms`. The
  decimal-string `timestamp` field is still populated but deprecated; new
  clients should read the typed field, which carries the event time at
  millisecond resolution, so it orders events within the same second.
- `rbgp rib add` prints the unicast injection outcome, for example
  `Route 10.99.0.0/24 added (unchanged)`, and `rbgp rib delete` takes
  `--allow-missing`, which exits 0 and prints `Route 10.99.0.0/24 not present`
  for an absent route; without the flag a missing route is still an error.
  The `--json` results of both carry `outcome` (`created`, `replaced`,
  `unchanged`, `deleted`, `not_present`, or `unknown` for an older daemon), as
  `rbgp flowspec add` and `delete` already do. The
  [API reference](docs/reference/api.md#unicast-injection-contract)
  describes the outcomes.
- Each tagged release publishes the exact tagged `proto/rustbgpd.proto` as the
  `rustbgpd.proto` release asset, with a `rustbgpd.proto.sha256` checksum, so
  controllers can pin generated stubs to a daemon release instead of
  hand-vendoring the file. The
  [API reference](docs/reference/api.md#pinning-the-proto-to-a-release) has
  the download, verify and regenerate recipe. Publishing the file promotes no
  alpha field into the v1 contract.
- `InjectionService.ListPathExportDispositions` reports, for one route added
  with `AddPath` and named by its `(prefix, prefix_length, path_id)` key, one
  export disposition per Established peer: committed to the peer's
  Adj-RIB-Out, withheld with a bounded reason (for example
  `family_suppressed:missing_ipv6_next_hop`, `export_policy`,
  `outbound_prefix_limit`, `exact_export_rejected:<reason>` or
  `not_selected`), or pending. A route for the same prefix from another
  source never counts as this route's export, and a committed disposition
  does not mean the peer received the route. Peers are paged in address
  order. The method is a `sensitive_read` and joins the v1 inventory with
  `AddPath` and `DeletePath`. See the
  [export read-back](docs/reference/api.md#export-read-back) reference.

### Changed

- `rbgp` runs on a single-threaded async runtime instead of starting one
  worker thread per host CPU on every invocation, so one-shot commands start
  faster and their startup cost no longer grows with the host's core count.
  Scripts, exporters, and probes that call `rbgp` in a loop benefit most.
- A dirty update-group member that holds an admitted-key recovery proof now
  resyncs with fewer full passes over that proof: the commit reuses the
  pre-send reservation, retention checks skip unused entry lookups, proof keys
  are no longer copied into a temporary prior or the resync's prefix scope
  when the existing fallback already covers a refusal, and proof lookups
  compare addresses as integers. Wire output, withdrawal duties and recovery
  memory are unchanged; full-table mass-dirty recovery spends less RIB-actor
  time per proof-backed member.
- `rustbgpd-gobgp-bridge` now passes a `0.0.0.0` or `::` next hop through as
  next-hop self instead of refusing it, so detectors keep their default next
  hop. Withdrawals use `DeletePath` with `allow_missing`, and the bridge logs
  the daemon's add and delete outcome for each request. See the
  [bridge README](tools/gobgp-bridge/README.md).
- `InboundPrefixLimitState` names each inbound max-prefix bound with `family`
  and `stage`, the labels of the `bgp_max_prefix_*` metrics, instead of a
  single `scope` string (field 1, now reserved by number and name). `family`
  is `aggregate` or a canonical family label, and `stage` is `accepted` or
  `received`. A row now joins its metric series without rebuilding the
  label. The `max_prefix_warning` session event detail, the
  `inbound_prefix_limits[]` rows of `rbgp neighbor --json`, the "Inbound Prefix
  Limits" block of the human detail view, and the `rbgp doctor` check name
  `peer.<address>.inbound_prefix_limit.<family>.<stage>` use the same
  spelling. See the [API reference](docs/reference/api.md).
- Prometheus series that carry an address family now use one `family` label
  with the canonical configuration family labels (`ipv4_unicast`,
  `l2vpn_evpn`, `linkstate`, and so on). The RIB gauges `bgp_rib_prefixes`,
  `bgp_rib_adj_out_prefixes` and `bgp_rib_loc_prefixes` publish one series
  per family instead of per table, so `afi_safi="all"` no longer hides an
  IPv4 + IPv6 unicast sum. The max-prefix series split the old `scope` into
  `family` and `stage` (`accepted` or `received`), so they join the RIB
  gauges with `on(peer, family)`. `bgp_rpki_vrp_count` labels its address
  family `afi`. The old label names and values are not emitted alongside the
  new ones; see the upgrade note for the complete mapping and the
  [operations reference](docs/reference/operations.md) for the series.
  **Operator-visible:** dashboards, alerts and scripts that select or
  aggregate on `afi_safi`, `scope` or `af` must be updated; the shipped
  alert rules and Grafana dashboards are.
- Output now uses one spelling per value, the one configuration uses. The
  gRPC `NeighborConfig.role`, `NeighborState.local_role` and
  `NeighborState.remote_role` report `route_server` and `route_server_client`
  instead of `rs` and `rs-client`, so `rbgp neighbor` shows the same names
  as config, events and the `bgp_role_mismatch_total` labels. An absent Role
  stays an empty string on the API and `none` in that metric. The neighbor
  detail's distribution mode is `single_best`, `add_path` or
  `per_client_best` instead of the kebab-case forms.
  `rbgp rpki verify-path --role` lists `route_server` and
  `route_server_client`. The old spellings stay accepted as input aliases in
  configuration, the gRPC role field and the CLI.
- `rbgp` parser and usage errors (an unknown flag or subcommand, or a missing
  or malformed argument) exit `64` (`EX_USAGE`) instead of `2`, so they no
  longer collide with `2` meaning "changes present" for `config diff` and
  `config plan` or "red checks found" for `doctor`. `--help` and `--version`
  still exit `0`. The [v1 inventory](docs/reference/v1-stable-contract.md)
  now pins the exit codes of `config diff`, `config plan`, `config apply`,
  `config confirm`, `config abort` and `doctor`.
- Policy `set_next_hop` (TOML) and `set next-hop` (`.rpol`) now refuse an
  unspecified (`0.0.0.0`, `::`) or multicast address with an error naming the
  value, at config load, SIGHUP reload, and API policy edits. Such a next hop
  was previously accepted and the route was later dropped from the FIB or
  refused at export. IPv4 and IPv6 link-local addresses remain accepted.
- The v1 inventory now lists a route-server and route-reflector metric floor
  under `metrics.stable_series`: 27 series covering session state, prefixes per
  canonical family, max-prefix, RPKI, reload outcome, readiness and export
  family suppression. The check
  compares each series' name, type and labels with its registration, and its
  pinned label values with production call sites. Series that expose RIB
  actor, scheduler, update-group and recovery internals are now classified as
  diagnostic under `metrics.diagnostic_series`, and carry no v1 compatibility
  promise. See the [v1 contract](docs/reference/v1-stable-contract.md).
- The unicast max-prefix bounds now use the canonical family label like
  every other family bound: `max_prefixes_ipv4_unicast`,
  `max_prefixes_ipv6_unicast`, `max_prefixes_received_ipv4_unicast`,
  `max_prefixes_received_ipv6_unicast`, `max_prefixes_out_ipv4_unicast` and
  `max_prefixes_out_ipv6_unicast`. `rs-config-render`, the CLI config
  importers, `rbgp config diff` output and configs the daemon writes back use
  the new names, and the render receipt reports per-client limits under them.
- Every config key that `rs-config-render` writes is now in the
  [v1 stable surface](docs/reference/v1-stable-contract.md): the four
  unicast accepted and pre-policy bounds above, `max_prefix_action`,
  `max_prefix_restart_seconds`, `next_hop_ownership`,
  `rs_control_communities` and `interpret_rfc1997` on neighbors and peer
  groups, and `honor_blackhole` and `listen_addresses` under `[global]`.
  `listen_addresses` was alpha. The `max_prefixes` reference now states that
  a crossed aggregate bound applies `max_prefix_action`, so under `"warning"`
  it logs instead of tearing the session down.
- The [v1 inventory](docs/reference/v1-stable-contract.md) no longer pins
  the alpha TCP-AO neighbor fields (`tcp_ao`, `tcp_ao_health`, the generation
  fields, `tcp_ao_rotation_phase`, `tcp_ao_rotation_error`), the update-group
  diagnostics (`update_group`, `update_group_recovery_fallback`,
  `prefixes_sent_pending`, `selection_deferral.waiter_session_id`) or the
  unversioned `DiffRuntimeConfigResponse.diff_json` document; they are now
  explicitly unstable, in the protobuf and in the neighbor-detail JSON floor.
  `authentication` stays stable. Inventory role families use the canonical
  configuration labels (`linkstate`, `linkstate_vpn`, `l3vpn_ipv4_unicast`,
  `l3vpn_ipv6_unicast`), and the stable-surface checker rejects any other.
- The shipped route-server hygiene no longer carries an AS_SET reject term.
  `examples/route-server/hygiene.rpol`, and the `policy/rs-hygiene.rpol` and
  IXP Manager-mode `policy/ixp-hygiene.rpol` that `rs-config-render`
  generates, dropped `reject-as-set` and its in-language test. The daemon
  already treats an UPDATE whose AS_PATH or AS4_PATH carries an AS_SET or
  AS_CONFED_SET as withdrawn when it decodes it (RFC 9774), so no received
  route could match the term.
  **Operator-visible:** regenerated hygiene files lose that term and test.
  `rbgp policy explain` names no deciding term for an AS_SET announcement;
  `rbgp rib received <member> --rejected` lists it with reason
  `treat_as_withdraw`, and
  `bgp_update_malformed_causes_total{reason="as_set_prohibited"}` counts it.
  The [route-server cookbook](docs/cookbook/route-server.md)
  troubleshooting text now says so.
- The [v1 FlowSpec controller inventory](docs/reference/v1-stable-contract.md#flowspec-controller-boundary)
  now pins `FlowSpecAction.traffic_rate_packets` and
  `FlowSpecTrafficRatePackets`, both on `AddFlowSpec` input and on the typed
  `ListFlowSpecRoutes` read-back. This pins the API shape only and adds no
  forwarding or enforcement guarantee; action communities are still echoed
  raw in `extended_communities`. The `0.ASN:value` read-back of a 4-octet-AS
  redirect whose ASN fits in 16 bits is now documented as RFC 5396 asdot+,
  the spelling that keeps the 4-octet encoding through a read and re-inject.
- `bgp_export_family_suppressed_total{peer,family,reason}` joins the v1
  route-server and route-reflector metric floor, with its current values
  `family="ipv6_unicast"` and `reason="missing_ipv6_next_hop"` pinned. Further
  bounded `family` and `reason` values are additive. Its help text and
  reference now say what it counts: session establishments at which a family
  was withheld, not sessions that withhold it throughout, since a reload that
  supplies `local_ipv6_nexthop` restores export without a session reset. See
  the [v1 contract](docs/reference/v1-stable-contract.md).

### Removed

- Removed the optional durable event history and everything built on it:
  the `[event_history]` config section and its `events.db` store,
  `EventService.SubscribeFromEvent` and `SubscribeFromEventRequest`, the
  envelope field `BgpEvent.event_id` (`RouteEvent.event_id` stays),
  `rbgp events watch --from-event-id`, the `examples/event-bridge` sample,
  and the `event_history_changed` key in config diff JSON. The protobuf
  field numbers and names are reserved. The bounded in-memory session,
  policy, route and EVPN histories behind `ListSessionEvents`,
  `ListPolicyEvents`, `ListRouteEvents` and `ListEvpnEvents`, and the live
  `WatchEvents` stream, are unchanged. The daemon no longer links SQLite.
- Removed the `bgp_event_outbox_committed_total`,
  `bgp_event_outbox_dropped_total`, `bgp_event_outbox_queue_depth`,
  `bgp_event_outbox_db_size_bytes`,
  `bgp_event_outbox_retention_evicted_total`,
  `bgp_event_outbox_latest_event_id`,
  `bgp_event_outbox_open_failures_total`, `bgp_event_outbox_degraded`,
  `bgp_event_outbox_storage_failed` and `bgp_event_outbox_cursor_gap_total`
  metric families, the `BgpEventOutboxDegraded` and
  `BgpEventOutboxStorageFailed` alert rules, and the event outbox panels of
  the overview dashboard.
- Removed the `BGP_EVENT_TYPE_OTC_ROUTE_BLOCKED` event type and its
  `OtcRouteBlockedEvent` payload, which only the durable event history ever
  delivered, together with `rbgp events watch --type otc_route_blocked`.
  The `bgp_otc_routes_blocked_total{peer,reason}` counter, the per-neighbor
  `otc_routes_blocked` count and the OTC log lines are unchanged.
- `NeighborState` no longer carries the per-scope max-prefix scalars
  `effective_max_prefixes`, `effective_max_prefixes_ipv4`,
  `effective_max_prefixes_ipv6`, `max_prefix_headroom`,
  `max_prefix_headroom_ipv4` and `max_prefix_headroom_ipv6` (fields 43–48,
  now reserved by number and name). They duplicated the `aggregate`,
  `ipv4_unicast` and `ipv6_unicast` rows of `inbound_prefix_limits`, which
  report every finite inbound bound for every family. `rbgp neighbor <addr>
  --json` drops the same six keys, and the human detail view drops its
  "Max Prefixes" block in favour of the existing "Inbound Prefix Limits"
  block. `prefixes_received_ipv4` and `prefixes_received_ipv6` are unchanged
  and are now required numbers in the
  [v1 neighbor-detail JSON floor](docs/reference/v1-stable-contract.md).

### Fixed

- A policy chain composed from several `.rpol` units could reference more
  than the 16 datasets one evaluation pins. Every probe of a dataset past
  the 16th failed closed, so routes reaching that term were denied with a
  `dataset-unpinned` evaluation error even when the guard permitted them.
  Config load and reload now refuse such a chain, naming the chain member
  and the dataset count; see
  [External policy datasets](docs/reference/configuration.md#external-policy-datasets-policydatasets).
- `rbgp` prints the canonical configuration family label for every address
  family in event, watch, FlowSpec and RIB output. BGP-LS families now print
  `linkstate` and `linkstate_vpn` instead of `bgp_ls` and `bgp_ls_vpn`, and
  EVPN, L3VPN, labeled-unicast and RT-Constrain families print their labels
  instead of `unknown`. **Operator-visible:** scripts matching `bgp_ls`,
  `bgp_ls_vpn` or `unknown` in `afi_safi` output must match the canonical
  labels.
- gNMI `Subscribe` STREAM/`ON_CHANGE` on the neighbor `session-state` leaf
  now works with the default configuration. It reads the live session-event
  stream instead of requiring the opt-in durable event history, so it no
  longer returns `FAILED_PRECONDITION`, and gNMI dial-out
  `mode = "on_change"` no longer requires `[event_history]` to load. A
  subscriber that falls behind the live stream still gets `DATA_LOSS` and
  resynchronizes from a full snapshot on reconnect.
- A route injected with `AddPath` is now validated against the current RPKI
  VRP table when it is created or replaced, as received routes are. It used to
  stay `NotFound` until the next VRP change covering its prefix, so a
  replacement could lose to a received Valid route, or be denied by an export
  policy that matches on validation, until the cache next updated.
- An eBGP session (other than a route-server client) that negotiates IPv6
  unicast but has no IPv6 next hop to advertise, typically IPv6 unicast over
  IPv4 transport without `local_ipv6_nexthop`, no longer withholds every IPv6
  unicast route silently.
  The session logs one WARN when it establishes and increments the new
  `bgp_export_family_suppressed_total{peer,family,reason}` counter
  (`family="ipv6_unicast"`, `reason="missing_ipv6_next_hop"`), which counts
  session establishments at which the family was withheld, and
  `rustbgpd --check` warns about static neighbors in that shape.
  **Operator-visible:** an injected IPv6 RTBH route toward such a peer still
  returns success from `AddPath`; setting `local_ipv6_nexthop` and reloading
  (SIGHUP or API) exports the IPv6 routes without a session reset. See the
  [next-hop self notes](docs/reference/api.md#next-hop-self).
- An export policy that sets an IPv6 next hop for IPv4 routes toward a peer
  without Extended Next Hop logs one warning per peer per export pass, or one
  per update group (`update_group = true`) when the group shares an encode,
  with the first affected prefix and the route count, instead of one warning
  per route. Exact-export probes no longer log it.
- FlowSpec `ListFlowSpecRoutes` now reports the IPv4-address and 4-octet-AS
  redirect forms (RFC 7674) and traffic-rate-packets as typed `actions`;
  previously they appeared only as raw `extended_communities`. `AddFlowSpec`
  accepts all three redirect forms in `FlowSpecRedirect.route_target`
  (`ASN:value`, `a.b.c.d:value`, or RFC 5396 asdot+ `high.low:value`), where
  it accepted only the 2-octet-AS form, and the new
  `FlowSpecAction.traffic_rate_packets` variant, which the v1 controller
  inventory also pins in this release (see Changed).
  `rbgp flowspec` shows and accepts it as `rate-pps=N`, and now shows both
  rates exactly: a fractional rate such as `rate=0.25` was displayed
  rounded, as `rate=0`, which reads as discard. Action communities
  are still echoed raw in `extended_communities`; see the
  [API reference](docs/reference/api.md#list-flowspec-routes).
  **Operator-visible:** a 4-octet-AS redirect whose ASN fits in 16 bits reads
  back as `0.ASN:value`, and `ASN:value` with an ASN above 65535, previously
  rejected, now selects the 4-octet-AS form.
- An injection lease expiry batch now runs under the same readiness ownership
  as a source peer-down, so `/readyz` keeps answering while a large batch of
  expired owners' routes is withdrawn instead of waiting for the batch to
  finish. Its readiness waits record under the `peer_teardown` seam.
- Reloading `local_ipv6_nexthop` onto an established eBGP session that
  withheld IPv6 unicast for lack of an IPv6 next hop now exports the family
  on the live session: the peer receives the full IPv6 unicast table and an
  End-of-RIB, with no session reset. Previously the family stayed withheld
  until the session reset. The establishment WARN now ends with
  `set local_ipv6_nexthop to export it` instead of advising a reset, and a
  new INFO line, `local_ipv6_nexthop now provides an IPv6 next hop:
  exporting IPv6 unicast`, records the restore. Route-server clients and iBGP
  sessions are unchanged.
  During a session collision, an unlock from the superseded session is kept
  for that session and applied if the registration fails back to it. An
  unlock from a session the RIB no longer tracks is discarded and counted in
  `bgp_rib_stale_session_message_ignored_total` under the new
  `kind="family_sendable"` label.
- The metrics/readiness server thread now reports how it ended: a requested
  stop, an accept-loop exit or panic, or a start failure carrying the runtime
  or thread error. A requested stop is no longer reported as "did not start",
  and a thread panic seen while joining at teardown is logged as a warning.
  **Operator-visible:** the `result` field of `metrics/readiness server exited
  unexpectedly` now reads, for example, `Ok(Exited(Ok(())))` or
  `Ok(StartFailed("metrics/readiness runtime did not start: ..."))`; the
  message, coordinated shutdown and exit status 1 are unchanged.
- A session that negotiates a family but withholds it from export, such as
  eBGP IPv6 unicast with no IPv6 next hop, now sends that family an empty
  End-of-RIB after the initial table. Previously no End-of-RIB was sent for
  the family, so a graceful-restart peer that was restarting waited out its
  full selection deferral timer for it (RFC 4724 §4.1). The marker follows
  the same holds as a sendable family's End-of-RIB, and no route is exported
  in the family.
- `rbgp policy check` no longer keeps a full copy of the file's set and
  regex tables for every member of a test `expect chain [...]`. Each member
  now retains only the entries its policy references, so a test that
  repeats a small policy over a file with many sets, or calls a
  parameterized `route.as-path contains` policy with many distinct
  arguments, no longer grows memory with members × tables. Test verdicts,
  failure messages and coverage output are unchanged.
- `.rpol` `route.as-path contains N`, and any single-ASN `_N_` AS_PATH
  pattern in TOML policy, is now matched by a token scan instead of a
  compiled regex. Each distinct ASN previously compiled its own regex, so
  a policy naming many ASNs could take gigabytes and tens of seconds to
  load (100,000 distinct values: about 3.6 GiB and 23 s in
  `rustbgpd --check`, now about 300 MiB and under a second). Match results
  are unchanged.

### Documentation

- Add a dated 2026-10-19 bgperf2 comparator spot-check to the
  [benchmark page](docs/benchmarks.md#2026-10-19-comparator-spot-check):
  unreleased rustbgpd against BIRD 2.19.3, BIRD 3.3.3 and GoBGP 4.10.0 on
  three of the five import shapes, two runs per cell. Both BIRD lines had a
  lower median total time than rustbgpd at 10 peers × 1,000 prefixes, so the
  v0.68.0 campaign's "lowest median total time in all five shapes" statement
  is now scoped to that 2026-08-30 campaign.
- Add a dated 2026-10-19 bgperf2
  [paired-read rerun](docs/benchmarks.md#2026-10-19-paired-read-rerun):
  unreleased rustbgpd against BIRD 2.19.3, BIRD 3.3.3 and GoBGP 4.10.0 on
  three import shapes, three runs per cell, on a harness revision that pairs
  each monitor sample with the target read that started with it. rustbgpd had
  the lowest median total time in all three shapes on that host, at 10 peers
  × 1,000 prefixes within one sampling step of BIRD 2. The same day's
  spot-check is kept as measured and marked superseded.
- Refresh the IXP S2 reload-stall comparison in the
  [performance summary](docs/perf/README.md) with a 2026-10-19 rerun
  against OpenBGPD 9.3, three processes per daemon on the phased-churner
  `reloadstall` harness. The v0.75.0 campaign's result stays in its receipt.

### Upgrade notes

- API and `rbgp neighbor --json` consumers that read `effective_max_prefixes*`
  or `max_prefix_headroom*` must read `inbound_prefix_limits[]` instead: the
  `stage = "accepted"` row whose `family` is `aggregate`, `ipv4_unicast` or
  `ipv6_unicast` carries the same bound as `limit` and the same remaining
  capacity as `headroom`. A missing row means that bound is unlimited, or
  that the peer-session snapshot is stale. `rbgp doctor` and the Birdwatcher
  adapter example now read only the rows, so they no longer recognise a bound
  reported by a daemon older than 0.69.0.
- A configuration that still contains an `[event_history]` section now fails
  to load, at startup and on reload. Delete the section, and delete any
  `events.db` (plus its `-wal` and `-shm` files) left under
  `runtime_state_dir` or the configured `[event_history].path`; the daemon
  no longer reads them. Before upgrading, settle any pending commit-confirm
  transaction with the previous release (`rbgp config confirm <id>` or
  `rbgp config abort <id>`), and never edit its retained prior, whose length,
  file identity and SHA-256 boot recovery checks. If the daemon is upgraded
  while a pending prior still contains `[event_history]`, startup exits 1
  with "v3 commit-confirm boot authority is invalid or unavailable" and
  leaves the locator, pending files and config untouched; reinstall the
  previous release and start it so its boot recovery restores the prior and
  ends the transaction, remove the section, then upgrade again. A
  config-history entry that contains the section cannot be rolled back to.
  Automation that resumed from `SubscribeFromEvent` cursors should, on
  reconnect, open and buffer `WatchEvents` before re-reading state (separate
  RPCs give no atomic handoff), or use a gNMI `Subscribe`, which subscribes
  before its snapshot. Collectors that need a durable record keep using BMP,
  Prometheus and the daemon logs.
- An entry added with `AddLeasedPath` or `AddLeasedFlowSpec` can be replaced
  or deleted only by its owner: an unowned `AddPath`, `AddFlowSpec`,
  `DeletePath` or `DeleteFlowSpec` on it returns `FAILED_PRECONDITION`. To
  remove one by hand, pass `--owner <name>` or `--override-owner` to
  `rbgp rib delete` or `rbgp flowspec delete`, or set `owner` or
  `override_owner` on the gRPC delete. Unowned entries behave as before.
- API and `rbgp neighbor --json` consumers of `inbound_prefix_limits[]` must
  read `family` and `stage` instead of `scope`:
  - `scope = "aggregate"` is `family = "aggregate", stage = "accepted"`.
  - `scope = "ipv4_unicast"` is `family = "ipv4_unicast", stage = "accepted"`.
  - `scope = "ipv4_unicast_received"` is `family = "ipv4_unicast",
    stage = "received"`, and likewise for IPv6.
  - A non-unicast family keeps its label with `stage = "accepted"`.

  Tooling that matches the `max_prefix_warning` event reason or the
  `rbgp doctor` check `peer.<address>.inbound_prefix_limit.<scope>` must match
  `family <family> stage <stage>` and `inbound_prefix_limit.<family>.<stage>`.
- `max_prefixes_ipv4`, `max_prefixes_ipv6`, `max_prefixes_received_ipv4`,
  `max_prefixes_received_ipv6`, `max_prefixes_out_ipv4` and
  `max_prefixes_out_ipv6` are deprecated spellings. Existing configs keep
  parsing with the same meaning, and the JSON Schema still lists them (marked
  deprecated); rename them to the `_unicast` form shown in the
  [configuration reference](docs/reference/configuration.md) at your next
  edit. Setting both spellings of one key in the same table is rejected.
  Tooling that matches the old names in `rbgp config diff` output, daemon
  written config, or the `rs-config-render` receipt (`clients[]` limit
  fields) must switch to the new names.
- Metric family labels were renamed with no compatibility period; update
  every query, recording rule, alert and dashboard that uses them before or
  with the upgrade. Label names:
  `afi_safi` → `family` on `bgp_rib_prefixes`, `bgp_rib_adj_out_prefixes`,
  `bgp_rib_loc_prefixes`, `bgp_route_refresh_in_progress`,
  `bgp_route_refresh_stale_entries`, `bgp_selection_deferral_active`,
  `bgp_selection_deferral_waiters`, `bgp_selection_deferral_releases_total`,
  `bgp_selection_deferral_timeouts_total` and
  `bgp_selection_deferral_ledger_overflows_total`;
  `scope` → `family` plus a new `stage` label on `bgp_max_prefix_usage`,
  `bgp_max_prefix_limit`, `bgp_max_prefix_headroom`,
  `bgp_max_prefix_blocking`, `bgp_max_prefix_blocked_total` and
  `bgp_max_prefix_warning_total`;
  `af` → `afi` on `bgp_rpki_vrp_count` (values `ipv4` and `ipv6` unchanged).
- RIB gauge values (`bgp_rib_prefixes`, `bgp_rib_adj_out_prefixes`,
  `bgp_rib_loc_prefixes`) are now one series per family:
  `all` → `ipv4_unicast` and `ipv6_unicast`;
  `flowspec` → `ipv4_flowspec` and `ipv6_flowspec`; `evpn` → `l2vpn_evpn`;
  `vpn` → `l3vpn_ipv4_unicast` and `l3vpn_ipv6_unicast`;
  `labeled` → `ipv4_labeled_unicast` and `ipv6_labeled_unicast`;
  `bgpls` → `linkstate` and `linkstate_vpn`; `rtc` is unchanged. The old
  `all` value is
  `sum without (family) (bgp_rib_prefixes{family=~"ipv4_unicast|ipv6_unicast"})`.
  `bgp_rib_prefixes` covers `ipv4_unicast`, `ipv6_unicast`, `l2vpn_evpn`,
  `ipv4_flowspec` and `ipv6_flowspec`; the Adj-RIB-Out gauge starts every
  family at 0 for each registered peer.
- Max-prefix values: `scope="aggregate"` →
  `family="aggregate",stage="accepted"`; `scope="ipv4_unicast"` →
  `family="ipv4_unicast",stage="accepted"` (likewise `ipv6_unicast` and every
  non-unicast family);
  `scope="ipv4_unicast_received"` → `family="ipv4_unicast",stage="received"`
  and `scope="ipv6_unicast_received"` →
  `family="ipv6_unicast",stage="received"`.
- BGP-LS family values `bgpls` → `linkstate` and `bgpls_vpn` →
  `linkstate_vpn` on `bgp_exact_export_rejections_total`, the
  route-refresh gauges and the selection-deferral series. Selection-deferral
  and route-refresh series for families with no configuration label, such as
  multicast, report `unsupported`.
- Scripts that match BGP Role or distribution-mode output must use the
  configuration spellings: `route_server` and `route_server_client` rather
  than `rs` and `rs-client`, and `single_best`, `add_path` and
  `per_client_best` rather than their kebab-case forms. Inputs and metric
  labels are unaffected.
- `rbgp` now exits `64` on a parser or usage error. A script that treated
  exit `2` from `rbgp` as a usage error must check for `64`; a script that
  gates on `config diff`, `config plan` or `doctor` exiting `2` no longer
  mistakes a renamed flag or missing argument for changes or red checks.
- A config that previously loaded can now fail to load if a policy sets the
  next hop to `0.0.0.0`, `::`, or a multicast address; a SIGHUP reload or API
  policy edit with one is refused and the running config is kept. Use
  `set_next_hop = "self"` or a reachable unicast address instead.
- `AddPath` with next hop `0.0.0.0` or `::` used to return
  `INVALID_ARGUMENT`; it now injects a next-hop-self route. A client that
  relied on that rejection to catch a missing next hop must validate the
  field itself. `DeletePath` of an absent route still returns `NOT_FOUND`
  unless the new `allow_missing` is set, and a daemon that predates these
  fields leaves `outcome` unset (`UNSPECIFIED`).
- `rbgp neighbor <addr> softreset` is now `refresh-in`; `softreset` stays
  accepted as an alias, but its `--json` result reports
  `"action": "refresh_inbound"` instead of `"softreset"`. Scripts that match
  the action string must match the new value.
- `rbgp` event, watch, FlowSpec and RIB output prints canonical family labels:
  `linkstate` and `linkstate_vpn` instead of `bgp_ls` and `bgp_ls_vpn`, and
  EVPN, L3VPN, labeled-unicast and RT-Constrain labels instead of `unknown`.
  Scripts that match the old `afi_safi` values must match the new labels.
- `rbgp events watch --from-event-id` and `--type otc_route_blocked` are
  removed with the durable event history and are no longer accepted. OTC
  blocks remain visible in
  `bgp_otc_routes_blocked_total`, the per-neighbor `otc_routes_blocked`
  count and the logs.
- An eBGP session that negotiates IPv6 unicast without an IPv6 next hop to
  advertise still withholds IPv6 unicast routes, now with a WARN line ending
  `set local_ipv6_nexthop to export it` and
  `bgp_export_family_suppressed_total`. `AddPath` of an IPv6 RTBH route
  still succeeds for such a peer; setting `local_ipv6_nexthop` and reloading
  (SIGHUP or API) exports the IPv6 routes without a session reset.
- A FlowSpec redirect `route_target` of `ASN:value` with an ASN above 65535
  used to return `INVALID_ARGUMENT`; `AddFlowSpec` now encodes it as the
  4-octet-AS redirect form. A 4-octet-AS redirect whose ASN fits in 16 bits
  reads back as `0.ASN:value`, and `ListFlowSpecRoutes` reports the
  IPv4-address and 4-octet-AS forms and traffic-rate-packets as typed
  `actions`. Clients that parsed those from `extended_communities` alone keep
  working, since the raw communities are still echoed.
- `examples/route-server/hygiene.rpol` and the `policy/rs-hygiene.rpol` and
  IXP Manager-mode `policy/ixp-hygiene.rpol` that `rs-config-render` writes no
  longer contain the `reject-as-set` term and its test, so regenerated files
  and their digests change. Tooling that pins or diffs rendered hygiene
  output must accept the new content. AS_SET announcements are still dropped
  at decode (treat-as-withdraw), counted under
  `bgp_update_malformed_causes_total{reason="as_set_prohibited"}`.
- `bgp_rib_stale_session_message_ignored_total` has a new `kind` value,
  `family_sendable`. Alerts or recording rules that enumerate its `kind`
  values should include it.
- Log scrapers that parse the `result` field of the `metrics/readiness
  server exited unexpectedly` error must accept the new outcome names, for
  example `Ok(Exited(Ok(())))` or `Ok(StartFailed("..."))`, instead of the
  previous `Ok(Ok(()))` or
  `Ok(Err("metrics/readiness thread did not start"))`.
  The message text, the coordinated shutdown and exit status 1 are unchanged.
- A session that negotiates a family but withholds it from export, such as
  eBGP IPv6 unicast without an IPv6 next hop, now sends that family an empty
  End-of-RIB. A restarting graceful-restart peer stops waiting out its
  selection deferral timer for the family, and BMP or packet captures show
  the extra marker. No routes are exported in the family, and no action is
  needed.

## [0.78.0] — 2026-10-18

### Security

- Update rustls to 0.23.46, fixing RUSTSEC-2026-0346 (session `Debug` output
  could expose TLS secrets) and RUSTSEC-2026-0347 and RUSTSEC-2026-0349
  affecting the gRPC TLS listener and `rbgp` client.

### Added

- Prepare bounded recovery provenance and connection-fenced reset handling for
  EVPN update groups. The counter
  `bgp_evpn_recovery_provenance_exhausted_total{cause}` records resets accepted by
  the captured connection. EVPN grouping remains inactive pending storage,
  encoding and qualification; current private EVPN exports are unchanged.
- Prepare shared EVPN route storage and admitted member projections for update
  groups, retaining received route-target and reflection inputs across staging,
  regroup and replay. EVPN grouping remains inactive pending live admission,
  shared encoding and qualification.
- A pinned FRR 10.7.1 interoperability leg for global IPv4 and IPv6 SRv6
  service routes, proving selection, Prefix-SID preservation through route
  reflection and independent withdrawals. This is a
  [control-plane proof](tests/interop/m125-srv6-global-reflection/README.md);
  SRv6 service import, origination and forwarding remain unsupported.
- `bgp_outbound_eor_deferrals_total{peer}` counts End-of-RIB markers that were
  deferred because the peer writer channel was full or closed. These deferrals
  were previously only logged. The marker stays pending and is retried after
  the peer's next resync. `bgp_outbound_route_drops_total` is unchanged. The
  Grafana "RIB ingest pressure" panel plots the new counter.
- `NeighborState` reports outbound resync and update-group recovery fallback
  per peer: `outbound_resync_pending`, `outbound_dirty_seconds` and
  `update_group_recovery_fallback` (the `cause` label of
  `bgp_update_group_recovery_fallback_total`). `rbgp neighbor <addr>` shows
  them as `Outbound Resync` and `Recovery Fallback`, and its JSON adds the
  same keys. `rbgp doctor` adds `peer.<addr>.outbound_resync`, yellow while a
  fallback cause is set or a resync has been pending for 60 seconds, and
  `rib.update_group_recovery`, yellow once a `peer_limit`, `daemon_limit` or
  `allocation_failure` fallback has occurred since daemon start. See
  [Update-group recovery fallback](docs/reference/operations.md#update-group-recovery-fallback).
  The additive fields change the v1 `NeighborService` message-graph digest.
- Bounded received and advertised VPN, labeled-unicast and RT-Constrain
  route pages, with typed family selectors, exact or longer prefix filters,
  and RD or membership filters as appropriate. Views distinguish the required
  received/advertised neighbor from an optional best-route source filter.
  An additive EVPN best-route page filters MAC, ESI and VXLAN VNI without
  copying the full table. EVPN received/advertised pages also accept the
  explicitly unstable MAC, ESI and VNI filters, with exact raw RD input
  available on the new family pages and existing EVPN peer pages. New EVPN
  peer filters require daemon acknowledgement before the CLI prints a result,
  preventing an older server from silently ignoring them.
  New `rbgp rib vpn|labeled|rtc received|advertised`
  and `rbgp evpn best` commands expose mutation-fenced continuation tokens
  and JSON page metadata. Group-owned VPN advertised pages refuse reads
  while that destination is resynchronizing. Existing unpaged RPCs and CLI
  arrays are unchanged. `ListVpnRibRoutes`, `ListLabeledRibRoutes` and
  `ListRtcRibRoutes` and the `rbgp rib vpn|labeled|rtc` command paths join
  the v1 inventory in the scoped `route-reflector-l3vpn`,
  `route-reflector-labeled-unicast` and `route-reflector-rtc` roles, and
  `ListBestEvpnRoutes` with route types 1 to 5, including its MAC, ESI and
  VNI filters, joins the scoped `route-reflector-evpn` role (see Changed).
  The MAC, ESI and VNI filters on EVPN received/advertised pages and the
  `rbgp evpn best` command remain outside v1.
- `rbgp policy check` works as a CI and editor gate. Every check now computes
  the static lints, and `--deny-lints[=LINT,...]` fails the check with exit
  code 4 on the named lints (or all of them), after the existing 1, 2 and 3.
  Without the flag, lints stay warnings and exit codes are unchanged.
  `--fail-on-empty` exits 2 when the file and its imports define no tests.
  `-j` output is now the versioned `rbgp-policy-check/1.0` document; a new
  `findings` array locates each compile error and lint by file, line and
  column, with a stable code, severity, label and notes. Existing keys,
  including the message-only `diagnostics` strings, keep their shape. See
  [the CLI reference](crates/cli/README.md#policy-check-as-a-ci-and-editor-gate).
- `rbgp policy compare` and the `ComparePolicy` RPC compare a candidate
  `.rpol` export chain with the chain installed for one peer over the same
  live Loc-RIB walk, and report only the routes that change: newly
  rejected, newly accepted, and accepted with different attributes, with
  exact counts and at most 1,000 samples per class. `--replace MEMBER`
  swaps one installed member and keeps the rest of the chain, so routes an
  earlier member rejects are not reported as candidate accepts. Native
  egress steps apply to neither side. The run is read-only, moves no
  counters, requires `SensitiveRead`, and is outside the v1 inventory
  ([comparing with the installed chain](docs/reference/rpol-language.md#comparing-a-candidate-with-the-installed-export-chain)).
- `bgp_readiness_probe_failures_total{reason}` counts each failed `/readyz`
  probe once, by the failing component: `deadline`,
  `peer_manager_unavailable`, `peer_manager_timeout`, `rib_unavailable`,
  `rib_timeout`, `rib_stalled` or `daemon_unavailable`. Readiness status,
  response bodies and deadlines are unchanged.
  `bgp_inbound_connections_dropped_total{reason}` now exports every reason at 0
  from startup, so a first drop is visible to `increase()`. See
  [HTTP probes](docs/reference/operations.md#http-probes).
- Log slow `/readyz` HTTP phases when accepting a connection through reading
  its request line, or starting its probe through writing its response, exceeds
  100 ms. Warnings separate handler startup, request-line reads, the core probe
  and response writes; existing probe-failure warnings also include elapsed
  context. Readiness status, response bodies and deadlines are unchanged.
- `bgp_update_group_recovery_limit_bytes{scope}` exports the fixed unicast/VPN
  update-group recovery caps (`peer` and `daemon`), and
  `bgp_rib_outbound_dirty_peers` and `bgp_rib_outbound_dirty_oldest_seconds`
  report how many peers are currently dirty and awaiting outbound resync and
  how long the longest-waiting one has been dirty, sampled from RIB state. See
  [update-group recovery fallback](docs/reference/operations.md#update-group-recovery-fallback).
- Measure stalls in process instead of through sampled `/readyz` probes.
  `bgp_rib_actor_slice_seconds{stage}` times every poll of the RIB actor
  (`stage="actor_poll"`) and the slices between sampled readiness
  checkpoints, and `bgp_rib_actor_slice_max_microseconds{stage}` reports the
  longest slice since the previous metrics render. A 10 ms tokio probe
  records `bgp_runtime_scheduler_lateness_seconds`, and
  `bgp_runtime_worker_busy_microseconds_total{worker}` exports each runtime
  worker's busy time, so RIB actor occupancy can be told apart from runtime
  worker saturation. The histograms resolve 1 ms to 2 s with dense buckets
  around 25, 50, 100, 200 and 500 ms. The overview dashboard gains panels for
  both, and [the operations reference](docs/reference/operations.md)
  documents them. Readiness semantics and deadlines are unchanged.
- Opt-in RFC 9324 local re-evaluation: with `local_revalidation = true` in
  `[rpki]`, sessions whose import policy matches RPKI or ASPA state keep their
  pre-policy IPv4/IPv6 unicast input, and a VRP or ASPA change re-runs import
  policy locally for the covered routes instead of sending inbound Route
  Refresh to every dependent peer. Each session retains at most 65,536
  validation rejects; beyond that it falls back to Route Refresh until the
  session resets. FlowSpec families and IRR dataset swaps keep Route Refresh.
  See [local re-evaluation](docs/reference/configuration.md#local-re-evaluation-rfc-9324).
- Policy tests support `removes large-community GA:*:*`, `not removed`
  community assertions, and `with only` to require an exact modification
  set. The IXP Manager renderer tests pin the wildcard export scrub and
  retention of other ASNs' communities. RT/RO removal checks follow their
  decoded identity across encodings.
- `[policy] require_passing_tests` (default `false`) makes every config load
  run the in-language `test` blocks of each loaded `.rpol` unit and refuse
  the load when one fails, naming the file, the test, and the expected and
  actual outcome. With it on, the daemon refuses to start on such a policy
  and a SIGHUP reload is rejected without runtime effect, keeping the running
  policy. `rustbgpd --check` now runs these tests whether or not the setting
  is on and exits 1 on a failure, so a config whose `.rpol` tests fail no
  longer passes `--check`. The `config source loaded` log line gains an
  `rpol_test_ms` phase. See the
  [configuration reference](docs/reference/configuration.md).
- `.rpol` in-language tests can assert what a policy removes and what it
  leaves alone: `with removes community LIT` (and the `large-community` /
  `ext-community` forms), `without community LIT`, and `without
  local-pref|med|next-hop|prepend`. Previously a scrub term was covered only
  by `expect p == accept`, which still passed after the scrub was deleted.
  `expect chain [p1, p2(args), ...]` evaluates several policies as one
  configured chain, through the daemon's own chain assembly and merge rules,
  with coverage attributed to each member. The renderer's shared hygiene
  policy now includes a test that fails if any scrub term is removed. See
  [Tests](docs/reference/rpol-language.md#tests).
- `rbgp config last-reload`, its `--json` output and `GetLastSighupReload`
  now report the RIB-side outbound convergence of a `complete` SIGHUP
  reload: `converging` with the number of peers whose RIB outbound resync is
  still pending and the oldest one's age, `converged` once none is pending,
  or `applied` when the RIB has not answered within two seconds. `converged`
  does not confirm that peers received the view; transport processing and
  socket writes may still be pending. The counts come from the RIB's
  outbound-dirty set, the state behind `bgp_rib_outbound_dirty_peers`.
  `rbgp doctor` warns when a complete reload is still converging after 60
  seconds. The reload acknowledgement itself is unchanged. See
  [Configuration reload](docs/reference/operations.md#configuration-reload-sighup).

### Changed

- Refresh the BIRD 2 interoperability pin to 2.19.3 for the M83, M85, M93,
  M95 and M104 labs. The M100 control and published comparison receipts
  retain BIRD 2.19.2.
- Add the bounded `ListBgpLsRibRoutes` read with best, received and advertised
  views, family and NLRI-type filters, a 100-row default page, a 1000-row clamp
  and mutation-fenced continuation tokens. It replaces the whole-table
  `ListBgpLsRoutes` in the scoped BGP-LS route-reflector role; the older read
  is deprecated and outside v1, with its signature and behavior retained.
  `rbgp rib bgpls` now walks every bounded page and prints the same JSON array.
  See the [API reference](docs/reference/api.md#list-bgp-ls-routes).
- Promote bounded VPN, labeled-unicast, RT-Constrain and EVPN best read RPCs
  into their scoped route-reflector roles; EVPN remains limited to Types 1–5.
  Deprecate the four older whole-table reads, which remain outside v1 with
  their signatures and behavior retained, and document each bounded
  replacement. Family and EVPN pages now clamp requests above 1000 rows
  rather than rejecting them.
  The additive `AddressFamily` values 8–12 select VPNv4/v6, labeled IPv4/IPv6
  and RT-Constrain; existing enum values are unchanged. EVPN peer-filter
  clients must verify the documented response metadata acknowledgement.
- Add bounded `ListOrrTopologyNodes` and `ListOrrTopologyLinks` reads of the
  RFC 9107 ORR topology, with the shared family page contract: 100-row
  default, 1000-row clamp and mutation-fenced continuation tokens. Links are
  ordered by endpoint keys and Link NLRI, so parallel links each appear once.
  They replace the whole-graph `ListTopologyNodes` and `ListTopologyLinks` in
  the scoped BGP-LS route-reflector role; the older reads are deprecated and
  outside v1, with signatures and behavior retained. `rbgp topology nodes` and
  `rbgp topology links` now walk every page and print the same JSON arrays.
  See the
  [API reference](docs/reference/api.md#list-orr-topology-nodes-and-links).
- A SIGHUP dataset swap that cannot be bounded to the affected routes, such
  as a change to a community set read through `route.communities in`, now
  re-evaluates each update group once and sends members only the routes
  whose export changed. Changed unicast announcements are encoded once per
  group; changed VPN routes are still encoded per session. Previously every
  member re-sent its whole table through a dirty resync, which on a full
  table held the RIB long enough for readiness to report a stalled
  export-policy transition. Receivers that also send EVPN, labeled
  unicast, FlowSpec, BGP-LS or RT-Constrain, and every receiver while a
  VPN selection is held by deferral or a conditional advertisement is
  installed, keep the per-member resync. The
  `dataset export re-evaluation complete` log event gains `full_pass`.
  See [Datasets](docs/reference/rpol-language.md#refresh-failure-and-observability).
- A SIGHUP dataset content swap now re-evaluates only the export routes
  whose prefix or origin AS the old and new contents answer differently,
  instead of every route of every referencing receiver. This applies when
  each receiver probes the dataset only with `route.prefix in` or
  `route.origin-as in` and sends only IPv4/IPv6 unicast; community,
  peer-ASN and binding probes, VPN and other families, conditional
  advertisement, compensation and the legacy dataset refresh keep the full
  re-evaluation. A new `dataset export re-evaluation complete` log event
  reports `mode` (`delta` or `full`), `affected_prefixes` and `elapsed_ms`.
  See [Datasets](docs/reference/rpol-language.md#refresh-failure-and-observability).
- A SIGHUP dataset content swap now also re-evaluates only the affected
  VPNv4/VPNv6 routes, matched by inner prefix or origin AS, instead of
  running the full export re-evaluation for VPN receivers. A small swap on
  a full VPN table no longer holds the RIB long enough for readiness to
  report a stalled export-policy transition. RT-Constrain receivers and a
  VPN selection still held by graceful-restart deferral keep the full
  re-evaluation. The `dataset export re-evaluation complete` log event
  gains `affected_vpn_keys`.
  See [Datasets](docs/reference/rpol-language.md#refresh-failure-and-observability).
- Include EVPN Types 1–5 route reflection in the narrow v1 compatibility
  inventory as the scoped RR-only `route-reflector-evpn` role. It covers the
  `l2vpn_evpn` family value in the existing family keys;
  `ListReceivedEvpnRoutes` and `ListAdvertisedEvpnRoutes` called with a route
  type of 1 to 5, with `EvpnRouteEntry` fields 1–16; the bounded
  `ListBestEvpnRoutes` called with a route type of 1 to 5, including its
  winner-source, typed RD, MAC, ESI and VNI filters; the `rbgp evpn received`
  and `rbgp evpn advertised` command paths with `--route-type` 1 to 5 and the
  key/type floor of their `--json` page; and the names, types and labels of
  nine RIB, loop, discard and restart metrics. The unpaged `ListEvpnRoutes`
  query and base `rbgp evpn` command, `ExplainEvpnRoute`, EVPN events,
  unfiltered or Type 6 peer-view calls, `EvpnRouteEntry.prefix_sid` and
  `.smet`, Type 6 SMET relay, VTEP, IRB, multi-homing, local EVI and segment
  configuration, and every Linux dataplane behavior remain alpha. See the
  [EVPN reflector boundary](docs/reference/v1-stable-contract.md#evpn-route-reflector-boundary).
- Skip the per-peer VPN key-set build during a VPN update-group member's
  dirty or forced resync, and hash the labeled-unicast resync key set with
  the RIB's route hasher. A grouped member's VPN replay is assembled from the
  group table, so the set was only checked for emptiness; the member's VPN
  sources are now probed for one eligible key instead.
- Serve `/metrics`, `/livez`, `/readyz` and `/dp-readyz` from a dedicated
  thread with its own single-threaded runtime, so saturated daemon runtime
  workers no longer delay accepting a probe or reading its request line.
  `/livez` and `/metrics` keep answering while those workers are busy;
  `/readyz` still asks PeerManager and the RIB on the daemon runtime, so their
  starvation still returns `503` within the 200 ms deadline. Readiness
  semantics, deadlines, supervision, bind-failure exit codes and
  `worker_threads` / `RUSTBGPD_WORKER_THREADS` are unchanged. The cost is one
  additional OS thread, plus a short-lived blocking thread while a scrape
  renders. See [operations](docs/reference/operations.md#http-probes).
- A full recovery capture for an update-group member that negotiates VPN no
  longer looks up every VPN route in the shared key pool when the group's VPN
  key set is unchanged since the pool was built; it admits the pool's VPN keys
  directly. When up to a few thousand VPN routes were added or removed since,
  it applies just those changes. This removes most of the extra RIB time that
  shared VPN capture added to mass-dirty recovery during route churn. A larger
  key-set change still uses exact lookups for every route.
- Reserve the announce buffer when a VPN update-group member's dirty or forced
  resync replays the whole group table, hash the VPN and exact-export key sets
  on the resync path with the RIB's existing route hasher, and compare VPN
  recovery-proof keys as integers. Each reallocation of the unreserved buffer
  was one uncheckpointed copy of the table.

### Fixed

- `.rpol` set probes on a `for` loop variable or a `let` binding
  (`for c in route.communities { if c in scrub { remove community c } }`,
  `let x = route.origin-as; if x in bogons { reject }`) and loops over an
  `asn-set` now read the right set in a daemon policy chain. Releases 0.51.0
  through 0.77.0 are affected for any import or export chain whose `.rpol`
  members use these forms, including the documented scrub idiom. Chain
  assembly remapped ordinary guards into the chain's merged set tables but
  left these probes and loop bodies pointing at the member file's own table
  positions. Where that position fell inside the merged tables, the probe
  silently read another set, so the policy made the wrong decision with no
  error. Where it fell past them, route evaluation panicked. A panic in an
  import chain ended only that peer's session. A panic in an export chain, or
  in other RIB-side evaluation, stopped the RIB manager, and the daemon shut
  down as a component failure. `rbgp policy check` tests did not show the
  problem because they evaluated each policy without chain assembly.
- RD-typed API requests and CLI selectors accept `0x` or `0X` followed by
  exactly 16 hexadecimal digits for every Route Distinguisher type. API
  output uses raw hexadecimal for Type 2 RDs with a small ASN so their
  text selects the same route instead of a different Type 0 RD. Published
  wire-crate parsing and ordinary RD output are unchanged.
- A SIGHUP reload no longer fails, or reports a completed dataset refresh
  as ambiguous, because a long export, import or RIB step used up the
  two-second allowance for retrying a missed session-state reply. Only the
  retries themselves now count against that allowance, so a peer whose
  state reply is briefly late after a slow full-table re-evaluation still
  gets its retry.
- The per-family `outbound channel full — <family> update deferred` warnings
  (EVPN, VPN, FlowSpec, labeled unicast, BGP-LS, RT-Constrain) no longer fire
  when the send failed because the peer's session had already closed. That
  case is not backpressure: the peer's dirty state is dropped and the event is
  logged at debug as `outbound channel closed — dropping dirty state instead
  of re-marking`. Mass session teardown no longer produces spurious
  channel-full warnings.
- Service dedicated readiness probes while retiring detached received routes,
  private advertised routes and regroup baselines during peer teardown, including
  the subsequent unused-attribute sweep. Ordinary reads and mutations remain
  fenced, and the existing stalled-owner deadline is unchanged.
- Check the dirty-route recovery work budget after each complete peer replay,
  keeping forced retries inside the same peer selection. Large peer backlogs
  return to the actor between replays instead of accumulating one readiness
  ownership window across several full tables. The existing stalled-operation
  deadline still applies to an individual replay and any enclosing transition.
- Service dedicated RIB readiness queries at the existing checkpoints inside
  timer-driven dirty-route recovery.
- `rbgp doctor` now checks the `peer.<address>.inbound_prefix_bound` warning
  per negotiated family. A bound on one family no longer satisfies the check
  for another, so an eBGP peer with only an IPv4 bound that also negotiates
  IPv6, or only a VPN bound that also negotiates unicast, now warns. The
  aggregate `max_prefixes` still covers every family. The detail names each
  unbounded family and the keys that would bound it; see the
  [doctor reference](docs/reference/operations.md).
- Retry deferred End-of-RIB markers when outbound queue capacity returns,
  including markers left pending after empty-inventory dirty resyncs.
- `[evpn_core_isolation]` now excludes an uplink stacked on a bound interface,
  such as a VLAN on the bound bond, from the uplink signal. The hold's own
  admin-down took carrier from such an uplink, so when it was the only uplink
  with carrier the PE read itself as isolated and the hold never released.
  The daemon follows each uplink's kernel lower device (`IFLA_LINK`); see
  [the configuration reference](docs/reference/configuration.md#evpn_core_isolation).
- Keep outbound rejection overlays, diagnostics and common-family recovery
  state unchanged when final EVPN recovery admission refuses a mixed-family
  update. EVPN update-group ownership remains disabled in production.
- Dormant EVPN group recovery preparation rejects incomplete captures and
  invalid admission batches with a bounded, connection-fenced reset instead
  of stalling or asserting. Reset control retains execution acknowledgements
  and retries rejected or dropped handoffs. The fixed metric causes also
  include `capture_unavailable` and `admission_invariant`; the counter stays
  zero while production EVPN grouping is inactive. Provenance lookups use
  indexed owner ranges and charged running peer totals. This prepares
  recovery control and does not enable EVPN grouping.
- EVPN update-group preparation excludes peers that negotiated RT-Constrain
  from shared EVPN ownership and staging, while preserving their unicast and
  VPN update groups. Their EVPN view remains private and RT-filtered; stale
  membership state does not filter peers without negotiated RT-Constrain.
  Production EVPN grouping remains disabled, and grouped RTC still requires
  prior-membership capture and separate qualification.
- Prepare shared immutable EVPN recovery key storage with separate admission
  masks and bounded sparse additions for each member. Captures retain only the
  actual old admitted projection, including when reusing an older key universe.
  Production EVPN grouping remains disabled pending complete-feed settlement
  and resource qualification.
- Dormant EVPN recovery snapshots charge a shared key universe once per peer,
  including across retained snapshots and session records. Each record, mask,
  sparse allocation and temporary resize overlap remains charged; another
  peer keeps its own universe credit. This corrects premature per-peer budget
  refusals in recovery preparation and does not enable EVPN grouping.
- An EVPN Type 5 route announced with a zero ESI, a zero gateway IP, a zero
  label and no Router's MAC Extended Community is now treat-as-withdraw
  (RFC 9136 §3.2) instead of being accepted and reflected. A Router's MAC
  community carrying an all-zero MAC counts as absent. The same route with a
  non-zero Router's MAC, or with any non-zero label or VNI, is still
  accepted. As with the other EVPN treat-as-withdraw rules, the whole
  UPDATE's routes are withdrawn and the session stays up.
- An EVPN Type 5 route announced with a multicast or broadcast Router's MAC
  (the EVPN Router's MAC Extended Community) is now treat-as-withdraw, as
  RFC 9136 requires, instead of being accepted and reflected. This applies
  whatever the route's ESI, gateway IP and label. A unicast Router's MAC,
  globally or locally administered, is still accepted, and a Type 2 route
  carrying the community is unaffected. As with the other EVPN
  treat-as-withdraw rules, the whole UPDATE's routes are withdrawn and the
  session stays up.
- Re-announce unicast routes when an unchanged export policy switches between
  `set_next_hop = "self"` and the received next hop while removing the attributes
  that selected that action. Private and grouped peers, including per-client-best
  winner promotion, now retain the admitted action through refused sends and
  regroup recovery. Actions that produce identical bytes for the peer do not
  cause an extra announcement.
- Grouped unicast export explain returns `FAILED_PRECONDITION` while a dirty
  peer has no admitted baseline, instead of reporting a refused next-hop
  action as already advertised. Retry after its resync completes.
- Full outbound replays now service dedicated readiness probes while retiring
  temporary exact-encoding results and prior advertised-route keys. Existing
  stalled-operation bounds and ordinary-query/mutation fencing are preserved.
- Full outbound resyncs triggered by route ingestion now service dedicated
  readiness probes within each peer replay. Existing stalled-operation bounds
  and ordinary query and mutation fencing are preserved.
- A SIGHUP that swaps the contents of a dataset used by export policy no
  longer fail-stops, or reports a partial reload, when the RIB needs more
  than five seconds to re-evaluate the affected update groups. At
  full-table scale that work takes tens of seconds; the reload previously
  gave up on the RIB's acknowledgement after five seconds, fenced
  `known_divergence` and exited 70 while the work was still completing.
  The reload now waits for the RIB to finish, serving readiness and
  operator reads meanwhile, bounded by the
  [settlement watchdog](docs/how-to/settlement-watchdog.md) budget.
- Grouped VPN advertised pages refuse reads after the outbound receiver
  closes and before peer teardown, including when retry flags have cleared.
  Unicast advertised listing and export explain use the retained admitted
  baseline in this window, or refuse when none exists. Shared staged routes
  are no longer reported as admitted updates for a closed receiver.
- `ListAdvertisedRoutes` and `rbgp rib advertised <peer>` now agree with
  unicast export explain for an update-group member whose outbound queue was
  full. While the member has no admitted baseline, both return
  `FAILED_PRECONDITION` until its resync is accepted. The listing previously
  showed the group's desired routes as advertised in that window. A regrouped
  member that keeps its pre-regroup baseline is now listed from that baseline,
  which explain already used. See the
  [explain how-to](docs/how-to/explain.md#export-explain).
- Reuse immutable slab-slot indexes for full unicast recovery captures, with
  exact-key checks and bounded flat fallback under heavy slot churn. Groups
  that negotiate VPN share the same pool, with an exact hashed VPN position
  index in place of slab slots, so full-table VPN members dirtied together no
  longer exhaust the recovery memory limit and fall back to conservative
  withdrawal. Existing memory budgets and the fallback remain in force.
  Incremental and empty-proof sharing is unchanged.
- Service dedicated RIB readiness queries during OLD-state recovery capture
  triggered by normal route ingestion. Ordinary queries and mutations remain
  queued.
- A labeled-unicast or VPN route whose NLRI binds more than one MPLS label
  is no longer reflected. RFC 8277 §2.1 and §3.2.1 forbid sending such a
  route to a peer that has not negotiated the Multiple Labels Capability,
  and rustbgpd does not advertise it, so the route is withheld from every
  peer. A route already advertised with one label is withdrawn when it is
  replaced by a multi-label route. Multi-label routes are still received,
  stored and shown. Earlier releases reflected the stack unchanged. See
  [RFC notes](docs/reference/rfc-notes.md#rfc-8277--label-stacks-on-labeled-unicast-and-vpn-routes).
- The whole-graph ORR topology reads built without configured vantages now
  exclude BGP-LS families whose selection is still deferred, matching the
  topology that vantages use.
- `bgp_outbound_route_drops_total{peer}` now counts a full or closed peer
  writer channel for every address family. FlowSpec, EVPN, BGP-LS, VPN,
  labeled-unicast and RT-Constrain deferrals were previously only logged.
  The counter no longer counts fail-closed commit refusals, which are now
  counted in the new `bgp_outbound_commit_refusals_total{peer,reason}`, with
  `reason` set to `selection_gate`, `missing_encoder` or `evpn_recovery`.
  The warnings for unicast, initial-dump, route-refresh and RT-Constrain
  membership sends that were not delivered now carry a `reason` field and no
  longer report a refusal as a full channel.
- `rbgp neighbor` no longer presents an update-group member's advertised count
  as delivered while the member awaits outbound resync. During that window
  `prefixes_sent` is still the group's desired count, which
  `rbgp rib advertised <addr>` and export explain do not back up. The new
  `NeighborState.prefixes_sent_pending` flags it, the detail view prints
  `(pending outbound resync)` after the count, the neighbor table prefixes it
  with `~`, and the JSON adds `prefixes_sent_pending`.
- A peer outside an update group whose outbound channel stays full now
  logs `outbound channel full — <family> update deferred` (VPN, EVPN,
  labeled, FlowSpec, BGP-LS or RTC) once, when it first falls behind,
  instead of once per distribution pass for every family with a change.
  The message text and fields are unchanged. The existing
  `outbound routes resynced` info event still marks recovery, and
  `bgp_outbound_route_drops_total` still counts every refused send.
- `/readyz` and `GetHealth` no longer report the peer manager as timed out
  while it waits for room in a full RIB mailbox. Several RIB updates waited
  for mailbox admission without serving readiness: a policy cohort's export
  transition, discarding a prepared export destination, the `PeerDown` fence
  for a replaced or capacity-blocked session, and the deleted-peer marker.
  When the RIB's primary queue was full, as it can be during a large reload
  or a mass session flap, the peer manager stopped answering readiness probes
  until the RIB drained. Mailbox admission for these updates now answers
  readiness probes while it waits. The updates are still always delivered,
  never dropped for time. Neighbor reads are answered while the cohort
  transition waits for admission, as they already were during its reply
  wait. They stay queued behind the other updates, whose peer state is
  mid-change.
- `/readyz` and `GetHealth` no longer report the peer manager as timed out
  while it waits on the RIB for a conditional-advertisement install or
  re-observation, a config-transaction plan's update-group snapshot, or a
  dampening capacity disable, explicit enable or dynamic-peer retirement
  barrier. Each of these acknowledgements queues behind the RIB's
  primary-lane work, which can take seconds after a large export change, and
  the peer manager stopped answering readiness probes for the whole wait. It
  now answers them throughout. Neighbor reads are also answered during the
  conditional-advertisement and update-group waits; they stay queued behind
  the dampening waits, whose peer state is mid-transition. The 200 ms
  deadline and the 5 s RIB reply bound are unchanged.
- Reuse live unicast/VPN update-group recovery key snapshots across route
  additions and withdrawals. Peers that become dirty in different passes share
  an older key universe with separate admission bits and bounded extra keys,
  avoiding repeated full-table snapshot allocations. Recovery limits and the
  conservative withdrawal fallback remain unchanged; private and regrouped flat
  proofs retain their existing resource limits.
- Retry bounded flat recovery proofs when an older shared unicast/VPN snapshot
  and its immediate sparse additions exceed the proof budget, preserving exact
  admitted keys without unnecessary conservative withdrawals.
- The RIB actor now yields once a run of queued route or End-of-RIB messages
  exceeds its 25 ms poll budget, as its timer drain already did. With a deep
  ingest backlog, such as a full-table VPN churn, it used to apply up to
  Tokio's whole cooperative budget of messages (128) in one poll. A `/readyz`
  probe answered during that poll then waited for the rest of it before it
  could send its response. Message order is unchanged.
- The graceful-restart stale timer, the LLGR stale timer, the enhanced
  route refresh window and the startup selection-deferral timer now fire
  under sustained inbound traffic. Each waited for the RIB's inbound queue
  to empty before expiring, so a continuously busy RIB could keep stale
  routes, an open refresh window or deferred route selection alive past
  the deadline indefinitely. Each timer now processes only the updates
  already queued when it fell due, then fires.
- Toward a peer that negotiated RT-Constrain and starts with an empty RT
  membership, the VPNv4, VPNv6 and EVPN End-of-RIB markers now wait for the
  peer's RT-Constrain End-of-RIB, as
  [RFC 4684 §6](docs/reference/rfc-notes.md#rfc-4684--rt-constrain-membership-matching)
  asks. Previously a PE that kept the route reflector's VPN routes as a
  graceful-restart helper, but whose RT-Constrain routes the reflector had
  not retained, received the VPN End-of-RIB before any VPN routes. It then
  swept the VPN routes it had kept and dropped that traffic until its
  interest re-arrived. A peer whose OPEN sets the graceful-restart Restart
  State bit is exempt: under RFC 4724 §4.1 it sends nothing, its
  RT-Constrain End-of-RIB included, until it has ours.
- Share immutable unicast/VPN recovery keys between grouped peers while keeping
  admission records separate. Reserve known capture sizes before walking a full
  table, retaining the existing per-peer and daemon bounds and conservative
  withdrawal fallback when a complete proof cannot be retained.
- Settle successful grouped initial dumps and refreshes when recovery proof
  reservation fails, avoiding an unnecessary second full-table replay.
- Unicast export reconciliation and final-owner payload retirement now service
  dedicated readiness probes while preserving ordinary read and mutation fences.
  Shared payloads remain immutable, and readiness deadlines are unchanged.
- Bound shared unicast/VPN recovery capture work by sorting a fallible,
  capacity-accounted buffer of borrowed OLD route references, then merging
  into the shared admission mask. Sparse additions, temporary allocation
  overlap, flat fallback, and readiness checkpoints retain their existing
  limits. The same capture preparation applies to dormant EVPN grouping.
- Service dedicated RIB readiness queries while source-peer teardown collects
  affected keys, recomputes selected routes and distributes withdrawals. Counts
  reflect completed unicast prefix changes, while ordinary reads and mutations
  remain fenced. Teardown exceeding the existing healthy-age bound reports
  `RIB peer teardown stalled` under the new `peer_teardown` value of
  `bgp_rib_readiness_query_wait_seconds{seam}`; existing limits are unchanged.
- Bound transient unicast/VPN update-group admitted-key recovery capacity
  and preserve owed withdrawals when a send fails without a full channel or
  complete admitted proof is unavailable. Restore shared encoding for plain
  groups and restrict full prior-slot snapshots to per-client-best groups.
  Add `bgp_update_group_recovery_entries`,
  `bgp_update_group_recovery_bytes`, `bgp_update_group_recovery_peak_bytes`,
  and `bgp_update_group_recovery_fallback_total` to expose capacity charge
  and conservative fallback causes. See
  [update-group operation](docs/reference/configuration.md) for the
  internal bounds and accounting scope.
- Update-group distribution suppresses unchanged per-client-best substitutions
  when the winner changes, matching the private per-peer announcement sequence.
- Dirty unicast and VPN resyncs withdraw only keys actually admitted to each
  receiver, including across RT-Constrain changes and interrupted regroups.
  Shared tombstones could previously withdraw routes a receiver never received.
- Grouped exports preserve the prior admitted slot when OTC or exact encoding
  rejects its replacement. Fresh blocked routes no longer produce unknown
  withdrawals, and a rejected replacement withdraws the old alternate once.
- A grouped VPN member whose outbound channel stays full now logs
  `outbound VPN update deferred without admission` once, when it first
  falls behind, instead of once per VPN distribution pass. While its
  channel stays full, later passes also skip building that member's
  group deltas for a send that would fail; its resync still sends the
  full table and withdraws the keys it missed.
- VPN UPDATE distribution now answers pending `/readyz` probes at each peer
  boundary of its per-peer loop, as unicast ingest already does. With many
  dirty grouped members on the per-member recovery path (a refused shared
  proof, a peer-limit fallback, or ungrouped VPN peers), one UPDATE's
  distribution could hold the RIB for about 200 ms on a small host.
- Keep readiness answered while a large VPN table is learned. The received,
  selected and advertised VPN route maps now split into 16 hash shards once
  they pass 16,384 entries, so a table resize rehashes one shard instead of
  the whole table inside a single UPDATE. Previously several full-table
  resizes could land in one UPDATE near one million keys and hold the RIB for
  about 600 ms. Total resize work, settled memory and peak memory are
  unchanged in the measured 1.23M-key initial load.
- VPN group staging and EVPN recovery-refusal paths now service dedicated
  readiness probes while retiring temporary export state. Ordinary reads and
  mutations remain fenced, and existing readiness deadlines are unchanged.
- Sessions sending large VPN, labeled-unicast or EVPN tables no longer hold a
  tokio worker for tens of milliseconds per outbound slice. Announcements are
  grouped into UPDATEs through a hash index instead of a linear scan that
  compared freshly prepared attribute lists, each envelope's routes are
  released slice by slice instead of all at once after its last UPDATE, and
  a slice that overruns a 4 ms encode budget makes the next one smaller.

### Documentation

- Add the M123 hosted interop leg and its [SR Linux 25.10.1 receipt](docs/artifacts/interop/m123-evpn-dont-preempt-20261013/README.md)
  for RFC 9785 Don't-Preempt on a two-PE all-active Ethernet Segment behind a
  Linux LACP CE: a restarted rustbgpd inherits SR Linux's preference with DP=0
  and leaves it DF, SR Linux recovering from a CE-link failure inherits
  rustbgpd's preference, and the survivor of a reference-PE withdrawal
  restores its administrative values. Lowest-Preference, more than two PEs,
  SR Linux node restart and forwarding remain outside this receipt.
- The deployment guide now recommends Kubernetes startup, readiness and
  liveness probe settings: readiness on `/readyz` with the Kubernetes
  defaults, and liveness either on `/readyz` with a tolerance matching the
  systemd watchdog or on `/livez`, which checks no actors and does not
  restart a deadlocked RIB. See
  [Kubernetes probes](docs/how-to/deployment.md#kubernetes-probes).
- Record the retained bottom-of-stack interpretation for labeled-unicast and
  VPN reception, with pinned-peer source comparisons and byte-level regressions
  for ambiguous S-clear labels, valid stacks, and malformed MP NLRI. Receive
  behavior and published crate versions are unchanged.

### Upgrade notes

- Releases 0.51.0 through 0.77.0 can evaluate the wrong set in a daemon
  policy chain. An import or export chain is affected when its `.rpol` members
  probe a set through a `for` loop variable or a `let` binding, or loop with
  `for ... in` over an `asn-set`; the documented community scrub idiom
  `for c in route.communities { if c in scrub { remove community c } }` is
  one such form. On an affected release the probe either silently read
  another set, so the policy made the wrong accept, reject or modify decision
  with no error, or panicked during route evaluation. A panic in an import
  chain ended that peer's session; a panic in an export chain, or in other
  RIB-side evaluation, shut the daemon down. This release fixes the chain
  assembly with no configuration change. Policy decisions for such chains
  can change after the upgrade, because they now read the sets the policy
  names. `rbgp policy check` on an affected release did not show the
  problem, because it evaluated each policy without chain assembly.
- `rustbgpd --check` now runs the in-language `test` blocks of every
  configured `.rpol` unit and exits 1 when one fails. A deployment gate that
  passed a config whose `.rpol` tests fail will now stop it; run
  `rbgp policy check` on the named file to see the failure. The running
  daemon's behavior is unchanged unless `[policy] require_passing_tests` is
  set.
- A `.rpol` test fixture `as-path` must be decimal ASNs separated by spaces,
  with `{...}` around an AS_SET. Other text, such as `"hello world"`,
  `"64501,64500"`, or an unbalanced brace, was silently ignored and is now a
  compile diagnostic, so a file containing one fails `rbgp policy check` and
  daemon configuration load or reload until the fixture is corrected. Fixture
  paths now evaluate exactly like received paths: `route.as-path.len` counts
  an AS_SET as 1 (it previously counted each member), and `matches` sees the
  canonical rendering with single spaces. A test that relied on the old
  counting or spacing reports a failure.
- `rbgp doctor` can turn yellow on a daemon that passed before the
  upgrade. `peer.<address>.inbound_prefix_bound` now checks each negotiated
  family, so an eBGP peer bounded on only some of its families warns; the
  check name and its advisory exit status 0 are unchanged. The new
  `peer.<address>.outbound_resync` check is yellow while a recovery fallback
  cause is set or a resync has been pending for 60 seconds, and the new
  `rib.update_group_recovery` check is yellow once a `peer_limit`,
  `daemon_limit` or `allocation_failure` fallback has occurred since daemon
  start or while the recovery charge is above 75% of the daemon cap. A
  complete SIGHUP reload still converging after 60 seconds also warns.
- The shipped alert pack adds the warning alerts
  `BgpPolicyTransitionFallback` (a `fallback_handoff` or
  `fallback_cleanup_error` export-policy transition in the last 15 minutes),
  `BgpInboundNotificationBackoffDrops` (inbound connections closed during a
  neighbor's NOTIFICATION reconnect wait), `BgpUpdateGroupRecoveryLimited` (a
  `peer_limit`, `daemon_limit` or `allocation_failure` recovery fallback in
  the last 15 minutes), `BgpOutboundResyncStalled` (one peer dirty for 15
  minutes; churn across peers that keep resyncing does not raise it, and
  graceful-restart selection-deferral holds end well before it),
  `BgpOutboundCommitRefused` (`missing_encoder` refusals) and
  `EvpnCoreIsolationHold`, and the critical `EvpnCoreIsolationFault`. The
  two EVPN alerts mirror the `rbgp doctor` core-isolation verdicts. The
  Grafana overview adds "Readiness probe failures", "Inbound connection drops
  by reason", "Update-group recovery" and "Outbound dirty peers" panels, its
  "Ungrouped (fallback) peers" description lists every fallback reason, its
  "RIB ingest pressure" panel plots commit refusals by reason, and the EVPN
  dashboard adds a "Core isolation" row. The `rbgp` TUI marks a neighbor's
  transmitted prefix count as pending (`~` in the table, `(pending outbound
  resync)` in the detail view) while its outbound resync is pending, as
  `rbgp neighbor` does.
- `bgp_outbound_route_drops_total{peer}` keeps its name and labels, but what it
  counts has changed. It now rises for writer-channel deferrals in every
  address family, so rates on EVPN, VPN, FlowSpec, labeled-unicast, BGP-LS or
  RT-Constrain peers can rise after the upgrade. It no longer counts RFC 4724
  selection-gate, missing-encoder or EVPN-recovery refusals. Those refusals are
  now counted in `bgp_outbound_commit_refusals_total{peer,reason}`.
  The shipped `BgpOutboundRouteDrops` alert changed from critical to warning and
  now describes the automatic dirty-peer resync instead of asking for a manual
  outbound refresh. A local copy of the alert pack keeps the old critical rule
  until it is replaced, and routing keyed on its severity needs review. Both
  `bgp_rib_dirty_resync_total` outcomes are now exported at 0 from startup, and
  the RIB loop records `cleared` when it sees that a message handler, such as
  session teardown, drained armed resync work; a drain on a loop path that
  continues before that check is still not counted. See the
  [alert notes](docs/how-to/grafana.md).
- `bgp_validation_import_refreshes_total` gains the `revalidated_locally`
  and `fallback_refresh` outcomes for the opt-in `[rpki] local_revalidation`;
  the default behaviour is unchanged.
- Outbound backpressure warnings are quieter. The per-family
  `outbound channel full — <family> update deferred` warning appears only
  while the peer's session is still live, and a peer outside an update group
  logs it once, when it first falls behind, instead of on every distribution
  pass. A grouped VPN member logs `outbound VPN update deferred without
  admission` once in the same way. The deferred update is still resent by the
  dirty-peer resync, and `bgp_rib_outbound_dirty_peers` and
  `bgp_rib_outbound_dirty_oldest_seconds` show how long a peer stays behind.
- Toward a peer that negotiated RT-Constrain and starts with an empty RT
  membership, the VPNv4, VPNv6 and EVPN End-of-RIB markers are now sent after
  the peer's RT-Constrain End-of-RIB, or after a fixed 60-second cap when none
  arrives. A peer that never sends End-of-RIB, such as GoBGP without graceful
  restart, receives them 60 seconds after the session comes up. VPN routes
  still flow as soon as matching interest arrives, and other families'
  End-of-RIB is unchanged.
- Labeled-unicast and VPN routes whose NLRI binds more than one MPLS label
  are no longer reflected, and a route already advertised with one label is
  withdrawn when a multi-label route replaces it. Each withheld route counts
  as
  `bgp_exact_export_rejections_total{reason="multiple_labels_not_negotiated"}`,
  a new reason value whose zero series exists only for the labeled-unicast
  and VPN families.
- Under load, stale routes from a peer that does not return are swept at
  the restart or Long-Lived Stale Time instead of after the load subsides.
  The enhanced route refresh window and the startup selection-deferral timer
  likewise end on time under sustained inbound traffic.
- An EVPN Type 5 route with a zero ESI, zero gateway IP, zero label and no
  Router's MAC (or an all-zero one), and a Type 5 route with a multicast or
  broadcast Router's MAC, are now treat-as-withdraw instead of reflected. The
  whole UPDATE's routes are withdrawn, the session stays up, and the UPDATE
  counts as `bgp_update_malformed_total{disposition="treat_as_withdraw"}`.
- `[evpn_core_isolation]` no longer counts an uplink stacked on a bound
  interface, such as a VLAN on the bound bond, as an uplink. Such an uplink is
  logged as an error and the binding reports `uplink_overlap`, as an enslaved
  uplink already did.
- Embedders of the published crates: `rustbgpd-wire` 0.26.0 changes UPDATE
  validation without changing any public item or signature.
  `UpdateMessage::parse_revised` reports an EVPN Type 5 announcement whose
  ESI, gateway IP, Router's MAC and label are all zero, or whose Router's MAC
  is multicast or broadcast, as treat-as-withdraw instead of accepting it.
  `rustbgpd-fsm` 0.13.0 and `rustbgpd-rpki` 0.8.0 move to wire 0.26 with no
  other API change; upgrade the three together.
- The EVPN route-reflector promotion changes no configuration, default, RPC
  behavior or CLI output. Automation that wants the v1 promise should read
  reflected EVPN state through `ListReceivedEvpnRoutes` /
  `ListAdvertisedEvpnRoutes` (or `rbgp evpn received|advertised PEER --json`)
  one route type at a time, 1 through 5, follow `next_page_token`, and restart
  from an empty token after `ABORTED`. Whole-table `ListEvpnRoutes` /
  `rbgp evpn`, type 0 or 6 peer-view calls, EVPN explain and events keep
  working as alpha surfaces. The EVPN table gauges count the whole table,
  including any Type 6 routes, and `bgp_gr_stale_routes` sums stale routes
  across all families rather than counting EVPN alone.
- The whole-table `ListVpnRoutes`, `ListLabeledRoutes`, `ListRtcRoutes`,
  `ListEvpnRoutes`, `ListBgpLsRoutes`, `ListTopologyNodes` and
  `ListTopologyLinks` reads are deprecated in favor of the bounded
  `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes`,
  `ListBestEvpnRoutes`, `ListBgpLsRibRoutes`, `ListOrrTopologyNodes` and
  `ListOrrTopologyLinks`. The deprecated reads keep their signatures and
  behavior outside v1; the bounded replacements are inventoried in their
  scoped route-reflector roles, and `ListBestEvpnRoutes` only for route types
  1 to 5. Family and EVPN page requests above 1000 rows are now clamped
  instead of rejected.
- RD-bearing API and CLI output uses raw hexadecimal for a Type 2 Route
  Distinguisher whose ASN is at most 65535, distinguishing it from a
  different Type 0 RD. Clients can pass the returned spelling back to RD
  filters and selectors. Ordinary RD output is unchanged; persisted
  historical event labels and payloads are not migrated. See
  [Route Distinguisher identity](docs/reference/api.md#route-distinguisher-identity)
  for the accepted input grammar and optional versus required fields.
- Invalid export-explain RD input reports the RD diagnostic once instead
  of naming a nonexistent `rd_filter` field. The status remains
  `INVALID_ARGUMENT`.
- `/readyz` stays answered, and reports no stalled export-policy
  transition, through full-table recovery, large VPN UPDATE backlogs and
  full-VPN dirty resyncs on a small worker pool, and grouped members'
  full-table VPN resyncs use less CPU. Readiness semantics and deadlines are
  unchanged. Under CPU pressure, a session sending a large VPN,
  labeled-unicast or EVPN table may split it into more, smaller UPDATEs; the
  routes and their per-route order are unchanged.

## [0.77.0] — 2026-10-12

### Security

- **`rs-config-render` parses YAML with `yaml_serde` 0.10.7 instead of the
  deprecated `serde_yaml` 0.9.34**, clearing RUSTSEC-2024-0449
  (`unsafe-libyaml` unmaintained). `yaml_serde` is the YAML organization's
  maintained continuation of `serde_yaml` with the same libyaml port, so
  template-context parsing is unchanged. The `rustbgpd` daemon never carried
  this dependency; no configuration change is needed.

### Added

- `rbgp doctor` warns when an established eBGP peer has no effective inbound
  prefix limit after peer-group inheritance, naming the peer and available
  configuration keys. iBGP and route-reflector clients are excluded; the
  advisory warning retains exit status 0.
- Opt-in `[evpn_core_isolation]` (ADR-0140) holds the CE-facing links of bound
  Ethernet Segments administratively down while the PE has no Established or
  GR-retained L2VPN/EVPN session, or every configured `uplinks` entry has lost
  carrier, and at startup until EVPN has synced, so an all-active CE moves its
  traffic to the other ES member instead of hashing flows into a PE that drops
  them. Every member of a bound bond is taken down (the bond stays up); a
  segment with no remote ES peer seen while the core was up is not held. A
  hold releases after EVPN has stayed synced for `hold_after_sync_seconds`
  (default 10) or, with a warning, after `backstop_seconds` (default 180).
  Each admin-down is preceded by a durable identity receipt in
  `runtime_state_dir`; clean shutdown, the new
  `rustbgpd --release-core-isolation --runtime-state-dir DIR` stop-hook
  helper, and the next start raise only links whose recorded identity still
  matches, and report the rest as `ownership_ambiguous`. New
  `evpn_es_core_isolation_state{interface, state}` and
  `evpn_core_isolated{signal}` gauges and `rbgp doctor` checks
  `evpn.es.<interface>.core_isolation` and `evpn.core_isolation.uplinks`
  report it. See
  [`[evpn_core_isolation]`](docs/reference/configuration.md#evpn_core_isolation).
- Pinned GoBGP 4.10.0 interoperability coverage for EVPN Types 1–5 route
  reflection through graceful restart, End-of-RIB stale sweep and long-lived
  graceful restart marking and expiry. This receipt does not change EVPN
  stability classifications or add a dataplane support promise.
- Neighbors and peer groups accept `admin_down = true`, with an optional RFC
  9003 `admin_down_reason` of at most 128 bytes, to keep a configured neighbor
  administratively down across restarts without deleting it. The peer is added
  disabled: it makes no connection attempts, refuses inbound connections,
  reads 0 in `bgp_peer_admin_enabled`, and stays listed in `rbgp neighbor`. On
  `SIGHUP`, setting the key sends Cease/Administrative Shutdown with the
  reason and clearing it enables the peer. The runtime
  `rbgp neighbor <addr> enable|disable` toggle stays transient and holds until
  a restart or a reload that changes the key. `admin_down` is rejected on a
  peer group referenced by `[[dynamic_neighbors]]`. `rbgp config import` maps
  BIRD `disabled`, FRR `neighbor X shutdown [message ...]` and GoBGP
  `admin-down` to the new key. See
  [Administrative down](docs/reference/configuration.md#administrative-down-admin_down).
- A dynamic neighbor whose session went idle stays visible while the RIB
  retains its GR or LLGR stale routes: `rbgp neighbor`, `ListNeighbors` and
  `GetNeighborState` return a row for it with its retention phase and time
  left, marked by the new presence-aware `retention_only` field
  (`"retention_only": true` in JSON, source
  `retention only (no session or configuration)`). The row disappears when
  retention ends. `rbgp doctor` runs only the retention check for such a
  row, and `rbgp diff advertised` refuses it as not configured. The
  `rbgp neighbor --json` list now also carries the optional `gr_retention`
  rows, with stale-route counts, and `gr_retention_available`. See
  [Graceful Restart](docs/reference/operations.md#graceful-restart).
- `rbgp neighbor PEER` and `NeighborService.GetNeighborState` show a
  per-family stale-route retention row while the RIB retains GR or LLGR stale
  routes for a peer, including while its session is down: the phase
  (`gr_restart`, `gr_awaiting_eor`, or `llgr`), the time until the RIB's next
  sweep or LLGR promotion for that family, and the stale-route count. The new
  `gr_retention` rows and the presence-aware `gr_retention_available` flag are
  additive; `rbgp doctor` warns, naming the time left and the stale-route
  count, for each family in the LLGR phase. See
  [Graceful Restart](docs/reference/operations.md#graceful-restart).
- Neighbors and peer groups accept per-family inbound limits for the
  non-unicast families a route reflector carries:
  `max_prefixes_l3vpn_ipv4_unicast`, `max_prefixes_l3vpn_ipv6_unicast`,
  `max_prefixes_ipv4_labeled_unicast`, `max_prefixes_ipv6_labeled_unicast`,
  `max_prefixes_l2vpn_evpn`, `max_prefixes_ipv4_flowspec`,
  `max_prefixes_ipv6_flowspec` and `max_prefixes_rtc`. Each bounds the unique
  routes accepted in its family, with Add-Path paths of one route collapsed,
  independently of the aggregate `max_prefixes` and of every other family, so
  a VPN leak can be capped without capping the peer's EVPN routes.
  `max_prefix_action` applies per family: `shutdown` sends Cease/1 carrying the
  RFC 4486 AFI, SAFI and bound, `block` withholds net-new routes of that family
  while the session stays Established, and `warning` reports. The keys
  hot-apply on reload. `bgp_max_prefix_usage`, `bgp_max_prefix_limit`,
  `bgp_max_prefix_headroom` and `bgp_max_prefix_blocking` gain the family
  label as a `scope` value while the bound is set. See the
  [neighbor reference](docs/reference/configuration.md).
- `rbgp config last-reload` and `rbgp doctor` expose the latest SIGHUP result,
  including a closed failure reason and bounded applied/unapplied operation
  identities for partial reloads. gRPC credential publication is recorded as an
  applied operation on success or a known partial result on failure. Doctor also
  warns when the retained reload task fails.

### Fixed

- In-place `rbgp policy fmt` rewrites use a unique sibling temporary file,
  preserve file permissions, and sync the file and parent directory. MRT
  dumps also sync their completed payload before rename and the output
  directory afterward. Both writers remove their temporary file when
  publication fails.
- Show still-current Linux EVPN L2 apply failures in the
  `evpn_current_apply_failures` metric and instance
  status, including host-wide failures and operations held by permanent
  suppression or retry backoff.
  Clear them after success, withdrawal, or a changed operation shape.
- Legacy unscoped EVPN remote-MAC FDB programming checks foreign VLAN
  siblings before changing the bridge entry, including a static row present
  only on the port's PVID. A conflicting sibling blocks programming or
  removal until the operator clears it; explicitly configured bridge VLANs
  retain their own scope. Shared nexthop groups also defer installs and
  updates while a blocked row retains a reference to the group.
- Forward aliased known unicast through a healthy bound all-active Ethernet Segment
  when only an ES peer learned the CE MAC. Eligible peer Type 2 routes now
  create owned local-port FDB rows with pre-apply local/foreign ownership
  checks, VLAN scope, and duplicate-MAC quarantine. Withdrawal, drain, link failure,
  and segment removal remove that forwarding state. All-active CE forwarding
  requires `interface`; peer-only routes do not create new BGP advertisements.
  After restart, live peer forwarding retains validated local VLAN siblings
  and converts an adopted overlay row without waiting for orphan-reap grace.
  Single-active DF recovery retains ordinary local MAC relearning.
  Reconciliation repairs incomplete owned legacy VLAN row sets and retains
  desired adopted rows while their startup attachment is not ready.
- An EVPN Type 1 Ethernet A-D route with an all-zero ESI no longer resets the
  session. A single-homed VPWS per-EVI route carries ESI 0 (RFC 8214 §4), so a
  reflector now accepts and reflects it unchanged; the per-ES form is accepted
  too. A Type 4 Ethernet Segment route with an all-zero ESI names no
  multihomed segment (RFC 7432 §8.1.1) and is now handled as RFC 7606
  treat-as-withdraw for its UPDATE instead of a session reset.
- An EVPN Type 2 route with MAC Address Length 0 no longer resets the
  session. RFC 9135 §9.1.1 makes it treat-as-withdraw: its UPDATE withdraws
  its other routes, and the route itself is dropped. Because the MAC Address
  Length is part of the route key (RFC 7432 §7.2), it never removes the
  peer's 48-bit route for the same MAC, in an announcement or a withdrawal,
  and it is never reflected. A Type 5 route announced with both a non-zero
  ESI and a non-zero gateway IP is now treat-as-withdraw (RFC 9136 §3.2)
  instead of being accepted and reflected. An `MP_UNREACH_NLRI` whose EVPN
  routes were all dropped, including unsupported route types, is no longer
  mistaken for End-of-RIB. Likewise, an `MP_REACH_NLRI` whose NLRI were all
  dropped still counts as carrying NLRI, so a treat-as-withdraw error in its
  UPDATE no longer escalates to a session reset (RFC 7606 §5.2).
- Unicast export explain reports `outbound_prefix_limit_reached` when a
  peer's outbound maximum withholds a net-new prefix, including the family,
  limit, and usage. Grouped peer explanations use the same admitted route
  view as advertised listings; admitted prefixes remain exportable at the
  limit.
- `bgp_gr_stale_routes{peer}` now falls as a reconnected peer re-advertises
  or withdraws its stale routes before End-of-RIB, and when the GR timer
  purges routes, either at promotion to LLGR (families without LLGR and
  `NO_LLGR` routes) or while older LLGR-stale routes remain. It was set only
  at GR entry, End-of-RIB and the LLGR sweep, so it overstated the retained
  routes in between. The gauge now reads per-family counters the RIB
  maintains on every stale-route change instead of scanning the peer's
  routes. Tearing down a peer whose only remaining retention was an LLGR
  deadline from an earlier restart now also clears its `bgp_gr_active_peers`
  and `bgp_gr_stale_routes` series. See
  [Graceful Restart](docs/reference/operations.md#graceful-restart).
- Bound peer-pushed Address-Prefix ORF state to 4,096 entries per peer and
  AFI/SAFI. An overflowing group is rejected without changing the installed
  filter or ending the session; `REMOVE` and `REMOVE-ALL` can free capacity.
  Sequence-keyed entries avoid rescanning the list for each update. Warnings
  and `bgp_orf_capacity_rejections_total{peer,family}` report rejected groups.
- `/readyz` and `GetHealth` no longer miss their 200 ms deadline when many
  peers enter graceful restart at once. The RIB answered the probe promptly,
  but then kept its runtime worker while it applied the rest of the queued
  GR entries, and the answered probe could not run on another worker. At
  200 simultaneous disconnects that delay was about 200 ms. The RIB and the
  peer manager now yield after they answer a readiness probe.
  Graceful-restart handling and the deadline are unchanged.
- `/readyz` and `GetHealth` no longer report the peer manager as timed out
  shortly after a large SIGHUP reload. Reload settlement publishes the
  configured peer owners to the RIB, and the peer manager stopped answering
  readiness probes while it waited for that acknowledgement. After an
  export-policy change on 1000 peers, the RIB can take 1-2 s to acknowledge
  while it works through post-commit export updates. The peer manager now
  answers readiness probes and neighbor reads during that wait. The 200 ms
  deadline is unchanged.
- In arouteserver mode, `rs-config-render` no longer drops per-client options
  without a word. A client `password` now renders as the neighbor's
  `md5_password`, an effective `roles.strict_mode: true` renders
  `strict_role = true`, and per-client `irrdb.enforce_origin_in_as_set` and
  `enforce_prefix_in_as_set` apply to that client only. A client value of
  `ipv4_pref_len`, `ipv6_pref_len`, `reject_invalid_as_in_as_path`, or
  `rpki_bgp_origin_validation.reject_invalid` that differs from the general
  one, `graceful_shutdown.enabled: false`, `prepend_rs_as`, a `local_role`
  other than `rs`, `custom_options`, and `16bit_mapped_asn` while control
  communities are on are refused with exit 2 naming the client and key.
  An unknown key in a client's `cfg` or `filtering` map now fails the parse
  with exit 1. See the
  [renderer README](tools/rs-config-render/README.md).
- Because the rendered `config.toml` can now carry MD5 keys, arouteserver
  mode writes its output the way IXP Manager mode does: `--out-dir` must be
  absent or an empty, non-symlink mode-0700 directory, and every file is
  created mode 0600. See the
  [renderer README](tools/rs-config-render/README.md).
- `rbgp events sessions` and `ListSessionEvents` `lost` rows now end with
  the teardown cause recorded when the session left Established: the sent
  or received NOTIFICATION code, subcode and description with any valid
  RFC 9003 shutdown communication (sanitized), a transport cause, or
  `closed without NOTIFICATION`. The cause is no longer missing, and it is
  not taken from `Last Error`, which a later failed reconnect overwrites
  and a clean close leaves stale. The
  [peer-flap runbook](docs/cookbook/peer-flap-triage.md) shows the
  output.

### Documentation

- A generated [capability evidence table](docs/reference/capabilities.md)
  links route reflection, BMP export, and the FlowSpec controller to the
  dated interop evidence behind each one, with behavior and compatibility
  shown separately; it promotes nothing. A curated leg index at the top of
  the [interop results](docs/interop.md#curated-leg-index) and a new
  [labs index](labs/README.md) share one navigation slug per scenario
  with the cookbook pages, while M-series leg names stay unchanged. The
  stable-surface checker and the public docs contract fail when a generated
  page drifts from its sources.
- Document the FRR 10.7.1 requirements for a shared all-active Ethernet
  Segment: use `highest-preference` and give FRR the higher DF preference.
  Stock FRR on Linux does not filter BUM when it is non-DF, so with
  rustbgpd as DF the CE receives each BUM frame twice; this is a known
  limitation. A new interop receipt covers FRR-DF forwarding and carrier
  recovery, the rustbgpd-DF duplicate, and the default-modulo case.
- Published-crate versions now have one source: each crate's manifest. The
  `rustbgpd-wire` and `rustbgpd-rpki` README install snippets name the
  version being published, so the crates.io page of the next release no
  longer shows the previous one, as wire 0.24.0 and rpki 0.6.0 did. The
  release preflight fails on a mismatch, including in the coordinated
  version set of the [embedding guide](docs/reference/embedding.md)
  examples. The guide links to each crate's `CHANGELOG.md` instead of
  restating its release history, and
  `docs/reference/published-crate-versions.json` is removed.
- Clarify that the fully compensated runtime-config outcome marker applies to
  neighbor, peer-group, and policy mutations; link the separate
  `ApplyEvpnRuntime` failure status guidance.

### Upgrade notes

- Config validation now rejects an export policy whose `set_next_hop`
  (`"self"` or an address) can reach an `ipv4_labeled_unicast`,
  `ipv6_labeled_unicast`, `l3vpn_ipv4_unicast` or `l3vpn_ipv6_unicast` route
  on the neighbor, peer group or dynamic range it is bound to. The rewrite
  used to be applied while the received labels were kept, and those labels
  are valid only at the received next hop (RFC 8277 §3.2.2), so the
  reflected traffic was black-holed. This is an operator-visible
  compatibility change: an existing configuration with such a binding fails
  to start, and a SIGHUP or API change carrying one is refused, until it is
  corrected. Bind the policy only to unicast peers, or in `.rpol` guard the
  action with `route.family == ipv4-unicast` or
  `route.family == ipv6-unicast`. The error names the family, the policy and
  the binding. Policy evaluation and explain no longer apply a next-hop
  action to a labeled or VPN route. See
  [route modifications](docs/reference/configuration.md#route-modifications-set-actions).
- Embedders of the published crates: `rustbgpd-wire` 0.25.0 changes EVPN
  decode and validation behavior without changing any public item or
  signature. `decode_evpn_nlri` accepts an all-zero ESI in Type 1 and Type 4
  routes, and `validate_evpn_announcements` rejects a zero-ESI Type 4 and a
  Type 5 carrying both a non-zero ESI and a non-zero gateway IP, so
  `UpdateMessage::parse_revised` reports them as treat-as-withdraw.
  `parse_revised` also treats a Type 2 route with MAC Address Length 0 as
  treat-as-withdraw instead of returning an error. `rustbgpd-fsm` 0.12.0 and
  `rustbgpd-rpki` 0.7.0 move to wire 0.25 with no other API change; upgrade
  the three together.
- EVPN route reflectors: a VPWS PE advertising single-homed services with a
  zero-ESI Type 1 route no longer flaps its session and every family on it.
  A zero-ESI Type 4 route, a Type 2 route with MAC Address Length 0 and a
  Type 5 route carrying both a non-zero ESI and a non-zero gateway IP are now
  treat-as-withdraw instead of a session reset (the zero-length-MAC case) or
  reflection (the Type 5 case). Each announced case counts as
  `bgp_update_malformed_total{disposition="treat_as_withdraw"}` and the
  session stays up.
- `rs-config-render` in arouteserver mode now renders client `password`,
  `roles.strict_mode` and per-client IRR enforcement that it used to drop
  silently, so an MD5 member that never established can now come up, and a
  strict-role or stricter per-client filter setting is no longer relaxed. A
  site that relied on any refused per-client override gets exit 2 until it is
  removed; `roles.enabled: false` remains a documented divergence. A refresh
  loop that re-renders into the previous candidate directory now exits 8
  without writing; remove the directory before each render, as the
  [cookbook loop](docs/cookbook/ixp-filter-pipeline.md) does.
- The `reason`/`summary` text of `lost` rows from `rbgp events sessions` and
  `ListSessionEvents` gains a `; <cause>` suffix naming the teardown cause.
  The JSON fields are unchanged; update consumers that match the full text.
- `rbgp neighbor`, `ListNeighbors` and `GetNeighborState` can now return a
  row for a dynamic neighbor that has no session or configuration while the
  RIB retains its GR or LLGR stale routes, marked `retention_only`. Consumers
  that treat every listed neighbor as configured should check that field.
- `bgp_max_prefix_usage`, `bgp_max_prefix_limit`, `bgp_max_prefix_headroom`
  and `bgp_max_prefix_blocking` gain a series per non-unicast family whose new
  `max_prefixes_<family>` bound is set, using the family name as the `scope`
  label value. Dashboards and alerts that assume only the existing scopes
  should account for the new values.
- `bgp_gr_stale_routes{peer}` now tracks the retained stale routes
  continuously instead of holding its GR-entry value until End-of-RIB or the
  LLGR sweep, so it reads lower during recovery than before. Alerts tuned to
  the old value may need review.
- The shipped `rustbgpd.service` now starts the daemon with
  `--runtime-state-dir /var/lib/rustbgpd` and runs
  `rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd` as
  `ExecStopPost=`. The daemon refuses to start when `--runtime-state-dir`
  differs from the config's `runtime_state_dir`, so a deployment that sets a
  different `runtime_state_dir` must change both unit lines to match before
  restarting. With no core-isolation receipt the stop hook exits 0 without
  touching any link. Supervisors without a stop hook should run the same
  command after the daemon exits when `[evpn_core_isolation]` is enabled. See
  the [systemd notes](docs/how-to/deployment.md#systemd).

## [0.76.0] — 2026-10-11

### Added

- `just bench-converged-rejoin <out-dir> <base> <head>` measures the
  reloadstall converged-rejoin (GR helper) flapstorm, base against head at a
  low and a high K in alternating order, one fresh daemon per cell behind the
  quiet-host gate. Its shape and bars are written to `campaign.json` before
  the first cell, and `ACCEPTANCE` overrides the bars from a JSON file. The
  verdict is PASS, FAIL or INVALID, and any missing or malformed cell makes
  it INVALID. `SMOKE=1` runs a small pipeline check that applies every
  validity check but no performance bar, and `DRY_RUN=1` prints the plan.
  See
  [`bench/scale/reloadstall/README.md`](bench/scale/reloadstall/README.md#converged-rejoin-ab-campaign).
- Conditional advertisement conditions accept prefix ranges (alpha, outside
  the v1 inventory). A `condition_prefixes` entry may be a table such as
  `{ prefix = "10.0.0.0/8", le = 24 }` or
  `{ prefix = "2001:db8::/32", ge = 48, le = 64 }`, with prefix-list `ge`/`le`
  semantics, beside the existing exact strings. Invalid bounds are load
  errors. Ranges are tracked as routes change, without a table walk.
  `rbgp policy conditional-advertisements` and
  `PolicyService.ListConditionalAdvertisements` report each range's bounds,
  its count of present prefixes, and up to eight of them. See
  [configuration](docs/reference/configuration.md#conditional-advertisements).
- Conditional advertisement status and peer-group attachment (alpha, outside
  the v1 inventory). `rbgp policy conditional-advertisements` (alias
  `conditional`) and the new `PolicyService.ListConditionalAdvertisements` RPC
  (`sensitive_read` tier, 2 s deadline) list each installed definition with
  every condition prefix's observation, the applied gate (`pending`,
  `advertise`, or `suppress`), the settle timer and its remaining time, and
  the attached neighbors; `--json` prints the same fields.
  `[peer_groups.<name>] conditional_advertisements` attaches definitions to
  every static member that sets no list of its own, with the
  `export_policy_chain` override rule; dynamic neighbors do not inherit it.
  `SetPeerGroup` keeps the configured group value, and a SIGHUP reload that
  changes it runs on the generation route. See
  [configuration](docs/reference/configuration.md#conditional-advertisements).
- Conditional advertisement for IPv4 and IPv6 unicast (alpha, outside the v1
  inventory). `[policy.conditional_advertisements.<name>]` defines an
  `advertise_policy` predicate, `advertise_if = "present" | "absent"`, exact
  `condition_prefixes`, an optional `condition_policy`, and a `settle_time`
  debounce (default 5 s); static neighbors attach definitions with
  `conditional_advertisements = [...]`. Matching routes are advertised to an
  attached neighbor only while the condition holds. The gate runs last,
  just before the neighbor's export chain, in every unicast export mode
  (single best, Add-Path, `per_client_best`, ORR); a suppressed route is
  withdrawn silently, and an `advertise_policy` evaluation error suppresses.
  Conditions react to route changes rather than a scan timer. Attached
  neighbors use the per-peer export path with the update-group reason
  `conditional_advertisement`, and `rbgp rib --prefix P advertised PEER
  --explain` reports `conditional_advertisement_suppressed` or
  `conditional_advertisement_eval_error`. New metrics:
  `bgp_conditional_advertisement_condition`,
  `bgp_conditional_advertisement_permitted`, and
  `bgp_conditional_advertisement_transitions_total`; a `condition_policy`
  evaluation error counts on `bgp_policy_eval_errors_total` with
  `direction="condition"`. See
  [configuration](docs/reference/configuration.md#conditional-advertisements)
  and [ADR-0137](docs/adr/0137-conditional-advertisement.md).
- The unsent-data threshold experiment can run isolated container RTT legs
  with daemon-only cgroup accounting, receiver-ingress delay and live TCP RTT
  evidence. The native namespace path now uses the same ingress shaping and
  rejects missing delay or dropped packets. Production defaults are unchanged.
- `[[ethernet_segments]]` accepts `esi = "auto-lacp"`, which derives the
  RFC 7432 §5 Type 1 ESI from the CE's LACP system MAC and port key as
  reported by the 802.3ad bond named by `interface`. Readiness is checked at
  runtime: the daemon and `rustbgpd --check` do not depend on the bond. The
  segment originates nothing while its bond is missing, down, not 802.3ad,
  or partnerless, logging the reason. It is added when LACP converges, and
  it is withdrawn and re-originated under the new ESI when the CE is
  replaced, with no restart. Type 2 (STP) derivation is not implemented.
  See
  [Auto-derived ESI](docs/reference/configuration.md#auto-derived-esi-lacp-type-1).
- `esi = "auto-lacp"` Ethernet Segment readiness is visible outside the log.
  The new `evpn_es_auto_esi_state{interface, state}` gauge is a state set
  per configured bond, with `state` either `ready` or the not-ready reason
  (`no_partner`, `down`, `not_lacp_mode`, …). `rbgp doctor` adds an
  `evpn.es.<interface>.auto_esi` check that names the reason, and the shipped
  alert rules add `EvpnAutoLacpSegmentNotReady` (not ready for 10 minutes).
  See
  [Auto-derived ESI](docs/reference/configuration.md#auto-derived-esi-lacp-type-1).
- Allow single-homed VLAN-aware bundle members to bind an IP-VRF configured
  with `overlay_index_mode = "interface_less"`. Routed Type 5 prefixes retain
  Ethernet Tag `0` and the separate IP-VRF L3VNI, RD, route targets and Router
  MAC; member Type 2/3 routes retain their Ethernet Tags. Linux SVI/VRF
  attachments remain operator-provisioned. Bundle multi-homing, locally
  assigned VNIs, non-zero-tag Type 5, and GW-IP/ESI overlay-index resolution
  through bundle members remain unsupported. A
  [local SR Linux 25.10.1 receipt](docs/artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies routed forwarding, Type 5 withdrawal and binding reloads; EVPN
  remains alpha. See the
  [bundle configuration](docs/reference/configuration.md#vlan-aware-bundle-members).
- `rbgp evpn instances` and the `ListEvpnInstances` API now report, per
  L2VNI, the remote Type 1 EAD-per-EVI and Type 2 routes that the VTEP
  does not program, by reason (for example `ethernet_tag_mismatch`). The
  new `EvpnInstanceState.remote_route_drop_counts` field carries the same
  current values as the `evpn_l2_remote_route_drops{vni,reason}` gauge.
  The human output adds `remote-route-drops=[reason=N,...]` when a VNI has
  drops; JSON adds `remote_route_drop_counts`. See
  [the API reference](docs/reference/api.md#list-local-evpn-instances).
- The VTEP now counts remote Type 1 EAD-per-EVI and Type 2 routes that
  match a local L2VNI by VNI and route target but carry another Ethernet
  Tag. Before, it skipped them silently. The new
  `evpn_l2_remote_route_drops{vni,reason}` gauge reports them with reason
  `ethernet_tag_mismatch`. The routes stay in Adj-RIB-In and are still
  reflected. `[[evpn_instances]]` also gains `service_interface` and
  `ethernet_tag` for the VLAN-aware bundle service, validated against the
  bundle rules. See
  [the configuration reference](docs/reference/configuration.md#validation).
- A daemon started with no `[[ethernet_segments]]` now takes its first
  Ethernet Segment live. SIGHUP or `ApplyEvpnRuntime` can add an explicit-ESI
  segment or an `esi = "auto-lacp"` segment without a restart, where both
  were rejected with `FAILED_PRECONDITION` before. The segment orchestrator
  starts with the first committed segment; the `auto-lacp` readiness probe
  starts the first time the committed config names an `auto-lacp` bond. A
  refused or failed apply starts neither. Coordinated shutdown drains a
  live-started orchestrator the same way as one started at boot. See
  [Auto-derived ESI](docs/reference/configuration.md#auto-derived-esi-lacp-type-1).
  **Operator-visible:** on a daemon with no Ethernet Segment,
  `SetEthernetSegmentDrain` for an unconfigured ESI now returns `NOT_FOUND`
  instead of `UNAVAILABLE`.
- EVPN preference DF election now honors RFC 9785 Don't-Preempt recovery:
  recovering segments wait three seconds for remote Type 4 routes (within
  30 seconds of daemon start, also until an L2VPN/EVPN session is
  established, every established one has sent End-of-RIB, and
  graceful-restart selection deferral no longer holds L2VPN/EVPN), inherit
  a protected reference PE's preference with DP=0, and restore configured
  values when becoming the reference. Equal-preference elections prefer
  DP=1 before the lowest originator IP. Explicit administrative DF changes
  still force a switchover; mixed DP and remote routes arriving after the
  wait cannot guarantee non-preemption. Single-active attachment circuits
  stay blocked during the recovery wait.
- `EvpnService.ListEthernetSegments` and `rbgp evpn es list` report the DF
  preference and Don't-Preempt bit the local Type 4 route carries
  (`advertised_df_preference`, `advertised_df_dont_preempt`) beside the
  configured values, and whether RFC 9785 recovery is still waiting for
  remote Type 4 routes (`df_recovery_pending`,
  `df_recovery_remaining_ms`). The advertised values differ from the
  configured ones while a recovering PE inherits another PE's preference.
- The VTEP now serves single-homed VLAN-aware bundle members
  (RFC 8365 §5.1.2, ADR-0092). An `[[evpn_instances]]` row with
  `service_interface = "vlan_aware_bundle"` and an explicit `ethernet_tag`
  is accepted. It originates its IMET and its local MAC-only, MAC+IP and
  SVI-MAC Type 2 routes under that Ethernet Tag, and programs remote Type 2
  and Type 3 routes only when they carry its tag, its VNI and a bundle
  route target. The FDB rows land on the member's `bridge_vlan`, so the
  same MAC under two tags is kept in two VLANs. For a bundle member,
  `evpn_l2_remote_route_drops` now also counts `vni_mismatch` (route target
  and tag select the member but the VNI differs) and
  `multihoming_unsupported` (a multi-homed Type 2 or an EAD-per-EVI route).
  For every L2VNI it also counts received IMET routes under another
  Ethernet Tag as `ethernet_tag_mismatch`. `ListEvpnInstances` adds
  `service_interface` and `ethernet_tag`, and `rbgp evpn instances` shows
  `service=vlan-aware-bundle ethernet-tag=N` for bundle members. Members
  cannot join an Ethernet Segment or link an `ip_vrf`, and non-zero-tag
  Type 5 routes are still not imported. See
  [VLAN-aware bundle members](docs/reference/configuration.md#vlan-aware-bundle-members).
- Experimental Link-Local Next Hop capability 77 negotiation for explicitly
  interface-bound IPv6 link-local peers, following
  `draft-ietf-idr-linklocal-capability-06`. Opt in per neighbor or peer group
  with `link_local_next_hop = true` (default `false`); config load rejects it
  on a neighbor or dynamic range without an interface-bound link-local
  address, and a toggle resets the session to renegotiate OPEN. Negotiated
  IPv4 and IPv6 unicast can use a 16-byte link-local next hop; IPv4 also
  requires Extended Next Hop. Peers without the capability keep the legacy
  IPv4 encoding. This draft feature is outside the unicast v1 compatibility
  contract.
- Fleet import policy counters support opt-in partial results during peer churn:
  `GetPolicyStats.allow_partial` and the CLI's `--allow-partial` option retain
  usable import/both rows and identify exited sessions in
  `incomplete_peer_addresses`. Default requests still fail whole; deadlines,
  unavailable counters, stopped owners, export and dataset errors remain errors.
- Alpha route flap dampening configuration preparation and a pure RFC 2439
  penalty/decay engine with bounded, removable reuse scheduling. Effective
  enablement is rejected until received-route integration exists; no routes
  are dampened, and omitted settings preserve existing behavior. See the
  [configuration reference](docs/reference/configuration.md#route-flap-dampening-preparation-alpha).
- Route flap dampening preparation now retains accepted source provenance through
  transport registration and queued RIB input, with read-only engine inspection,
  input revision cutoffs, and bounded history retirement. Effective enablement
  remains rejected; no routes are dampened.
- `bgp_rpki_cache_end_of_data_age_seconds{cache}` reports the seconds since
  each configured RTR cache's last accepted End of Data, computed at scrape
  time from the daemon's monotonic clock, so it matches the age
  `rbgp rpki caches` shows. The series appears with the first End of Data,
  keeps advancing through an ordinary disconnect while the contribution is
  retained, restarts on each new End of Data, and is removed on a flush or
  expiry. The shipped `RpkiCacheDataNearExpiry` alert (warning) fires when
  less than a quarter of `bgp_rpki_cache_effective_expire_seconds` remains
  before the retained data expires, for a disconnected cache and for a
  connected session that stopped refreshing.

### Changed

- Peers that reconnect together into the same plain update group now get
  their initial tables in one deferred-registration turn. The group table is
  replayed once, one exact-export probe pass covers every member whose
  session profile is proven equivalent, and transport encodes the shared
  announcement once, with each member's own routes excluded. Previously each
  joiner paid a full replay, probe and encode, one after another. Each
  member keeps its own route-server control, OTC, ORF, policy-filtered
  counters, prefix limits and End-of-RIB, sent after its table. Per-client-best,
  Add-Path, ORR, ORF, conditional-advertisement and mismatched-profile peers,
  and route-server members whose table carries control communities for them,
  are still served one at a time. A turn takes at most 64 joiners.
- Refresh the live comparison and interoperability pins to BIRD 3.3.3 and
  GoBGP 4.10.0. Published comparison receipts and version-specific
  interoperability controls retain their measured versions.
- A neighbor snapshot admitted while a configuration transaction waits no
  longer holds that transaction until every session has answered. The peer
  manager captures its half of each row and queues every session's state
  query before it resumes; a separate task joins the replies. Reload
  completion therefore no longer waits for a `ListNeighbors`, gNMI neighbor
  or `TestPolicy` peer read that overlaps the RIB commit
  ([ADR-0132 amendment](docs/adr/0132-operator-read-path.md#amendment-2026-10-10-reads-overlapping-reload-completion)).
- Clean grouped export-policy transitions retain successful prestaged wire
  probes across route additions and withdrawals, rechecking changed rows and
  each target's wire ceiling before publication. Rejected or stale proofs retain
  the full fenced validation path.
- Include the IPv4/IPv6 FlowSpec controller role in the existing narrow v1
  compatibility inventory: `AddFlowSpec`, `DeleteFlowSpec`, and selected,
  retained local-intent and committed advertised `ListFlowSpecRoutes` modes.
  Receive-side validation, its shared diagnostic fields, remote received mode,
  `Config.flowspec`, FlowSpec CLI surfaces, GR/LLGR guarantees and dataplane
  enforcement remain outside the promise. The existing pre-v1 rules apply
  during 0.x; inventoried surfaces remain functional throughout 1.x after
  v1.0. See the [controller boundary](docs/reference/v1-stable-contract.md#flowspec-controller-boundary).
- Grouped initial unicast dumps now clone routes directly into their final
  shared announcement slices after filtering borrowed group entries. This
  avoids a temporary vector of route shells and its full copy during peer
  rejoin, while preserving source exclusion, route-server control rewrites,
  next-hop overrides, and exact-export admission.
- RIB readiness checkpoints use channel wake notifications to skip the owner
  mutex during steady idle service, while retaining the existing readiness and
  summary budgets during route replay and policy replacement.
- IRR reload receipts capture native scope and competitor container cgroup
  memory peaks through harness completion, before lifecycle probes or teardown.
  Summaries label these sources and require zero actual swap peak; historical
  receipts retain their existing timing and RSS validation.
- Explicit neighbor enable now retains the shared configuration coordinator
  through peer-manager settlement, including when its RPC client disconnects.
  Internal route-flap history preparation adds committed owner publication,
  admission-pinned wire classification and bounded test histories with owned
  source-capacity recovery. Effective dampening remains rejected; production
  does not install histories, retention limits, suppression or a decay timer.
- Compatible, already queued unicast route-refresh requests share one bounded
  replay inventory and announcement encoding. Each peer retains its own source
  exclusion, export checks, prefix limits, refresh markers and retry state.
  In the measured 200-peer IPv4 route-reflector shape with 400,000 prefixes,
  50 concurrent refreshes completed in 0.257–0.295 s instead of 10.469–11.019 s;
  round-end daemon RSS was 3–19 MiB higher in matched rounds. See the
  [dated A/B receipt](docs/perf/shared-route-refresh-2026-10-11.md) for scope.
- Skip redundant per-route rejection reconciliation when every exact-export
  probe succeeds and the peer has no rejected routes, including initial-table
  exports. Exact wire validation and table-before-End-of-RIB ordering remain
  enforced. In a measured 700-peer, 400,400-prefix ordinary flap workload, the
  first-survivor UPDATE p50 fell from 130.086 to 106.426 ms; see the
  [qualification receipt](docs/perf/initial-table-reconciliation-2026-10.md)
  for scope, returning-peer completion and withdrawal-tail diagnostics.
- Published crates: `rustbgpd-wire` 0.23.0 → 0.24.0 (breaking),
  `rustbgpd-fsm` 0.10.0 → 0.11.0 and `rustbgpd-rpki` 0.5.0 → 0.6.0. Wire adds
  capability 77 encode/decode with context-dependent link-local next-hop
  validation, makes `UpdateValidationOptions` `#[non_exhaustive]`, matches
  RT-Constrain memberships independently of origin AS, classifies Type 3
  IMET as dataplane input, and adds the non-default
  `strict-encode-invariants` feature. FSM adds opt-in capability 77
  advertisement and negotiation; RPKI adds
  `VrpManager::with_end_of_data_observer`. FSM and RPKI move their public
  wire dependency to 0.24, so embedders upgrade the three together. See the
  [wire](crates/wire/CHANGELOG.md), [fsm](crates/fsm/CHANGELOG.md) and
  [rpki](crates/rpki/CHANGELOG.md) changelogs.

### Fixed

- Local `docker build` runs no longer link another tree's code when the
  source files are older than the artifacts in the shared Cargo target
  cache. The builder stages touch the copied sources before `cargo build`,
  so every workspace crate is rebuilt from the build context. Images also
  record a content hash of their Rust build inputs at
  `/usr/local/share/rustbgpd/source-id`; compare it with
  `scripts/source-id.sh` in the intended tree, as described in
  [the interop guide](docs/interop.md#prerequisites).
- EVPN administrative DF preference, algorithm, and Don't-Preempt changes
  retain desired BUM suppression and bound single-active AC blocking while
  replacement routes await acknowledgement. Election still runs immediately
  after origination without a recovery timer, and the replacement EAD-per-EVI
  route is advertised even when the local PE remains non-DF.
- `ApplyEvpnRuntime` no longer returns `FAILED_PRECONDITION` for a failed
  converge that changed live EVPN state. When a rollback step does not
  restore the committed model, or a failing Type 3 IMET step may have taken
  effect without an acknowledgement, the apply now returns `INTERNAL` with a
  message saying the state was not restored. `FAILED_PRECONDITION` is kept
  for failures with no effect and for fully rolled-back ones. A rollback to
  an actor that exited counts as restored only when that actor never
  received the candidate. See the
  [EVPN runtime API](docs/reference/api.md#evpnservice).
  **Operator-visible:** some converge failures change status from
  `FAILED_PRECONDITION` to `INTERNAL`. EVPN is alpha and outside the v1
  compatibility surface.
- EVPN runtime failures with fully acknowledged compensation retain the committed
  coordinator without degrading it. SIGHUP reports an EVPN rejection as
  `rejected_no_effect` when no other reload step changes runtime state, or
  `known_partial` alongside independently accepted changes. Unacknowledged effects,
  failed rollback, and previously committed decomposed steps still fence the reload.
- LACP partner netlink errors retain their underlying I/O error in the standard
  error chain.
- The EVPN dataplane now restores a remote-MAC VXLAN self row that is
  deleted out of band while its bridge master row stays. Previously the
  reconciler treated a row with no destination as matching the route,
  so unicast frames to that MAC fell back to the VXLAN port's flood
  entries, if it had any, until the route changed.
  **Operator-visible:** a `bridge fdb replace … self dst …` written
  without `extern_learn` over a rustbgpd-owned row is now treated as an
  operator takeover, as an unmarked static master row already was.
  rustbgpd relinquishes the row, counts it in the foreign-state counters,
  and leaves it in place on withdrawal and shutdown instead of rewriting
  it.
- The EVPN dataplane now reads the VXLAN destination of each kernel FDB
  row it dumps. The netlink decoder returns `NDA_DST` in an `AF_BRIDGE`
  message as raw bytes, which the dump discarded, so on Linux every
  remote-MAC row appeared to have no destination and the reconciler's
  check of an owned row's destination against its route never saw a
  mismatch.
- BUM traffic now reaches remote VTEPs. A VTEP originated its own Type 3
  IMET but ignored received ones, so broadcast, unknown-unicast and
  multicast frames from local hosts had no VXLAN destination unless the
  operator added static flood rows. Each received IMET with an
  ingress-replication PMSI that passes the instance's import check now
  programs one `00:00:00:00:00:00 … self extern_learn` row on the
  instance's VXLAN port (with `src_vni` on SVD ports); a withdrawal
  removes the row. IMETs with another PMSI tunnel type are skipped with a
  logged reason.
  **Operator-visible:** a VNI that still has a static zero-MAC row
  without `extern_learn` is left alone and logged as foreign; delete those
  rows to hand the flood list to the daemon. See
  [BUM flooding](docs/how-to/evpn-vtep-setup.md#bum-flooding-ingress-replication).
- EVPN Ethernet Segments now hold every DF algorithm in non-DF state during
  the initial three-second wait after startup, live addition, or undrain.
  During boot, election also waits for EVPN End-of-RIB and GR selection
  release, bounded by 30 seconds. Desired BUM suppression and bound
  single-active AC blocking are published before route origination can wait
  for a reply; enabled Linux enforcement applies these asynchronously to
  configured, resolvable ports.
  Ordinary segments advertise their Type 4/EAD-per-ES candidate routes
  during the wait; Don't-Preempt recovery keeps its publication delay.
  The existing `df_recovery_pending` and `df_recovery_remaining_ms` fields
  now expose the wait for all algorithms. Kernel defaults before daemon
  startup are unchanged.
- EVPN routes the VTEP originates from `[[evpn_instances]]` and
  `[[ethernet_segments]]` now carry the BGP Encapsulation extended community
  for VXLAN (tunnel type 8), as
  [RFC 8365 §5.1.3](https://www.rfc-editor.org/rfc/rfc8365.html#section-5.1.3)
  requires. This covers Type 2 MAC and MAC+IP routes (including SVI MACs),
  Type 3 IMET, Type 1 EAD-per-ES and EAD-per-EVI, and Type 4 ES routes, for
  VLAN-based instances and VLAN-aware bundle members alike. Previously only
  native Type 5 origination and `InjectionService/AddEvpnRoute` attached it.
  **Operator-visible:** peers that require a matching encapsulation before
  installing a route now accept these routes, and `rbgp evpn` shows
  `encap=vxlan` on them.
- Keep EVPN DF recovery deadlines ahead of queued route events, and revalidate
  pending segment starts after withdrawal acknowledgements and configuration
  changes so removed or drained segments do not originate stale candidates.
  Publish each replacement's non-DF forwarding state before waiting for another
  segment's withdrawal, retaining that segment's owned attachment circuit gate.
  Recheck live segment intent after startup and election acknowledgements before
  further advertisements, retaining complete forwarding suppression while stale
  owned routes withdraw.
- An EVPN runtime apply that daemon shutdown cuts off after it published to
  the segment and Type 2 originator actors now returns `UNAVAILABLE` with a
  message saying the published state was not restored. It used to return
  `FAILED_PRECONDITION`, which reports no effect, although the publishes
  stayed in place until the shutdown drained those actors. See the
  [EVPN runtime API](docs/reference/api.md#evpnservice).
- A remote EVPN Type 5 route with a non-zero Ethernet Tag is no longer
  imported into a matching IP-VRF. It is counted as `non_zero_ethernet_tag`
  in `evpn_ip_vrf_remote_prefix_drops`, as
  [ADR-0092](docs/adr/0092-evpn-vlan-aware-bundle-service.md) requires.
  The route is still reflected, and no NOTIFICATION is sent.
- An IPv4 unicast route whose import policy sets `next-hop self` (or an IPv6
  next hop) is now advertised to iBGP peers and route-server clients with the
  next hop the import chose. Previously such peers received the address the
  route arrived with, while the RIB, FIB and `rbgp rib` used the rewritten
  one; with Extended Next Hop negotiated the route also fell back to a
  4-octet IPv4 `MP_REACH_NLRI`. eBGP and export-policy next-hop rewrites were
  not affected.
  **Operator-visible:** after upgrading, passthrough peers of such routes see
  the import-chosen next hop. A body IPv4 route given an IPv6 next hop on
  import is no longer exported to a passthrough peer without Extended Next
  Hop, matching routes received with an IPv6 next hop.
- IPv6 labeled-unicast and VPNv6 routes are no longer advertised with an IPv4
  next hop. An export `set next-hop` with an IPv4 address, typical of an
  export policy shared by IPv4 and IPv6 peers, gave these routes a 4-octet
  next hop under AFI 2 / SAFI 4, which receivers reject as malformed
  (RFC 8277), or a 12-octet RD + IPv4 next hop under AFI 2 / SAFI 128, which
  RFC 4659 does not define. An IPv4 `set next-hop` now does not apply to any
  route with IPv6 NLRI, as already for IPv6 unicast, and explain reports the
  route's kept next hop.
  **Operator-visible:** see
  [route modifications](docs/reference/configuration.md#route-modifications-set-actions).
  Export withholds any remaining labeled-IPv6 or VPNv6 route with an IPv4 next
  hop, including a VPNv6 route received with a 12-octet next hop, and counts
  it in `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`.
- Update-group per-source counters and the outbound grouping and
  export caches now hash IPv6 peer and next-hop addresses through the
  hasher's byte-string path, as IPv6 prefixes already do. Before this
  change, sequentially numbered IPv6 peers (`::1`, `::2`, ...) shared one
  hashbrown control byte and one starting bucket in those `FxHash` maps, so
  each lookup compared about half of the peers. IPv4 hash values are
  unchanged; no configuration, API, or wire behaviour changes.
- An IPv6 unicast route is no longer advertised with a 4-octet next hop in
  `MP_REACH_NLRI`; RFC 2545 §3 requires 16 or 32 octets. A receiver may reject
  such a route, treat it as withdrawn, or, as FRR 10.7.1 does, install it with
  an unusable `::` next hop. Import `next-hop self` on a session over IPv4
  transport, or an import or export `set next-hop` with an IPv4 address, could
  give an IPv6 route an IPv4 next hop that iBGP and route-server-client
  exports sent as is. Import `next-hop self` for an IPv6 route now resolves to
  the session's local IPv6 address, else `local_ipv6_nexthop`, and otherwise
  keeps the received next hop. An IPv4 `set next-hop` no longer applies to an
  IPv6 unicast route, matching FRR's `set ip next-hop`.
  **Operator-visible:** see
  [route modifications](docs/reference/configuration.md#route-modifications-set-actions).
  Export withholds any remaining IPv6 route with an IPv4 next hop from the
  peer and counts it in
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`.
- Labeled IPv4 (AFI 1 / SAFI 4) routes with an IPv6 next hop are no longer
  advertised to peers that did not negotiate Extended Next Hop for that
  family (RFC 8950 tuple 1/4/2). A route received with an IPv6 next hop, or
  given one by an export `set next-hop`, went out with a 16-octet next hop
  regardless. rustbgpd does not advertise 1/4/2, so such a route is now
  withheld from every peer and counted in
  `bgp_exact_export_rejections_total{reason="ipv4_requires_extended_next_hop"}`,
  as for VPNv4.
  **Operator-visible:** inbound, a labeled-IPv4 `MP_REACH_NLRI` with a 16- or
  32-octet next hop is now malformed (RFC 7606 §7.11) and resets the session
  with UPDATE Message Error / Optional Attribute Error, the same handling as
  IPv4 unicast without Extended Next Hop. Earlier releases accepted and
  reflected such routes. See
  [RFC 8950 notes](docs/reference/rfc-notes.md#rfc-8950--extended-next-hop).
- A unicast route whose outbound next hop is an IPv6 link-local address is
  no longer advertised outside the link it was learned on. This applies
  whether or not Link-Local Next Hop capability 77 is configured or
  negotiated. The route is still sent to an interface-bound peer on the same
  interface, or when the next hop is rewritten to a local address (next-hop
  self or `local_ipv6_nexthop`). Previously, IPv4 routes carried over Extended
  Next Hop were reflected between unnumbered peers on different interfaces,
  and a policy `set next-hop` to a link-local address reached peers on other
  links, with a next hop those peers cannot reach. An IPv6 unicast route whose
  only next hop is link-local now also requires capability 77.
  **Operator-visible:** each withheld route increments
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}` and logs
  a WARN with detail `link-local next hop cannot be advertised outside its
  interface scope`; a route previously advertised to that peer is withdrawn.
- A route carried in `MP_REACH_NLRI` no longer has a classic `NEXT_HOP`
  attribute next to it in eBGP exports of IPv6 unicast routes, BMP Loc-RIB VPN
  announcements or MRT EVPN RIB entries (RFC 4760 §3). An import policy that
  set a specific IPv4 next hop added that attribute to IPv6 unicast, VPN and
  EVPN routes. Locally originated EVPN routes stored one too, as `0.0.0.0`
  for an IPv6 VTEP. The next hop is now encoded only in `MP_REACH_NLRI`.
  **Operator-visible:** `InjectionService.AddPath` rejects an IPv6 prefix
  with an IPv4 `next_hop` with `INVALID_ARGUMENT`. IPv6 unicast
  `MP_REACH_NLRI` has no encoding for an IPv4 next hop. An IPv4 prefix with an
  IPv6 next hop (RFC 8950) is still accepted.
- Labeled IPv6 and VPNv6 export policies now discard the received link-local
  next hop and its interface scope when a `Specific` action changes the primary
  next hop, including Add-Path advertisements. Same-interface forwarding keeps
  its valid companion when the primary next hop is unchanged.
- MRT dumps, the shutdown warm checkpoint and BMP Loc-RIB announcements now
  carry exactly one `NEXT_HOP` for an IPv4 unicast route learned over BGP.
  The encoders added the route's next hop beside the received `NEXT_HOP`
  that the RIB keeps, so each entry carried the attribute twice, and after
  an import `next-hop self` the second copy was the stale received value.
  **Operator-visible:** with
  [`warm_cache_checkpoint_on_shutdown`](docs/reference/configuration.md)
  enabled, a daemon holding such a route never published a checkpoint (the
  shutdown log reported `warm bundle MRT recovery discarded N path
  attributes`); it now does. MRT files and BMP collectors receive one `NEXT_HOP`, the
  route's post-import-policy next hop. MRT files written by earlier releases
  still hold the duplicate; readers that follow RFC 7606 keep the first copy,
  which was already the post-policy next hop.
- An IPv6 next hop forwarded unchanged to an iBGP peer or route-server
  client no longer carries the source's link-local address to peers on
  other links. RFC 2545 §3 allows the link-local in a 32-octet next hop only
  when the speaker shares a subnet with both the next hop and the receiving
  peer. The received link-local is now forwarded only between
  interface-bound IPv6 link-local peers on the same interface; every other
  peer gets the 16-octet global next hop. This matches FRR's default. It
  applies to IPv6 unicast and to IPv4 unicast over Extended Next Hop.
  **Operator-visible:** a route server or reflector that peers over global or
  IPv4 transport now sends a 16-octet IPv6 next hop where it previously
  passed the source's 32-octet form through. A peer whose IPv6 route
  resolution depended on that forwarded link-local must resolve the global
  next hop instead.
- `SetPeerGroup` no longer clears peer-group fields its definition does not
  carry. Previously a gRPC edit (or a peer-group change applied by a SIGHUP
  reload on the sequential route) reset `role`, `strict_role`,
  `prefix_orf_receive`, `disable_ipv4_unicast`, the slow-peer, per-family,
  received and outbound prefix limits, `max_prefix_action`,
  `max_prefix_warning_percent`, `next_hop_ownership`, `interpret_rfc1997`,
  `rs_control_communities`, `send_non_transitive_extended_communities` and
  `log_level` on the group and reshaped its members without them; a gRPC
  edit also persisted the loss to the configuration file. These fields now
  keep their configured values.
- Keep rebuilt peer-group sessions provisional until configuration persistence
  and configured-owner publication settle. Clean compensation restores admission
  without advancing retained-history ownership; ambiguous acknowledgements remain
  fenced. Runtime dampening enablement remains rejected.
- `/readyz` and `GetHealth` no longer miss their 200 ms RIB deadline while
  the RIB answers a ROUTE-REFRESH with a full-table replay. With about
  400,000 prefixes, one replay held the RIB actor for roughly 180 to 280 ms
  without answering readiness. The replay now services the readiness lane at
  the same bounded checkpoints that initial table export uses. Replayed
  routes, End-of-RIB and Enhanced Route Refresh markers are unchanged, and
  ordinary queries and mutations still wait until the replay finishes.
- RT-Constrain matches VPN and EVPN route targets independently of the
  membership origin AS, so peers can import targets administered by another
  AS. Partial RT prefixes remain supported; /32 covers every RT value,
  while only the default /0 admits routes with no RT.
- Yield after every two published slices of shared update-group encoding so other
  session tasks can run during large exports. Cancellation wakes followers for
  ordinary fallback, preserving source exclusion and command order.
- Ending one session preserves registration metadata already staged by a
  replacement session, including negotiated capability and export context.
  Peer-group identity follows the registered session through replacement and
  collision failback, so its initial advertisements use the correct group policy
  and outbound prefix limits. Re-registering the same session preserves its
  accepted source and peer group unless explicitly replaced or cleared.
- Reflected labeled-unicast and VPN routes no longer carry the source's IPv6
  link-local next hop to peers on other links. RFC 4659 §3.2.1.1 and RFC 2545
  §3 (which RFC 4798 applies to labeled IPv6) allow the link-local half of a
  48-octet VPN or 32-octet labeled next hop only toward a peer sharing the
  link. As for IPv6 unicast, the received link-local is now forwarded only
  between interface-bound IPv6 link-local peers on the same interface; every
  other peer gets the 24-octet VPN or 16-octet labeled global next hop. This
  matches FRR's default.
  **Operator-visible:** a reflector or route server peering over global or
  IPv4 transport now sends the global-only VPNv6, labeled-IPv6, or
  IPv6-next-hop VPNv4 form where it previously passed the source's link-local
  through.

### Documentation

- Refresh the [BGP implementation comparison](docs/explanation/comparison.md)
  and [GoBGP parity page](docs/explanation/gobgp-parity.md) against their
  pinned releases: GoBGP v4.10.0 applies TCP-AO keychains to peer sockets,
  BIRD 3.3.3 does not implement RT-Constrain, conditional advertisement is
  listed as a shipped alpha feature, and RT-Constrain matching is described
  as Route Target prefix matching independent of the membership origin AS.
  The comparison, IXP evaluation and performance index now cite the
  2026-10-06 BIRD 3.3.3 IRR comparison and the v0.74.0 and v0.75.0 flagship
  soak passes.
- Refresh the GoBGP BMP qualification notes for the 4.10.0 pin. Incumbent
  route-reflector comparison still requires a qualified post-policy
  Adj-RIB-Out capture.
- Add a dated IRR reload comparison of unreleased rustbgpd source with BIRD
  3.3.3 and OpenBGPD 9.3 at 0% received-view overlap, with all 36 reload
  rows, memory windows and compact evidence. Preserve the broader released
  campaign as dated history; this adds no GoBGP performance result.
- Add a quiet-host memory receipt for import-explain cache sizing: daemon
  cgroup, settled RSS and allocator readings at the 4,096 default and raised
  ceilings, with exact eviction-count answers, supporting the flat 4,096
  explain cache default. Rejected-route retention was not exercised.
  See [the receipt](docs/perf/explain-cache-quiet-host-2026-10.md).
- Add the [export-probe S2 receipt](docs/perf/export-probe-delta-arcvec-2026-10.md)
  with exact timing bars, compact measurements, provenance, rejection checks
  and the CPU cost of the measured stall reduction.
- Record the first survivor UPDATE phase investigation across 18 member-flap
  rounds, with compact evidence, probe overhead and initial-table occupancy
  as the bounded follow-up lead.
- Correct the [BGP implementation comparison](docs/explanation/comparison.md#address-families)
  FRR RT-Constrain cell to `No`, scoped to FRR 10.7.1 and linked to upstream
  source.
- Record a same-session A/B of jemalloc's `background_thread:true` against
  the defaults on the S2, IRR reload, and operator-read cells. It raised the
  median daemon cgroup memory peak by 177 MiB (S2) and 93 MiB (IRR) for IRR
  reloads 17–30 ms faster, so the daemon keeps jemalloc's defaults. See the
  [receipt](docs/perf/jemalloc-runtime-options-2026-10.md).
- Add the [M119 SR Linux 25.10.1 receipt](docs/artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md)
  for single-homed VLAN-aware bundle VTEP origination, vendor import,
  ARP-driven forwarding and per-tag withdrawal/restore. EVPN remains alpha;
  multi-homing, IRB, local VNIs and non-zero-tag Type 5 remain deferred.
- Document the [policy-stats reload completion and cohort clocks after #2952](docs/perf/policy-transition-release-followup-2026-10-10.md),
  the isolated prefix-retirement step and prior attribution limits, and the prepared corrected S2/IRR
  comparison using the release binary through the main runner.
- Record the complete six-process reload receiver/publication measurement
  failure: both stall-overhead bars fail, with all native outcomes and joins
  retained. The [receipt](docs/perf/reload-boundary-attribution-2026-10.md)
  reports diagnostic limits without selecting a production optimization.
- Bound S2 reload CPU variation using all six retained process traces, with
  reproducible phase endpoints and explicit limits on cause attribution.
- Add a [policy-reload observer-tail diagnostic](docs/perf/reload-observer-tail-2026-10-06.md)
  with complete first-chunk attribution, recomputable compact evidence, and
  explicit instrumentation and receiver-processing limits.
- Add a runnable v0.75.0-to-pinned-main route-reflector upgrade trial and
  [RR shadow-trial guidance](docs/cookbook/route-reflector.md#shadow-trial),
  covering complete outgoing BMP snapshots, preserved reflection attributes,
  equality, and cluster-ID divergence with the existing comparator.
  External-incumbent qualification remains outstanding.
- Link operator SRv6 troubleshooting to the scoped contract and pinned interop
  receipts, and publish the RFC notes and path-attribute registry in the site manual.
- Record the [64 KiB](docs/perf/tcp-unsent-threshold-screen-2026-10.md) and
  [128 KiB](docs/perf/tcp-unsent-threshold-128k-screen-2026-10.md) TCP unsent-threshold
  screens with compact reproducible evidence. Both candidates missed the
  completion gate; [container sizing guidance](docs/benchmarks.md#current-evaluator-evidence)
  retains existing socket behavior and uses whole-cgroup reload peaks plus headroom.

### Upgrade notes

- The default EVPN `[[ethernet_segments]] df_preference` is now 32767, the
  value RFC 9785 §3 requires, instead of 32768. A highest-preference or
  lowest-preference segment that omits `df_preference` now ties with other
  implementations' default instead of winning (highest) or losing (lowest)
  against it, so the equal-preference tie-breaks (Don't-Preempt, then the
  lowest originator IP) decide the DF in mixed fleets. During a rolling
  upgrade, PEs relying on the implicit default disagree until all are
  upgraded: under `highest-preference` a not-yet-upgraded rustbgpd PE
  (32768) beats an upgraded one (32767), and under `lowest-preference` the
  upgraded PE wins. DF ownership can therefore move as PEs restart; set
  `df_preference` explicitly on every PE of the segment before upgrading.
  Set `df_preference = 32768` explicitly to keep the previous election.
  Default-modulo and highest-random-weight segments do not advertise
  preference and are unaffected; an explicit `df_preference = 32768` on
  them is still accepted.
- FlowSpec controllers must retain desired state and re-inject it after a
  daemon restart. Check explicit mutation outcomes and received/advertised
  view acknowledgements, including empty responses, when upgrading or rolling
  back to an older daemon. Unknown outcomes and ignored selectors do not prove
  unchanged, absent or advertised state. The promotion changes no configuration
  defaults or wire behavior; see the
  [controller upgrade guidance](docs/reference/v1-stable-contract.md#controller-upgrade-and-rollback).
- Embedders of the published crates: in `rustbgpd-wire` 0.24.0,
  `UpdateValidationOptions` is `#[non_exhaustive]` and gains
  `link_local_next_hop`; replace struct literals with
  `UpdateValidationOptions::default()` plus field assignment. The default
  retains strict validation. `RtcNlri::matches` no longer compares the
  membership origin AS, and `is_dataplane_route_type` now returns `true` for
  Type 3 IMET. `rustbgpd-fsm` 0.11.0 and `rustbgpd-rpki` 0.6.0 move to wire
  0.24; upgrade the three together.
- Daemon operators: a route whose outbound next hop is IPv6 link-local is now
  advertised only to peers on the interface where it was learned, whether or
  not capability 77 is configured. Routes that previously crossed interfaces, such
  as IPv4 reflected between unnumbered peers or a policy `set next-hop` to a
  link-local address, are withheld and withdrawn; set next-hop self or
  `local_ipv6_nexthop` where they must still reach those peers. Watch
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}` after
  upgrading. Capability 77 itself stays off unless `link_local_next_hop` is set.
- A `ListNeighbors` response that overlaps a configuration transaction can
  now arrive after `config reload complete` is logged. Its configuration
  fields describe the peer manager when the read was admitted, so arrival
  after reload completion does not mean the response reflects the new
  configuration.
- A SIGHUP reload that changes a TCP-AO keyring or a listener MD5/GTSM
  setting together with a config-file-only peer-group field (for example
  `role`, `strict_role`, `prefix_orf_receive` or `disable_ipv4_unicast`) is
  now rejected before any effect, and `rustbgpd --diff` reports the
  `rejected` route. The reason names the group and field. Split the reload:
  apply the authentication change and the peer-group change in separate
  reloads. Outbound prefix maxima (`max_prefixes_out_ipv4`/`_ipv6`) on a
  group that already exists are applied by that reload and are not rejected;
  on a group the same reload adds, they are. A `tcp_mss` change that the
  reload pins until restart is not rejected. See the
  [reload matrix](docs/reference/reload-matrix.md#sighup-reload-routes).
- Next hops toward iBGP peers and route-server clients change on upgrade.
  Passthrough exports carry the next hop the import policy chose, including
  import `next-hop self`. An IPv4 `set next-hop` no longer applies to IPv6
  unicast, labeled-IPv6 or VPNv6 routes. A forwarded IPv6 next hop drops the
  source's link-local half (16-octet global, 16-octet labeled or 24-octet VPN
  form) except between interface-bound link-local peers on the same
  interface; a peer that resolved routes through that link-local must resolve
  the global next hop. An IPv6, labeled-IPv6 or VPNv6 route still left with
  an IPv4 next hop is withheld and counted in
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`, and a
  labeled-IPv4 route with an IPv6 next hop is withheld from every peer under
  `reason="ipv4_requires_extended_next_hop"`.
- A received labeled-IPv4 (AFI 1 / SAFI 4) `MP_REACH_NLRI` with a 16- or
  32-octet next hop is now malformed and resets the session with UPDATE
  Message Error / Optional Attribute Error. Earlier releases accepted and
  reflected such routes. Check labeled-unicast peers that send IPv6 next hops
  for IPv4 labeled routes before upgrading.
- `InjectionService.AddPath` rejects an IPv6 prefix with an IPv4 `next_hop`
  with `INVALID_ARGUMENT`.
- RT-Constrain memberships now match Route Targets independently of the
  membership's origin AS, so a peer whose membership names another AS than an
  RT's administrator starts receiving VPN and EVPN routes with that RT, and a
  /32 membership admits every RT.
- MRT dumps, the shutdown warm checkpoint and BMP Loc-RIB announcements carry
  one `NEXT_HOP` for a BGP-learned IPv4 unicast route, the post-import-policy
  value. With `warm_cache_checkpoint_on_shutdown` enabled, a daemon that
  previously discarded its checkpoint for such routes now publishes it.
- EVPN (alpha) forwarding: every DF algorithm now holds a segment non-DF,
  with BUM suppression, for three seconds after startup, live addition or
  undrain, and `df_recovery_pending` / `df_recovery_remaining_ms` report that
  wait for every algorithm. Received ingress-replication IMET routes now
  program the VXLAN flood list; delete static zero-MAC rows without
  `extern_learn` to hand a VNI's flood list to the daemon. A remote-MAC
  `self` row rewritten without `extern_learn` is treated as an operator
  takeover. Originated EVPN routes carry the VXLAN encapsulation extended
  community. Remote Type 5 routes with a non-zero Ethernet Tag are no longer
  imported and count as `non_zero_ethernet_tag` in
  `evpn_ip_vrf_remote_prefix_drops`.
- EVPN (alpha) API status codes: `ApplyEvpnRuntime` returns `INTERNAL` for a
  failed converge that left live state unrestored and `UNAVAILABLE` when
  shutdown cuts off a published converge, where it returned
  `FAILED_PRECONDITION`. On a daemon with no Ethernet Segment,
  `SetEthernetSegmentDrain` for an unconfigured ESI returns `NOT_FOUND`
  instead of `UNAVAILABLE`.

## [0.75.0] — 2026-10-05

### Changed

- A clean export-policy reload builds its shared transition inventory during
  the unfenced destination prestage instead of under the RIB transition
  fence. Both update groups log the keys that churn touches after the walk
  starts, and the fence re-checks only those keys with the same table-drift,
  source-flip and rs-control checks. A missing, unfinished or unverifiable
  prestaged walk falls back to the fenced walk. On the 700-peer × 400,400-prefix
  reload-stall matrix leg, the fenced inventory step fell from about 173 ms to
  28 ms and the per-observer stall p50 from about 365 ms to 208 ms. Completion
  time, UPDATEs per member and VmHWM were unchanged (3 × 4 reloads per arm).
- The update-group shared encoder groups an export-policy transition's
  announce inventory by source peer with a linear counting sort instead of
  comparison-sorting every route by source address before the first UPDATE.
  On the 700-member, 400,400-route reload-stall matrix leg, the first
  transition UPDATE now reaches members about 50 ms sooner after the
  transition commits (floor 55 ms to 6 ms). In the same interleaved 3 × 4
  reload A/B, the median per-reload stall p50 was 385 ms before and 313 ms
  after, with overlapping run ranges. Each member receives the same number
  of UPDATEs as before.

### Fixed

- Idle or slow-sending clients on the telemetry HTTP listener can no longer
  delay `/livez` and `/readyz` by holding connections for the 5 s request
  read timeout. While all 64 connections are in use, the listener closes
  connections that have not sent their request line within 250 ms of being
  accepted, oldest first, so idle clients filling the budget delay a probe by
  about 250 ms rather than 5 s.
  **Operator-visible:** a client that connects and then delays its request
  line can be disconnected without a reply while the listener is saturated.

### Upgrade notes

- While all 64 telemetry HTTP connections are in use, the listener closes
  connections that have not sent their request line within 250 ms, oldest
  first, without a reply. A scraper or probe that opens its connection early
  and sends the request later should send the request line immediately after
  connecting.

## [0.74.0] — 2026-10-03

### Added

- Add `advertised_peer_address` and the `advertised_view` acknowledgement to
  the alpha `ListFlowSpecRoutes` RPC, and `rbgp flowspec advertised PEER`,
  to inspect committed post-export-policy FlowSpec rows toward one peer.
  Rows retain their source peer; the view does not prove remote enforcement.
- The IXP reload-stall matrix runs the native rustbgpd daemon in its own
  systemd user scope with swap fenced (`MemorySwapMax=0`), records the
  scope's `memory.peak` as `cg_peak` and its `memory.current` at each RSS
  sample, and the headline summarizer reports both. The rrharness A/B driver
  runs each leg the same way and appends `cg_peak_mib` and
  `cg_settled_current_mib` to `results.csv`; earlier receipts without these
  fields stay valid.
- Record cgroup anonymous, file, and mapped-file charges alongside peak
  memory in benchmark receipts during RSS sampling and at teardown.
- `just bench-headline <out-dir> <label>=<ref> <label>=<ref>...` runs the
  headline performance campaign across two or more arms in one command: it
  builds each arm from its own tree, checks that each daemon hashes the same
  at its ref, runs the IXP matrix S2 and S3 legs, the IRR reload roots and the
  RR1000 campaigns with the arm order rotated each run, logs load, swap
  counters and CPU placement at every leg, resumes an interrupted campaign
  only with the shape it started with, and exits non-zero when a build or leg
  fails. `just bench-headline-summary <out-dir>` re-extracts the per-run
  `summary.csv`, including the daemon's own reload intervals, and the per-arm
  table without running anything; a committed receipt bundle also needs
  `--out <dir>`. See
  [`bench/scale/headline/run-campaign.sh`](bench/scale/headline/run-campaign.sh).
- `just bench-list` prints every Cargo bench target with its required
  features and every benchmark driver with the recipe that runs it.
  `just bench <package> <target>` measures one target pinned to the core in
  `RUSTBGPD_BENCH_CORE` under the shared host lock, and refuses to start
  without that variable. `just bench-compare` runs the Criterion A/B with four
  alternating attempts and the performance-governor check as overridable
  defaults. The RIB memory, route-paging, rrharness, rrtransport, IXP matrix,
  policy-stats, route-server, enhanced route refresh, IRR reload, and VPN
  query drivers each have a `bench-*` recipe that passes their arguments and
  environment through; the drivers keep their own locks, quiet gates, and
  thresholds. No `gate` recipe runs a benchmark. See
  [`bench/README.md`](bench/README.md#recipes).
- `just bench-rpki-cell <out-dir> <base> <head>` measures the reloadstall
  route-server initial convergence with a static VRP table loaded, base
  against head in alternating runs. It generates a deterministic fixture
  (500,000 VRPs by default) in which every announced prefix is Valid, serves
  it from a digest-pinned StayRTR container on the CPUs in `RTR_CPUS`, and
  fails a cell unless the daemon reports the whole table before the first
  route arrives. It writes `cells.csv` with the RIB `route_chunk` work, daemon
  CPU time and convergence wall time per cell, plus a per-arm summary.
  `SMOKE=1` runs a small shape as a pipeline check. See
  [`bench/scale/rpki-cell/run-rpki-cell.sh`](bench/scale/rpki-cell/run-rpki-cell.sh).
- `rbgp config diff --history N` previews a retained rollback with the existing
  redacted transaction plan and source-provenance checks, without changing daemon
  state. Missing, unreadable, metadata-only, or source-mismatched history fails
  closed. The new outside-v1 `PreviewConfigRollback` RPC requires
  `sensitive_read` access; older daemons fail safely without attempting rollback.
- The reloadstall harness has an opt-in GR-helper reconnect qualification
  cell that proves retained source routes and fresh survivor coverage before
  measuring each joiner's exact table and EoR completion. Source replay follows
  the measurement, with reconnect-source refresh replies held behind the same
  guarded boundary; readiness, survivor integrity, and GR settlement are checked.
- Opt-in alpha `/dp-readyz` on the telemetry HTTP listener via
  `[global.telemetry].dataplane_readiness = true`. The separate probe observes
  startup, progress, closure and unavailability of configured FIB and EVPN
  workers without changing core readiness or watchdog behavior. It does not
  promise forwarding or route convergence; see the
  [probe contract](docs/reference/operations.md#http-probes).
- The RPKI performance fixture helper can generate dual-stack owner VRPs and
  an equal-cardinality maxLength replacement table for RTR delta experiments.
- EVPN Type 6 Selective Multicast Ethernet Tag (SMET) relay: typed
  receive, reflection, withdrawal, route/event inspection, and exact
  `rbgp evpn explain smet` selection, with generic MRT, BMP, and warm-state
  preservation. Source/group wildcards are explicit; flags remain payload
  outside the key. Invalid announcement flag profiles use treat-as-withdraw
  with all decoded keys retained; withdrawals ignore announcement flags.
  This remains alpha RR support. The [M113 controlled raw-peer proof](docs/artifacts/interop/m113-smet-20261001T180815Z/README.md)
  checks reflected bytes and error recovery with an independent TShark decoder;
  vendor interoperability remains unproven.
  SMET origination, IGMP/MLD proxy, multicast forwarding, and Types 7–11
  remain outside scope. See the
  [Type 6 boundary](docs/reference/rfc-notes.md#type-6-smet-reflection).
- Import-policy explain reports cache eviction.
  `ExplainImportPolicyResponse` gains optional `cache_size` and
  `evictions_since_reset` fields, `rbgp policy explain --direction import`
  prints them (JSON: `cache_size`, `evictions_since_reset`, null when the
  daemon does not report them), and the new per-peer counter
  `bgp_import_explain_cache_evictions_total{peer}` counts decisions evicted
  from the explain cache. See
  [operations](docs/reference/operations.md#explain-an-import-decision-adr-0073).
- The reloadstall flapstorm harness reports each reconnecting peer's time
  to both End-of-RIB and exact table coverage, with per-round p50/max.
- The reloadstall flapstorm harness takes `--flap-rounds N` (default 3) and,
  with `RELOADSTALL_HEAP_METRICS_ADDR`, logs the daemon's jemalloc allocated,
  active, resident and mapped bytes after each round. The IXP matrix
  (`FLAP_ROUNDS`) and headline campaign (`MATRIX_FLAP_ROUNDS`) pass the
  round count through, and the headline summary extracts the heap values.
- `InjectionService.AddFlowSpec` now reports whether the local rule was
  `CREATED`, `REPLACED` or `UNCHANGED`, compared with the previous locally
  injected rule for the same `(afi_safi, components)` key.
  `DeleteFlowSpec` reports `DELETED` or `NOT_PRESENT` and gains an opt-in
  `allow_missing` request field: a missing local rule then returns `OK` with
  `NOT_PRESENT` instead of `NOT_FOUND`, which remains the default. The proto
  and the
  [API reference](docs/reference/api.md#flowspec-injection-contract) now
  document the upsert and delete semantics, the `0.0.0.0` local-injection
  sentinel, and reconciliation through `ListFlowSpecRoutes` with
  `received_peer_address: "0.0.0.0"`. `rbgp flowspec add` prints the outcome
  and adds an `outcome` key to its `--json` result. `rbgp flowspec delete`
  gains `--allow-missing`, which reports a missing rule as not present with
  exit status 0, and its `--json` result gains an `outcome` key. The fields
  are additive; these RPCs remain outside the v1 inventory.
- Add bounded session and route event history, policy statistics, and a capped
  policy dry run to the source-only MCP adapter. Event results state retention
  limits, and the dry run states its post-policy import scope.
- `rbgp diff snapshots INCUMBENT RUSTBGPD` compares two complete advertised
  snapshots offline, including ORIGINATOR_ID and CLUSTER_LIST wire bytes.
  It preserves the existing `rbgp-ribdiff/1` report and 0/1/2 exit contract,
  refuses mismatched generations or peer ASNs, and bounds both inputs.
  The [RR comparison prerequisites](docs/cookbook/route-server-migration.md#route-reflector-snapshot-comparison)
  document capture requirements; incumbent RR qualification remains pending.
- Bash file-path completion accounts for flags and option values before or
  between positional paths, preserving filenames that contain spaces.
- `rbgp policy test` accepts candidate dataset contents and can show bounded
  samples of candidate rejections among retained post-policy routes.
- Rebaseline CSV sanitization preserves the bgperf2 neighbor polling mode
  for polling-control builds while retaining historical receipt schemas.
  The rebaseline guide documents mode selection and separate qualification
  before adopting a new benchmark pin.
- The scale reload harness accepts `--no-churn` for a finite zero-reload
  control window with held sessions and no churn tasks. It checks session
  health before the existing bounded cleanup and refresh accounting.
- Report per-peer, per-family ROUTE-REFRESH requests, suppressed requests,
  completed replay writes, and replayed NLRI in the reloadstall benchmark.
- The reloadstall scenario generator accepts `GEN_RPKI_CACHE` to configure a
  numeric RTR cache and reject RPKI-invalid routes on every route-server
  member's import chain. It supports IPv4 and bracketed IPv6 cache endpoints.
- Alpha `rbgp evpn explain imet --argument-rd RD --argument-esi ESI` and
  additive `ExplainEvpnRoute` fields inspect one caller-selected IMET and
  EAD-per-ES pair from the same RIB snapshot. Results distinguish composed
  candidate SIDs, LOC:FUNC fallback, requested-pair Argument-length conflict,
  unavailable inputs and ambiguity. Original egress identity and forwarding
  are not established; existing raw SID and per-route views are unchanged.

### Changed

- The `rrharness` scale harness and every Criterion bench target (the
  `rustbgpd-rib`, `rustbgpd-transport`, `rustbgpd-wire`, `rustbgpd-policy`,
  `rustbgpd-rpki` and `rustbgpd-api` benches and the root `fib_projection`
  bench) link jemalloc as their global allocator, matching the daemon. The
  root `fib_projection` bench follows the daemon's default `jemalloc` feature,
  so a `--no-default-features` build keeps the system allocator. These targets
  time and size the daemon's own code in-process, so their numbers now come
  from the allocator that ships.
  rrharness receipts and Criterion baselines recorded through v0.73.0 were
  taken under glibc malloc and are not comparable on allocation-heavy paths.
  See [`bench/scale/rrharness/README.md`](bench/scale/rrharness/README.md)
  and [`docs/benchmarks.md`](docs/benchmarks.md).
- `rbgp` subcommand help lists the command's own options first and the
  connection and output flags afterwards under one "Global options" heading,
  instead of interleaving the two. `--json-lines`, `--pager` and
  `--json-version` no longer appear in the help or the Bash, Zsh and Fish
  completions of commands that reject them; they still parse in every
  position, and the checks that reject them are unchanged. Arguments that had no help text now describe themselves
  (`evpn add-*`, `delete-*` and `explain *` key flags, `rpki aspa`,
  `peer-group` and `neighbor-set` names and `--from-file`), help names no
  internal design records, service names or status codes, and the `config`
  and `evpn` summaries describe what those commands do. `rbgp config
  history` points to `rbgp config rollback N` without naming the RPC. Help
  text is outside the v1 CLI contract; command paths, flags and exit codes
  are unchanged.
- Consolidate unicast graceful-restart End-of-RIB cleanup into one route
  classification pass, preserving stale Add-Path removal and local LLGR
  community cleanup.
- A ROUTE-REFRESH response to an update-group member no longer walks the
  Loc-RIB and every Adj-RIB-In to build a prefix inventory before replaying
  the group table. Like a grouped join, it scopes that inventory to the
  group's recorded residue and the peer's own residue, which is all a grouped
  replay consults. A refresh for a family other than IPv4 or IPv6 unicast no
  longer builds the unicast inventory at all. The response's routes,
  End-of-RIB, BoRR/EoRR markers and `PolicyFiltered` events are unchanged.
- `GetHealth` now fails with `UNAVAILABLE` instead of `INTERNAL` when the
  peer manager or the RIB misses the 200 ms core-probe deadline. The miss
  may be transient (a busy actor, as while a reload settles) or persistent
  (a wedged actor), so a caller may retry once and should treat a repeated
  miss as a failure. A closed actor channel, a dropped reply, and a stalled
  readiness transition or release still return `INTERNAL`. `rbgp doctor`
  retries `GetHealth` once, after one second, on `UNAVAILABLE`: a healthy retry reports `daemon.healthy` as a
  warning that names the first miss, and a second miss is still a failure.
  A single probe miss while a reload settles therefore no longer fails
  doctor with exit 2. See the
  [health check](docs/reference/api.md#health-check) reference.
  **Operator-visible:** `rbgp health` reports such a miss as `temporarily
  unavailable: ...` rather than `daemon error: ...`; its exit status is
  unchanged. Clients that treat `INTERNAL` from `GetHealth` as the only
  failure code should also handle `UNAVAILABLE`.
- Retire outbound prefix indexes using small batches of keys, preserving
  per-entry readiness checkpoints while reducing repeated trie traversal.
  A 400,400-prefix fixture used 62.4% fewer instructions and 47.0% fewer CPU
  cycles; end-to-end reload latency was not measured in this comparison.
- Skip the clock read at policy-transition readiness checkpoints when no
  readiness or operator-summary query is queued. Queued queries are served at
  the next checkpoint once the 25 ms service budget has passed, as before, and
  a query that arrives after an idle stretch is now served at the next
  checkpoint. On the 700-member, 400,400-route IXP matrix reload, the median
  SIGHUP-to-reload-complete time fell from 1,137 ms to 959 ms (4 legs and 16
  reloads per arm).
- SIGHUP reload and config validation compile `.rpol` policy chains less
  often on large rosters. Validation no longer compiles every named chain a
  second time to check the chain node bound; the bound itself is unchanged
  and still rejects an oversized chain on file load, SIGHUP, and the policy
  API paths. Each AS-path regex now compiles once per 32-neighbor resolution
  chunk instead of once per chain, and each chain compile copies only the
  dataset bindings its policy file declares.
- The `reloadstall` harness links jemalloc as its global allocator, matching
  the daemon. Its stub readers reallocating frame and NLRI buffers at once
  under a coalesced post-reload burst contended on glibc's malloc arena lock,
  which made completion medians bimodal between process starts. Receiver-bound
  receipts recorded with glibc malloc are not directly comparable on
  completion time. See
  [`bench/scale/reloadstall/README.md`](bench/scale/reloadstall/README.md).
- With RPKI or ASPA configured, the RIB no longer repeats the origin and
  path validation a peer session already ran against the same cache
  snapshot. Each route batch now carries the snapshots its session used,
  and the RIB re-validates only against a table that changed in between,
  so verdicts are unchanged. Cache updates still revalidate stored routes
  as before.
- Every stored route copy (Adj-RIB-In, Loc-RIB and RIB-Out) is 24 bytes
  smaller: the receive time is kept as a whole-second monotonic stamp and the
  per-session ASPA validation context as a small id into a shared table.
  Allocator-live RIB bytes fall 14.5% for a 900,000-route Adj-RIB-In and
  14.3% (106.4 MiB) on the 900,000-prefix route-reflector fanout shape. ASPA
  revalidation still uses each route's own session context, including for
  routes kept across a graceful restart.
  **Operator-visible:** a route's `received_at_epoch_seconds` remains an
  approximate wall-clock projection and can now read up to one second
  earlier than before.
- Build scale harnesses as root workspace members with the shared `Cargo.lock`.
  They remain outside `default-members`; explicit builds use the `scale`
  profile, preserving the former release settings and writing to `target/scale/`.
- Published crates: `rustbgpd-wire` 0.22.0 → 0.23.0, `rustbgpd-fsm`
  0.9.0 → 0.10.0 and `rustbgpd-rpki` 0.4.0 → 0.5.0. Wire decodes EVPN Type 6
  SMET routes into the typed `EvpnRoute::Smet` variant instead of discarding
  them, adds `validate_evpn_announcements` and
  `PmsiTunnelType::evpn_srv6_function_bits`, and changes the `Hash` values of
  IPv6 and VPN-IPv6 prefixes. Embedders using plain structural decoding must
  call `validate_evpn_announcements` before admitting announcements. FSM and
  RPKI move their public wire dependency to 0.23 with no behavior change of
  their own, so embedders upgrade the three together. See the
  [wire](crates/wire/CHANGELOG.md), [fsm](crates/fsm/CHANGELOG.md) and
  [rpki](crates/rpki/CHANGELOG.md) changelogs.

### Fixed

- `rbgp` mutation commands no longer wait forever on a daemon that accepts
  the connection but never answers. Runtime controls such as neighbor
  `reset`, `gshut` and route injection stop after 11 minutes. Persisted
  configuration changes stop after 31 minutes. Both budgets sit just past
  the daemon's own bounds. On expiry the command exits 1 with an
  outcome-unknown error that names a command to verify with, and it never
  retries: the daemon may still apply the change. `mrt-dump` also stops
  after 31 minutes. Its error says that a dump still waiting for its RIB
  snapshot is cancelled, while one already writing completes. Each
  `rbgp config` diff, plan, apply, confirm, abort and rollback RPC stops after
  31 minutes, just past the daemon's 30-minute operation bound. An expired apply, confirm,
  abort or rollback reports that the transaction may still commit or roll
  back and points at `rbgp config history` or `rbgp config status`. Live
  streams are unchanged.
- Collision resolution no longer retires the configured session for an
  inbound candidate that fell to Idle after the manager's last check, for
  example when its 10 s verdict wait expired just before promotion. The
  manager now asks the candidate to confirm promotion first and keeps the
  current session if it does not. A confirmed candidate whose activation is
  then lost is released after the same 10 s instead of being closed.
  **Operator-visible:** a narrow simultaneous-open race no longer costs one
  extra reconnect.
- Bound config transactions' initial snapshot and planning waits, including
  gNMI Set's config snapshot and requested history rollback preparation, by
  the owner's pre-effect deadline. Queue admission and missing read replies
  now end with a clean `UNAVAILABLE`
  response before runtime mutation; confirmed transactions discard any
  uncommitted revert authority. Post-commit planning, mutation acknowledgements,
  and compensation retain their existing settlement behavior.

  **Operator-visible:** an unavailable config read or initial plan no longer
  consumes the full settlement budget and triggers fail-stop with nothing
  applied. Retry after the peer manager becomes responsive.
- A peer marked dirty for resync no longer has its full outbound table rebuilt
  on every distribution pass and resync tick while its outbound channel is
  still full. Each such rebuild failed to send and was discarded, so a few
  slow-reading route-server members could hold the RIB actor at hundreds of
  milliseconds per pass and keep the ingest channel full. The resync now runs
  once the channel has room. Forced outbound refreshes likewise defer the
  full-table rebuild while the channel is full, then replay once capacity
  returns.
  **Operator-visible:** while a dirty peer's channel stays full, the repeated
  `outbound channel full or closed — marking dirty for resync` warning and the
  matching `bgp_outbound_route_drops_total` increment no longer occur on every
  pass; a debug-level `outbound channel still full — deferring dirty resync`
  event is logged instead.
- `rbgp events watch --type` help omitted accepted event types, including
  `policy_filtered` and `otc_route_blocked`, and `events sessions --type`
  omitted `peer_added`, `peer_removed` and `max_prefix_warning`. The
  `--type` help and shell completions of `events watch`, `sessions`,
  `policy` and `evpn` now list the values from the same table the event-type
  parser and its error messages use.
- EVPN remote-MAC and MAC/IP projection now treats an absent MAC Mobility
  sequence as zero before selecting the lower VTEP address, matching
  RFC 7432 section 15. An explicit sequence zero no longer displaces a
  route from a lower VTEP solely because the community is present.
  Type 5 gateway-IP resolution uses the same effective sequence, including
  preserving ambiguity when distinct gateway MACs tie at sequence zero.
- Import-policy explain no longer answers `not_seen` ("the peer has not
  advertised this prefix") for a prefix whose cached decision was evicted.
  Only the last 512 evicted keys were remembered, so once a session had
  pushed more than `cache_size + 512` distinct prefixes, older evicted
  prefixes read as never advertised. Each session now remembers every
  evicted key until reset, at about 19 B per evicted key (27–34 B with a
  nonzero Add-Path identifier) and at most 2,097,152 keys per session;
  past that cap an unknown prefix answers `evicted`.
  See the
  [ADR-0073 amendment](docs/adr/0073-import-policy-explain.md#amendment-2026-09-29-evicted-keys-are-remembered-exactly).
- Bound import-policy explain queries without a path ID to 4096 matches.
  Larger queries fail with a path-ID hint instead of building an oversized
  response; exact path-ID lookups still work.
- IPv6 unicast prefixes and VPNv6 route keys now hash their address bytes
  through the hasher's byte-string path. Before this change, sequential /128
  and /64 prefixes (under one Route Distinguisher, for VPNv6) shared one
  hashbrown control byte and few starting buckets in the RIB's `FxHash` maps,
  so each lookup compared many candidate keys. IPv6 and VPNv6 hash values
  change and VPNv4 hash values are unchanged; no configuration, API, or wire
  behaviour changes.
- Grow the import explain cache index as decisions arrive, and reject
  explain or rejected-route cache capacities above 2,097,152 entries.
  Update the documented per-session memory budget.
  **Upgrade:** Previously accepted values above the ceiling now fail startup
  and reload validation even when retention is disabled. Reduce both
  `[policy.explain] cache_size` and `[policy.reject_retention] capacity` to
  at most 2,097,152 and run the new binary's `--check --strict` before
  stopping or restarting. Defaults and zero-to-one clamping are unchanged.
- Publish the locally injected FlowSpec rule count in
  `bgp_rib_prefixes{peer="0.0.0.0",afi_safi="flowspec"}` after injection
  and withdrawal. The count includes local rules out-selected by received
  routes and returns to zero when the last local rule is removed.
- `/metrics` scrapes and the `GetMetrics` RPC (used by `rbgp doctor`) now
  gather and encode the registry on the blocking pool, one render at a time,
  instead of on an async runtime worker. A whole-registry render takes tens
  of milliseconds at 1000 peers; it previously stalled `/livez`, `/readyz`,
  gRPC operator reads and other tasks scheduled on the same worker for that
  long. Concurrent scrapes wait for the in-flight render. Metrics output is
  unchanged.
- A slow or stuck `/metrics` render can no longer keep the telemetry listener
  from answering `/livez` and `/readyz`. Scrapes queued behind one render could
  previously occupy all 64 listener connections and wait without a deadline.
  Now at most 56 scrapes are in flight (waiting, rendering or writing), a 57th
  is rejected at once, and a caller's wait is bounded at 5 s; the render is not
  cancelled and holds its slot until it finishes.
  **Operator-visible:** `/metrics` returns `503` when 56 scrapes are already in
  flight or the 5 s wait expires, and `GetMetrics` returns
  `DEADLINE_EXCEEDED` when that wait expires. See
  [HTTP probes](docs/reference/operations.md#http-probes).
- Let OpenBGPD flapstorm matrix cells complete rejoin on exact table coverage
  when the non-GR stub receives no End-of-RIB, reporting its absence explicitly.
  Other cells retain the End-of-RIB requirement; missing coverage still fails.
- ORR clients now receive updated best paths after BGP-LS prefix reachability,
  Prefix Metric, or exact next-hop address ownership changes, even when the
  topology's node distances remain unchanged.
- ORR excludes IPv6 SRv6 locator-only BGP-LS prefix advertisements from
  next-hop reachability when their Prefix Metric TLV is absent or malformed. A
  locator with a valid metric, including zero, remains usable. Ordinary
  prefixes, including IPv4 prefixes that carry an inapplicable SRv6 Locator
  TLV, retain their existing default metric behavior. Raw BGP-LS reflection is
  unchanged.
- Preserve the underlying task error in peer-shutdown error chains while
  keeping existing shutdown messages unchanged.
- Identify oversized policy chains in configuration and catalog error text,
  while preserving the underlying node-budget detail.
- `rbgp policy check` and `rbgp policy fmt` diagnostics now follow the CLI
  colour policy. `--no-color`, `NO_COLOR` and `TERM=dumb` remove the ANSI
  colour codes they previously wrote to a terminal stderr; a colour-capable
  terminal still gets coloured diagnostics.
- Config errors for unknown TOML policy statement fields now point to the
  `.rpol` frontend for richer policy expressions while preserving typo suggestions.
- Raising or removing an outbound prefix limit now waits for outbound channel
  capacity before rebuilding the pending family replay. Repeated retry ticks
  retain recovery intent without rebuilding and dropping the same replay,
  while healthy peers continue to recover.
- Prepare explain-cache memory receipts with validated capacities, the newly
  built scale harness, strict configuration checks, and bounded early/late
  explain evidence before session release. Zero-reload cells now hold the base
  table without churn and support two-peer qualification. Generated route-server
  scenarios now declare their existing RFC 8212 posture explicitly for strict
  configuration checks.
- Reject RPKI benchmark cells that exceed reloadstall's peer address range,
  lack a measured route chunk count increase, or pair different or duplicate
  run IDs across arms.
- Release session-notification outstanding accounting when receiver teardown
  races with an already-admitted send. Queued notifications now own their
  accounting reservation, so channel cleanup cannot leave a stale positive
  `bgp_session_notification_outstanding` value. Lossless delivery and the
  daemon-lifetime high-water metric are unchanged.
- Preserve eligible EVPN IMET routes whose SRv6 P2MP PMSI label transposes up
  to 20 Function bits through selection and reflection, and expose the derived
  Function through existing read-only route and Argument-pair inspection.
- The RFC 7606 treat-as-withdraw warning now counts the NLRI of every
  family the malformed UPDATE announced. An `MP_REACH_NLRI`-only UPDATE
  previously logged `announced=0` although its routes were withdrawn.
  **Operator-visible:** the warning adds `families` (announced counts
  under the configuration family labels, such as `ipv6_unicast=1` or
  `l3vpn_ipv4_unicast=2`), `next_hop`, `link_local_next_hop`,
  and `prefixes` (the first eight announcements) fields. The preceding
  `UPDATE validation error` warning adds `attr_type`, the attribute type
  code that failed validation.

### Documentation

- Record framing-only NHC and Tunnel Encapsulation transit, and the current
  alpha EVPN Encapsulation Extended Community compatibility exception: default
  eBGP boundary filtering is absent, so RFC 9012 §11 conformance is not claimed.
  Wire behavior remains unchanged.
- Describe the RIB memory comparison's attribute-container model against
  `Arc<AttrSet>` and clarify its pointer/header scope. Link the EVPN plan
  decomposer issue from the reload matrix.
- Point the bgperf2 interpretation notes at the counterbalanced v0.68.0
  campaign, align the route-reflector cookbook's update-group speedup with its
  cited receipt (15.1 s to 0.56 s, about 27x), and refresh the latest zebra-rs
  release in the comparison page.
- Add a paired real-table memory receipt for boxed MP attributes, including
  release-build cgroup/RSS evidence and a separate allocation attribution.
- Date the historical RIB Operations benchmark comparison in the maintained
  [benchmark guide](docs/benchmarks.md), so its May 2026 `main` does not
  imply current measurements.
- Link the opt-in FlowSpec feasibility decision from the earlier FlowSpec ADR
  index entry, while retaining the original ADR's other decisions.
- Add a bounded dual-stack FlowSpec controller qualification receipt and M22
  regression driver covering 100 local rules, mutation outcomes, retained
  intent, export policy, peer replay, and daemon-restart reconciliation.
  The FlowSpec API remains alpha; this is control-plane evidence, without a
  throughput, GR/LLGR, or dataplane guarantee.
- Link the later IPv4 route-server soak outcomes from the IXP evaluation
  guide, distinguishing release-tag failures from the passing untagged commit.
- Document that the default jemalloc build reads run-time allocator options
  from `_RJEM_MALLOC_CONF` and ignores `MALLOC_CONF`, and add a heap-profiling
  how-to using jemalloc's built-in profiler and `jeprof`. See
  [`docs/benchmarks.md`](docs/benchmarks.md#heap-profiling-with-jemalloc).
- Describe the current kernel dataplane workflow preparation and per-job
  archive, image, and tool setup in the [runner guide](docs/how-to/kernel-dataplane-runner.md).
- Add a passive iBGP BMP relay example to the monitoring cookbook, with
  explicit deny-all export, pre-policy input monitoring, peer lifecycle and
  reconnect guidance, and the bounded withdrawal parity receipt.
- Link the CLI command reference and published crate versions from both
  documentation reference indexes.
- Pin the deployment guide's installer, tarball, and container image examples
  to v0.73.0, and add a post-tag release step that refreshes and verifies them.
  Keep the EVPN standards-tail table as a maintained section of the historical
  enablement roadmap, marking RFC 9721 §6.1 shipped and the §6.3/§6.7
  stale-entry procedures as gaps. The EVPN VTEP pitfalls table now uses the
  literal `readiness=not-ready` and `readiness=unbound` CLI output.
- Repair external references in gNMI, route-server, build-flavor, and soak
  documentation.
- Clarify the flagship soak memory rationale for the default jemalloc build,
  correcting a historical receipt's glibc attribution in the maintained guide
  while preserving its measured RSS, gate verdict and existing acceptance
  bounds.
- Clarify the RFC 9819 egress and ingress PE roles for SRv6 Argument Length
  consistency and BUM forwarding. Per-route reflector eligibility remains
  distinct from caller-selected, read-only IMET/EAD-per-ES pair inspection.

### Upgrade notes

- `[policy.explain] cache_size` and `[policy.reject_retention] capacity`
  above 2,097,152 now fail startup and reload validation, even when retention
  is disabled. Reduce both to at most 2,097,152 and run the new binary's
  `--check --strict` before stopping or restarting the old daemon.
- An alpha EVPN route reflector now receives, selects and reflects Type 6
  SMET routes that it previously discarded as an unsupported route type.
  Clients receive them from the first session after the upgrade. To keep the
  previous behavior toward a client, deny `route.evpn-route-type == 6` in its
  export policy; `.rpol` now accepts route types 1-6.
- `GetHealth` returns `UNAVAILABLE` instead of `INTERNAL` when the peer
  manager or the RIB misses its 200 ms core-probe deadline. Clients that
  treat only `INTERNAL` as failure should also handle `UNAVAILABLE`; retry
  once and treat a repeated miss as a failure. `rbgp health` reports such a
  miss as `temporarily unavailable: ...` with an unchanged exit status, and
  `rbgp doctor` retries once before failing.
- An unavailable config read or initial transaction plan now returns
  `UNAVAILABLE` with nothing applied, instead of consuming the settlement
  budget and triggering fail-stop.
- `rbgp` mutation commands now stop waiting on an unresponsive daemon and
  exit 1 with an outcome-unknown error: runtime controls after 11 minutes,
  persisted configuration changes, `rbgp config` RPCs and `mrt-dump` after
  31 minutes. The daemon may still apply the change; verify with the command
  the error names before retrying.
- Import-policy explain queries without a path ID that match more than 4096
  entries now fail with a path-ID hint. Import explain no longer answers
  `not_seen` for an evicted prefix; past 2,097,152 remembered evictions per
  session it answers `evicted`.
- `/metrics` returns `503` when 56 scrapes are already in flight or a
  caller has waited 5 s for a render, and `GetMetrics` returns
  `DEADLINE_EXCEEDED` when that wait expires.
- EVPN remote-MAC, MAC/IP and Type 5 gateway-IP selection treats an absent
  MAC Mobility sequence as zero, so a route that carries an explicit sequence
  zero no longer displaces an otherwise equal route from a lower VTEP
  address.
- Metrics and logs: the new per-peer
  `bgp_import_explain_cache_evictions_total` counts explain-cache evictions;
  `bgp_rib_prefixes{peer="0.0.0.0",afi_safi="flowspec"}` now counts locally
  injected FlowSpec rules; while a dirty peer's outbound channel stays full,
  `bgp_outbound_route_drops_total` and the `outbound channel full or closed`
  warning no longer repeat on every distribution pass. The RFC 7606
  treat-as-withdraw warning adds `families`, `next_hop`,
  `link_local_next_hop` and `prefixes` fields and counts `MP_REACH_NLRI`
  announcements, and the `UPDATE validation error` warning adds `attr_type`.
  A route's `received_at_epoch_seconds` can read up to one second earlier.
- Additive API and machine-output changes: `AddFlowSpec` and
  `DeleteFlowSpec` report an outcome, `DeleteFlowSpec` accepts
  `allow_missing`, and `rbgp flowspec add|delete --json` adds an `outcome`
  key; `ExplainImportPolicyResponse` and `rbgp policy explain --json` add
  `cache_size` and `evictions_since_reset`; `ListFlowSpecRoutes` adds
  `advertised_peer_address`; `ExplainEvpnRoute` adds IMET and EAD-per-ES
  Argument-pair fields; the new outside-v1 `PreviewConfigRollback` RPC
  requires `sensitive_read`.
- Embedders of the published crates: `rustbgpd-wire` 0.23.0 decodes EVPN
  Type 6 routes and changes IPv6 and VPN-IPv6 prefix `Hash` values, and
  `rustbgpd-fsm` 0.10.0 and `rustbgpd-rpki` 0.5.0 move to wire 0.23; upgrade
  the three together. Callers of plain structural decoding must call
  `validate_evpn_announcements` before admitting announcements.
- Benchmark receipts: the rrharness, reloadstall and Criterion targets now
  run under jemalloc, so receipts and baselines recorded through v0.73.0 under
  glibc malloc are not comparable on allocation-heavy paths. Scale harnesses
  build with `--profile scale` into `target/scale/`.

## [0.73.0] — 2026-09-27

### Added

- `rbgp` flag spellings now carry from one command to the next. `events` and
  its `watch`, `sessions`, `policy` and `evpn` subcommands select a peer with
  `--neighbor` (visible alias `--peer`; the old `--address` still parses), and
  `diff snapshot from-mrt|from-bmp` take `--neighbor` alongside `--peer`.
  `evpn add-imet` and `delete-imet` accept `--originator-ip`, the name
  `evpn explain imet` uses, alongside `--ip`. `rib add --origin` accepts
  `igp`, `egp` and `incomplete`, the names every output prints, as well as
  the numeric codes. Multi-word values accept either separator where the
  CLI knows them: `--rpki-state not-found`, `rpki verify-path --role
  rs_client`, `diff snapshot from-mrt --view adj_rib_out_capture`,
  `diff advertised --ignore-attribute as-path`, and kebab-case event
  `--type` names. Canonical spellings and all output are unchanged.
- `rbgp diff snapshot from-mrt` spells its ASN flag `--neighbor-asn`, as
  `rpki verify-path` does; `--peer-asn` remains a visible alias.
  `rpki verify-path --role` accepts the config's role spellings:
  `route_server_client` and `route-server-client` for the RS-client role,
  and `rs` for the route-server role.
- `rbgp -j events …` and `rbgp -j watch` records carry
  `timestamp_unix_seconds`, the event time as a JSON number, next to the
  existing `timestamp` string, which is unchanged. The
  [CLI guide](crates/cli/README.md#events-and-control) also records that
  session events spell `old_state`/`new_state` in the FSM's snake_case
  vocabulary while `rbgp neighbor` uses the display form; neither field is
  re-cased.
- `rbgp --json-lines rib`, `rib received` and `rib advertised` accept
  `--page-token` with `--limit`. The `rbgp-rib` end record carries a
  `next_page_token` to continue from, empty once the walk is complete, and
  the stream format advances to version 1.1 for this additive field.
  Automatic paging without `--limit`, page bounds, and the failure of a
  continuation the daemon rejects after a table change are unchanged; a
  token is not a durable checkpoint.
- Max-prefix shutdown latches and inbound `block` episodes now have lasting
  alerting. The new `bgp_max_prefix_latched{peer,interface}` gauge is 1 while
  a max-prefix shutdown latch holds a peer off, until an explicit enable or
  until the timed hold-down expires into a successful restart or, under strict
  BFD, into the BFD withhold. It is seeded and reaped with the other exact
  peer-identity gauges. The shipped alert pack adds `BgpMaxPrefixLatched`
  (critical, joined to `bgp_peer_info`), which keeps firing after the
  10-minute `BgpMaxPrefixLimitExceeded` event alert resolves, and
  `BgpMaxPrefixBlocking` (warning after 5 minutes of
  `bgp_max_prefix_blocking` = 1), the inbound sibling of
  `BgpOutboundPrefixBlocking`. `rbgp doctor` warns on each blocking
  `inbound_prefix_limits[]` row as
  `peer.<scoped-address>.inbound_prefix_limit.<scope>`. The
  `bgp_peer_admin_enabled` help text and the
  [operations reference](docs/reference/operations.md#peer-max-prefix-exceeded)
  now say that 0 also covers a max-prefix latch.
- Add a five-minute advisory for Established peers without outbound
  registration in Prometheus and `rbgp doctor`. The alert requires continuous
  observed absence; doctor reports current absence after five minutes of
  session uptime. Queued imports can legitimately defer registration without
  a fixed deadline. Unavailable or stale snapshots and unknown daemon field
  support remain unknown; membership evidence remains address-level for
  scoped peers.
- The import entry of the `GetPolicyStats` `grpc_authz` `request_summary`
  audit record adds `publications=read/selected` and `yields`, the waits its
  capture took on Pending session publications and busy counter error locks,
  so an import deadline miss shows where its time went. Deadlines and
  responses are unchanged. See the
  [policy stats reference](docs/reference/api.md).
- `rbgp` supports native mTLS gRPC endpoints with a required explicit CA
  bundle and client certificate/key, plus a server-name override through
  `--tls-ca`, `--tls-cert`, `--tls-key`, `--tls-server-name` and matching
  `RUSTBGPD_TLS_*` environment variables. Doctor reports TLS credential kinds,
  and TLS certificate failures carry targeted diagnostics while Unix sockets
  and plaintext TCP remain unchanged.
- `[global.telemetry] log_format = "text"` writes human-readable log lines
  instead of JSON. The `lab` starter profile (`rustbgpd --init-config lab`)
  now uses it, so the quickstart's foreground run is readable; the `edge` and
  `route-server` profiles and existing configs keep `"json"`. The format is
  startup-only: a reload keeps the running format. See the
  [configuration reference](docs/reference/configuration.md).

### Changed

- Batch redundant BFD desired-session publications during configured peer
  registration, reducing startup work for BFD-heavy configurations. Genuine
  enable/disable transitions still publish immediately, and strict BFD peers
  retain their post-registration admission acknowledgement.
- Stored path attributes take 48 bytes each instead of 208. The
  `rustbgpd-wire` `PathAttribute` enum was sized by its inline
  `MP_REACH_NLRI` payload, which the RIB never stores; that payload and
  `MP_UNREACH_NLRI` are now boxed. At 900,000 prefixes with one attribute set
  per seven prefixes, allocator-live RIB bytes fall 117.7 MiB: 18.7% on the
  full-RIB shape and 12.9% on the route-reflector fanout shape. UPDATE
  parsing is up to 17% faster on the measured fixtures. An UPDATE that
  carries both MP attributes makes two extra small allocations and parses
  2–6% slower on the codec fixture
  ([receipt](docs/perf/boxed-mp-path-attributes-2026-09.md)).
  **Embedders:** construct `PathAttribute::MpReachNlri` and
  `PathAttribute::MpUnreachNlri` with `Box::new(..)`; see the
  `rustbgpd-wire` 0.22.0 changelog.
- Cache attribute-derived unicast best-path inputs on each shared attribute set,
  avoiding repeated scans during unicast comparison. Selection rules are unchanged;
  each unique attribute set carries 24 additional bytes of cached inputs.
- `rbgp` flags now mean one thing across commands. `-l` is only `--longer`:
  `events` and its `sessions`, `policy` and `evpn` subcommands drop it as a
  short form of `--limit`. `policy stats` and `policy explain` require
  `--direction` instead of defaulting to opposite directions. Paged reads use
  `--limit N` with `--page-token`: `evpn received|advertised` and `rib fib`
  rename `--page-size` to `--limit` (the old spelling still parses), and
  `--limit 0` is a usage error everywhere, with a new `--all` flag on `events`
  and `policy test` for the full window. `rbgp rib`, `rib received` and
  `rib advertised` accept `--page-token` with `--limit` and print the next
  token: `Next page token: …` in human output and an additive
  `next_page_token` field in the `--json --limit` envelope. Omitting a flag
  keeps its previous behaviour.
- Human CLI output reads more consistently. `rbgp events` and `rbgp watch`
  lines show RFC 3339 UTC timestamps instead of raw epoch seconds.
  `rbgp neighbor <peer>` aligns every value in one column sized to the
  longest label, indents negotiated-session, graceful-restart, posture,
  TCP-AO and per-family rows under their parent, and prints
  `GShut Advertise Intent` as `true`/`false`/`unknown` like the page's other
  booleans. `rbgp health` labels its peer count `Established peers`, which is
  what it counts. The `rbgp config` transaction trailer uses readable labels
  (`Status:`, `Confirmation:`, `Confirm deadline:` in RFC 3339, and so on)
  instead of snake_case keys. JSON output is unchanged apart from the added
  event field; scripts should parse `--json` rather than these text lines.
- `rbgp policy chain set-import`, `set-export`, `clear-import` and
  `clear-export` now require `--global` or `--neighbor`, and `rbgp gshut`
  requires `--all` or `--neighbor`. Omitting the scope is a usage error
  (exit 2) that names both choices and sends nothing to the daemon; the
  previous release selected the global chain or every peer and printed a
  deprecation warning. The confirmation prompt and `--yes` are unchanged. See
  the [operations reference](docs/reference/operations.md).
  **Operator-visible:** scripts that still omit the scope now fail instead of
  changing the global chain or toggling graceful shutdown on every peer; add
  `--global` or `--all` to keep the daemon-wide behavior.
- A Graceful Restart or Long-Lived Graceful Restart End-of-RIB now
  recomputes and redistributes only the unicast routes it removed or
  changed. Previously every End-of-RIB, including those for other address
  families such as VPN, walked all of the restarting peer's unicast prefixes.
  Stale routes that were not re-advertised are still removed, retained
  routes still drop their stale state, and GR completion is unchanged. In a
  manager benchmark with 1,000,000 IPv4 and 200,000 IPv6 routes, one restart
  (three End-of-RIB markers) dropped to about 34 ms of RIB work from about
  2.9 s with two plain update-group clients, 7.3 s with a two-member
  per-client-best update group, and 10.3 s with two ungrouped
  per-client-best clients.
- A peer joining an existing update group no longer walks the Loc-RIB and
  every Adj-RIB-In to build a prefix inventory before replaying the group
  table. The join scopes that inventory to the group's recorded residue
  (export-policy denials, OTC-blocked routes, runner-up entries) and the
  peer's own residue, which is all a grouped join consults. This shortens
  each join on the RIB actor, most on route servers with many overlapping
  Adj-RIB-Ins. The joiner's table, End-of-RIB, counters and
  `PolicyFiltered` events are unchanged.
- The escalating reconnect wait after consecutive NOTIFICATION teardowns now
  also covers a configured neighbor that reconnects to rustbgpd. Previously
  an inbound connection during the wait was accepted at once and replaced the
  waiting session with a fresh one whose streak started at zero, so a
  neighbor that always dialled in never backed off. From the second
  consecutive NOTIFICATION teardown, an inbound connection during the wait is
  now closed without an OPEN, as RFC 4271 §8.2.2 refuses connections in
  Idle, and a pending collision candidate is dropped instead of promoted. An
  accepted inbound connection or a promoted candidate keeps the replaced
  session's streak. Dynamic neighbors are unchanged.
  **Operator-visible:** such drops are counted as
  `bgp_inbound_connections_dropped_total{reason="notification_backoff"}` and
  logged, at most once per second, with the streak and the remaining wait.
  A neighbor that can only connect inbound re-establishes when the wait ends.
  See the
  [operations guide](docs/reference/operations.md#debugging-a-session-that-wont-establish).
- Update-group members now keep the shared encode for a distribution pass that
  mixes unicast withdrawals with announcements, such as a member failover
  where some prefixes move to an alternate source and others have none. Each
  member sends its own withdrawals first, then streams the group's
  once-encoded announcements, instead of re-preparing and re-encoding the
  announcements itself. New winning sources still take the per-member path.
- MRT snapshot encoding reuses one attribute-encoding buffer per snapshot
  instead of allocating a buffer for every path attribute of every RIB entry.
  Allocation calls during a snapshot encode drop by half, and encoding a
  400,400-path route-server table is about 13% faster. The MRT output is
  byte-identical ([receipt](docs/perf/artifacts/mrt-attribute-scratch-2026-09/README.md)).
- MRT snapshot encoding builds each IPv6 or extended-next-hop route's
  `MP_REACH_NLRI` next-hop attribute on the stack instead of allocating it.
  On a two-feed IPv6 table this removes one allocation per route and makes
  the encoder about 3% faster; the MRT output is byte-identical
  ([receipt](docs/perf/artifacts/mrt-ipv6-mp-reach-2026-09/README.md)).
- `GetPolicyStats` (`rbgp policy stats`) reads export counters from a roster
  the RIB manager publishes, instead of queueing on the RIB's summary or
  query lane. An export or `both` read no longer waits behind RIB work, a
  synchronous policy replacement, or the commit batches of a grouped policy
  transition; it reports the live counters of the chains installed by the
  RIB's last completed operation, and a grouped transition switches its whole
  cohort at its final commit. Success no longer shows that the RIB manager is
  making progress, and a read that sees, after its capture, that the RIB
  manager has stopped returns `UNAVAILABLE`. Export rows now report the
  counter-instance id in `policy_generation` instead of 0: nonzero, shared by
  update-group members that share counters, and new whenever the counters
  restart. `rbgp policy stats` prints it, as `policy_generation` in JSON
  (previously `null` for export rows) and as `(counter instance N)` in text.
  The `export` entry of the `grpc_authz` `request_summary` audit record is
  unchanged. See the [policy stats reference](docs/reference/api.md) and
  [ADR-0136](docs/adr/0136-owner-published-counter-reads.md).
- `GetPolicyStats` (`rbgp policy stats`) reads peer validation, import
  counters and dataset status from a roster the peer manager publishes,
  instead of queueing on the peer manager's operator lane. A fleet import read
  no longer waits for peer-manager admission or yields to the scheduler per
  peer and term; it waits only for a session publication that is still
  Pending or a busy counter or dataset error lock, under the same 2 s
  deadline. The roster reflects the peer manager's last completed operation,
  so a fleet read during a reload that replaces or removes peers can return
  `UNAVAILABLE` for a session that has already exited. Success no longer
  shows that the peer manager is responsive, and a read that sees, after its
  capture, that the peer manager has stopped returns `UNAVAILABLE`. See the
  [policy stats reference](docs/reference/api.md) and
  [ADR-0136](docs/adr/0136-owner-published-counter-reads.md).
- Published crates: `rustbgpd-wire` 0.21.2 → 0.22.0 (breaking),
  `rustbgpd-fsm` 0.8.2 → 0.9.0 (breaking) and `rustbgpd-rpki` 0.3.2 → 0.4.0.
  Wire names the ROUTE-REFRESH notification code and Invalid Message Length
  subcode: code 7 decodes to `NotificationCode::RouteRefreshMessage` instead
  of `Unknown(7)`, with unchanged raw encoding. FSM and RPKI move their public
  wire dependency to 0.22, so embedders upgrade the three together. The
  breaking changes (boxed MP attribute payloads, a private wire `keepalive`
  module, private FSM submodules and OPEN helpers, and the FSM `ReceivedRole`
  enum) are listed in each crate's changelog:
  [wire](crates/wire/CHANGELOG.md), [fsm](crates/fsm/CHANGELOG.md),
  [rpki](crates/rpki/CHANGELOG.md).
- The daemon no longer builds the `protobuf` crate or `thiserror` 1.x. The
  `prometheus` dependency's unused protobuf exposition feature is off;
  `/metrics` and the gRPC metrics output are the same text format as before.
  Five unused dependency declarations were also removed.
- The RIB now distributes a run of already-queued unicast UPDATE messages in
  one outbound pass instead of one pass per message, following RFC 4271
  Appendix F.1. When a message finishes ingest, the next queued unicast
  route message joins its distribution window; the window closes when no
  such message is waiting, before any other update (session up or down,
  End-of-RIB, route refresh, configuration, queries on the update channel),
  or at a bound of 256 messages, 4,096 ingested routes, 1,024 changed
  prefixes or 5 ms. Nothing waits for input, so an isolated UPDATE is
  distributed as before. Loc-RIB, route events and ingest counters still
  advance per chunk. A prefix that changes several times inside one window
  is advertised once, in its final state, and export-policy counters count
  that one evaluation. In a manager benchmark with 1,000 route-server
  clients, 64 queued one-prefix UPDATEs took about 2.4 ms of RIB work
  instead of 141 ms with a plain update group, and 4.7 ms instead of 147 ms
  with a per-client-best group.
  **Operator-visible:** `bgp_rib_actor_work_duration_seconds` records one
  `distribute_flush` observation per window, so its series count is windows,
  not UPDATE messages. `bgp_rib_ingest_channel_depth` also counts the one
  update a window may hold while deciding whether to extend: producers
  block only when the channel itself is full, which reads capacity + 1
  while an update is held, so a sustained reading at or above capacity
  means the channel is full or within one message of full.
- The daemon raises its soft `RLIMIT_NOFILE` to the hard limit at startup and
  logs the before and after values. A foreground run from a login shell
  (soft 1024) or a default `docker run` no longer leaves `rbgp doctor`
  failing `daemon.rlimit.nofile`, and the
  [quickstart](docs/tutorials/quickstart.md) drops its `ulimit -n` step.
  **Operator-visible:** the hard limit is now the effective limit. systemd
  `LimitNOFILE=` and container `--ulimit nofile=` settings still set that
  ceiling; a hard limit below 4096 still fails `rbgp doctor`.
- `bgp_role_mismatch_total` now labels an OPEN refused for Role capabilities
  that carry only unassigned values (5-255) or a length other than 1 as
  `remote_role="unrecognized"` instead of `remote_role="none"`, and the
  warning log adds the first raw value as `remote_role_raw`, for example
  `[7]`. `remote_role="none"` now means only that the OPEN carried no Role
  capability. The warning log's `local_role` and `remote_role` fields now use
  the metric label values, such as `customer`, instead of Rust debug output.
  See [RFC notes](docs/reference/rfc-notes.md#rfc-9234--roles-and-only-to-customer).
- Import policy that modifies routes, such as the route-server example's
  LOCAL_PREF term, now applies each distinct modification once per UPDATE and
  shares the resulting attribute set across that UPDATE's prefixes, instead of
  copying and modifying the attributes once per prefix. Policy evaluation,
  explain records and hit counters stay per prefix. On a 700-client,
  400,400-prefix route-server load with a LOCAL_PREF import term, RIB actor
  route-chunk work fell 17% and convergence 6% (3.4 s to 3.2 s). Outbound
  UPDATE packing also hashes each attribute set once when grouping distinct
  attribute sets, about 5% faster encoding for 100 to 1,000 routes that
  carry distinct attributes; packing results are unchanged.
- Startup registers every configured neighbor in one peer-manager operation,
  so the policy-stats import roster is published once at startup instead of
  once per neighbor, which grew quadratically with the neighbor count.
  **Operator-visible:** during startup, before `/readyz` reports ready,
  `GetPolicyStats` returns `NOT_FOUND` for every configured neighbor until the
  whole set is registered, and a peer-manager read that arrives while
  registration runs waits for it, within its read deadline, instead of
  answering `NOT_FOUND` part-way. See the
  [API reference](docs/reference/api.md).

### Fixed

- Enforce the configured Add-Path receive limit for negotiated IPv4/IPv6
  unicast paths per prefix. Block or shut down on excess retained path IDs
  according to `max_prefix_action`; warning mode reports attempts without
  limiting them. Existing path IDs can be replaced at the cap. The new
  `bgp_add_path_receive_limit_attempts_total` counter reports attempts to
  admit new IDs beyond the cap by peer, family and action.
- Crash reports under `<runtime_state_dir>/crash/` are now written to a
  temporary file and renamed into place, and their names add the process ID
  and a per-process sequence number to the millisecond timestamp. Previously
  two threads that panicked in the same millisecond wrote one file, so a
  report could be lost or mixed with the other, and a process that died
  mid-write could leave an empty or truncated report for `rbgp doctor` to
  collect.
  **Operator-visible:** reports are named `panic-<ts>-<pid>-<n>.toml` and
  created owner-read-write only; an interrupted write can leave a
  `panic-*.toml.tmp` file, which `rbgp doctor` and retention ignore.
- A peer whose BGP Role capability carries an unassigned value (5-255) is
  now refused with a Role Mismatch NOTIFICATION (2/11) when a local `role` is
  configured, as RFC 9234 section 4.2 requires. A Role capability with a
  length other than 1 is refused the same way; RFC 9234 has no requirement
  for that case, so this is rustbgpd's local policy. Previously both were
  ignored and the session established as if the peer had sent no Role,
  unless `strict_role` was set. An OPEN with several Role capabilities that
  include an unassigned value, such as Customer plus 7, is now also refused
  with 2/11, with or without a local `role`. **Operator-visible:** such a
  session no longer establishes. `bgp_role_mismatch_total` reports the first
  assigned Role in the OPEN as `remote_role`, so Customer plus 7 counts as
  `remote_role="customer"`. See
  [RFC notes](docs/reference/rfc-notes.md#rfc-9234--roles-and-only-to-customer).
- Canonical config persistence omits default-valued optional sections while
  retaining configured values and explicit safety defaults. Routine runtime
  changes no longer add unused feature tables such as `[flowspec]`; downgrade
  compatibility still depends on the features, receiving-release defaults and
  field spellings in use. The effective-config API continues to return
  resolved defaults.
- An inbound connection that collides with our own connection to the same
  neighbor now waits in `OpenConfirm` for the RFC 4271 §6.8 collision
  decision before it sends a KEEPALIVE. A connection that loses on BGP
  Identifier previously reached Established and then closed, so the neighbor
  saw the session come up and go down again. It is now closed with Cease 6/7
  from `OpenConfirm`, and it never registers with the RIB or reports
  Established.
  **Operator-visible:** the neighbor receives no KEEPALIVE on the losing
  connection. A candidate that gets no decision within 10 seconds is closed
  with a Hold Timer Expired NOTIFICATION and the neighbor can reconnect.
- When many inbound collision candidates were promoted in quick succession,
  for example while a route server's neighbors all reconnected at startup,
  each promotion resolved the next peer's queued collision inside itself. The
  nesting grew by one level per queued peer and could overflow a tokio worker
  stack, which aborted the daemon. Now, while one peer's collision is being
  settled, other peers' session notifications wait and are then handled in
  arrival order. Each peer's own notifications keep their order.
  **Operator-visible:** a burst of simultaneous inbound connections no longer
  aborts the daemon with `has overflowed its stack`.
- Config history now recognizes rows written by a newer rustbgpd history
  format (`v4-` and later). Such a row lists as unreadable, keeps its sequence
  and its slot in the twenty-row cap, and is never evicted. While one exists,
  recording an accepted config into history is skipped with a warning instead
  of reusing the newer row's sequence; the config change itself still
  commits. See
  [ADR-0124](docs/adr/0124-bounded-config-history-retention.md).
  **Operator-visible:** after a downgrade from a release with a newer history
  format, `rbgp config history` stops growing and the daemon logs
  `failed to record applied config in the config history` until the newer
  rows are moved aside.
- The `rbgp doctor` `rpki.invalid_route_policy` and `aspa.invalid_route_policy`
  warnings no longer point at `examples/route-server/` files, which the
  release tarball does not ship. They now name the import policy statement
  that closes the gap (`match_rpki_validation = "invalid"` or
  `match_aspa_validation = "invalid"` with `action = "deny"`).
- An UPDATE with a zero-length `CLUSTER_LIST` from an internal neighbor now
  treats its routes as withdrawn under RFC 7606 section 7.10, while the BGP
  session stays established. External neighbors still discard the attribute
  and keep the routes; valid non-empty lists remain accepted.
- Enhanced Route Refresh now sends notification 7/1 for malformed BoRR/EoRR
  lengths, preserving the complete received PDU when it fits the peer's
  receive limit. Oversized diagnostics use empty data and log the received
  length. Unknown identifiable subtypes are ignored before ORF parsing.
  A GR restarter's initial flood remains unmarked until its initial EoR,
  including ORF-deferred and backpressured dumps; subsequent refreshes use
  normal BoRR/EoRR brackets. BMP records the notification's actual encoding.
- A durable event history store that the host will not let the daemon open
  or write at startup (a full filesystem, a read-only mount, files owned by
  another user, I/O errors or locks) is no longer quarantined as corrupt and
  replaced by an empty store. The files stay in place, and startup follows
  `[event_history].required` as it does for a newer schema: exit 1, or
  continue in live-only mode. Only content errors (corrupt or non-SQLite
  files, malformed metadata) still quarantine. Startup now also stages one
  write and rolls it back, so a store the daemon can read but not write fails
  at startup instead of at the first event.
  **Operator-visible:** a `required = true` daemon whose `events.db` is not
  writable by its user now refuses to start instead of starting degraded;
  see [Recovery and degraded health](https://github.com/lance0/rustbgpd/blob/v0.73.0/docs/reference/configuration.md#recovery-and-degraded-health).
- Preserve each EVPN MAC's primary destination when MACs sharing a Linux
  nexthop-group key disagree on members or standby. Conflicting MACs use
  individual destination rows, with shared-group forwarding restored when
  their intent agrees again. Foreign kernel rows that block a MAC's programming
  do not force otherwise compatible MACs out of their shared group.
- Resolve EVPN ties independently of RIB iteration order. When one remote PE
  advertises an Ethernet Segment under several route distinguishers with
  different DF Election parameters, the route with the lowest RD now supplies
  that PE's DF candidate. Remote MAC and MAC/IP routes from the same VTEP at
  the same mobility sequence now resolve by RD, then ESI, Ethernet Tag, host
  IP and label. Previously the winner, and with it the elected DF, aliasing
  group, sticky bit and ESI, depended on hash-map order.
- Disable IPv6 before containerlab creates M66/M67 attachment circuits, preventing
  startup MLD and duplicate-address-detection packets from producing unrelated
  segment MAC advertisements. The drivers reject failed setup and preserve the
  existing forwarding, nexthop-group, and standby assertions.
- Disable host multicast membership before bridge and VXLAN link-up in EVPN
  interoperability fixtures, preventing startup IGMP reports from creating
  unrelated segment MAC advertisements in handover tests.
- Preserve unmarked static and permanent FDB rows on local bridge ports when
  a remote EVPN route names the same MAC. Include those rows in ownership
  preflight so they cannot be overwritten or force unrelated MACs out of
  their nexthop group. Dynamic local MAC moves remain unchanged.
- With RFC 8950 Extended Next Hop negotiated, IPv4 unicast routes whose next
  hop is an IPv4 address, and all IPv4 unicast withdrawals, are now sent in the
  classic UPDATE body (`NEXT_HOP` plus NLRI, and Withdrawn Routes) instead of
  `MP_REACH_NLRI` / `MP_UNREACH_NLRI`. Routes with an IPv6 next hop still use
  `MP_REACH_NLRI`, and scoped link-local (unnumbered) sessions keep the MP form
  for everything. OpenBGPD 9.2 resets the session with UPDATE Message Error /
  Optional Attribute Error (3/9) on an IPv4 unicast `MP_REACH_NLRI` with a
  4-octet next hop and on any IPv4 unicast `MP_UNREACH_NLRI`, so a route server
  passing a member's IPv4 next hop through, or withdrawing any IPv4 route,
  flapped an OpenBGPD member that enabled `announce extended nexthop`. Both
  encodings are valid under RFC 4760 and RFC 8950 §3.
  **Operator-visible:** UPDATE wire encoding to Extended Next Hop peers changes
  as described; received routes and session behavior are otherwise unchanged.
- The general FIB crash-recovery file `fib-owned.json` is now written
  before a reconcile pass sends installs or replacements to the kernel, and
  every write fsyncs the file and its directory and removes its temporary
  file on failure. Previously it was written once after the whole pass,
  without fsync, and a failed write only logged a warning, so a crash, full
  disk or host failure could leave rustbgpd-installed rows reported as
  `foreign_route_exists` after restart, with manual `ip route del` as the
  only cleanup.
  **Operator-visible:** a failed write now increments the new counter
  `bgp_fib_owned_state_persist_failures_total` and holds route installs and
  replacements with status `failed` / `owned_state_persist_failed:*` until a
  later pass writes the file; removals continue. A runtime FIB table change
  now records its table signatures before touching the kernel; if that write
  fails, the change is rejected with no kernel effect instead of reported as
  applied. The change also records both the previous and the new table set
  until the next change, so a crash before the new config is saved keeps
  the previous tables' rows owned and withdraws rows already installed into
  a table the restarted config does not declare. The file keeps its format
  version; an older build ignores the new optional `in_flight` and
  `transition_tables` fields.
- Advertise GR and LLGR forwarding-state bits for control-plane-only families
  so helpers can retain routes across reconnects. Families with configured
  FIB, blackhole-discard, or EVPN kernel installers keep these bits clear.
  Committed runtime role changes and rollback take effect on the next OPEN
  without restarting unchanged peers; staged candidates remain invisible.
  Uncertain runtime effects keep the affected families' bits clear, including
  lost acknowledgements, failed compensation, and interrupted EVPN convergence.
- A gRPC listener whose socket became unusable no longer waits for every open
  connection to close before the daemon fail-stops. The transport drained
  open connections with no deadline once accepts ended, so a long-lived
  `WatchEvents` stream, or even an idle client connection, kept the daemon
  running on a dead listener until the client disconnected. The listener now
  gives open connections the one-second shutdown grace and then exits, and
  the existing gRPC server supervision exits 1. A TLS listener whose 64
  handshake slots are all held by stalled clients detects the failure only
  when a slot frees, up to the 10-second handshake timeout later.
- Peer-scoped gRPC reads that cannot find a neighbor during initial registration
  now return retryable `UNAVAILABLE` until the configured roster is installed,
  including policy-chain and concrete-neighbor gNMI reads.
- Long-Lived Graceful Restart now retains a family that the peer lists in its
  LLGR capability but not in its GR capability. RFC 9494 §4.2 deems the
  Restart Time zero for such a family, so its routes become LLGR-stale when
  the session goes down instead of being withdrawn. A peer that sends a GR
  capability with no families alongside LLGR is now LLGR-capable when at
  least one family has a non-zero Long-Lived Stale Time. When the
  peer re-establishes, a retained family that the new OPEN no longer lists in
  its GR or LLGR capability has its stale routes removed at once rather than
  at End-of-RIB or a timer (RFC 4724 §4.2, RFC 9494 §4.2), and a later
  promotion to LLGR follows the new OPEN's LLGR capability rather than the
  previous session's. A family with a zero Long-Lived Stale Time is purged
  at the end of its GR phase instead of being briefly promoted. A GR capability
  that lists a family twice no longer deletes that family's routes at session
  down. `bgp_gr_stale_routes` now counts LLGR-stale routes as well as
  GR-stale ones at session down, End-of-RIB and Long-Lived Stale Time expiry,
  so an LLGR-only or partial-GR peer no longer reports zero or too few. See
  the [RFC notes](docs/reference/rfc-notes.md#rfc-9494-42--llgr-families-outside-the-gr-capability).
  **Operator-visible:** routes from LLGR-only and partial-GR peers survive a
  session reset as least-preferred `LLGR_STALE` routes for the configured
  Long-Lived Stale Time.
- Keep M67 baseline route and nexthop-group assertions strict when startup drain
  metrics are present. Reusing a live topology now requires explicit manual
  `M67_RERUN=1`; invalid values and CI opt-in fail instead of weakening the proof.
- Wait for a valid nonzero session-uptime baseline in the M87 exact-export
  interoperability check, avoiding failures when routes converge within the
  first second while preserving subsequent session-continuity assertions.
- The metrics/readiness HTTP server is now supervised like the gRPC and BGP
  listeners. Previously, if its task ended after startup (for example when
  its listening socket became unusable), the daemon kept running with no
  `/metrics`, `/readyz` or `/livez` and logged only one ERROR line.
  **Operator-visible:** such an exit now logs `metrics/readiness server exited
  unexpectedly`, runs the coordinated peer teardown and exits 1, so
  `Restart=on-failure` restarts the daemon. A daemon without `prometheus_addr`
  is unchanged.
- Negotiate Notification GR from the two advertised N bits even when the
  peer advertises no GR or LLGR route-retention families. Max-prefix and BFD
  teardown now send Hard Reset to helper-only peers such as FRR, preserving
  the original Cease reason and data while preventing stale-route retention.
- Clear an outbound admission deadline once a pending slice stops waiting for
  writer capacity, including when source filtering emits no frames. This avoids
  a stale resource timeout after capacity returns and preserves a fresh timeout
  for a later stall.
- Pace large outbound route envelopes through the bounded writer queue so a
  healthy peer can receive more than 4,096 distinct UPDATE frames without a
  resource teardown. Shared update-group output and replay terminal markers
  retain their ordering while session input, timers, and snapshots stay live.
  A stalled admission still ends in Cease/8 after the configured send-hold
  interval, or its finite default when the RFC send-hold timer is disabled;
  the independent RFC 9687 writer timeout remains local error 8/0.
- An outbound resync or table replay now packs routes into UPDATE messages by
  attribute value, not by the allocation that carried them. When an export
  policy modified attributes and the source peer sent a few prefixes per
  UPDATE, a replay emitted about one UPDATE per original inbound message. A
  large enough replay overran the per-peer writer queue and tore a healthy
  session down with Cease/Out-of-Resources.
  **Operator-visible:** such peers now receive the same routes in far fewer
  UPDATE messages, and the teardown no longer occurs for this cause.
- Peer identity metric publication removes the exact previous label tuple
  instead of scanning every peer's series. Large peer registrations avoid
  quadratic metric work while description, peer-group, and learned ASN
  changes continue to replace stale identity rows.
- Reduce the peer-manager event loop's debug-build stack use during SIGHUP
  reloads by polling public command dispatch separately. Command ordering,
  cancellation, and shutdown behavior remain unchanged.
- Preserve the received AS_PATH for ASPA and RPKI validation when import policy
  prepends ASNs. Initial RIB validation and cache updates now agree with the
  path judged at ingress, while selection and export retain the modified path.
- A burst of plain ROUTE-REFRESH messages for one address family from one
  peer now queues a single re-advertisement instead of one full-table
  replay per message on the shared RIB actor. A request that arrives while
  that replay is still queued is answered by it, since the replay reads the
  Loc-RIB when it starts; a request that arrives after the replay has
  started queues exactly one more. Families are never merged, ORF-carrying
  refreshes still install their filters every time, and with Enhanced Route
  Refresh one BoRR/EoRR bracket answers the coalesced requests.
  **Operator-visible:** the peer receives the family once per burst rather
  than once per message. Every message is still counted in
  `bgp_messages_received_total{type="route_refresh"}`, and each coalesced
  request logs `coalesced ROUTE-REFRESH into the replay already queued for
  this family` at debug level.
- Remove a peer's `bgp_peer_update_group` sample when its outbound session
  registration ends, including peer-down and graceful-restart teardown.
  Departed peers no longer report a stale update-group id in metrics.

### Documentation

- The known issue "Fleet policy stats can time out during reload" is resolved
  at its measured scope: the
  [route-server flagship soak](docs/soaks/soak-rs-flagship-24h-2026-09-26.md)
  on a build with owner-published counter reads passed every gate, with all
  17,551 `rbgp policy stats --direction both` reads through 48 reloads
  returning `ok`. The evidence is one IPv4-only soak at 1,000 peers × 400
  prefixes on one untagged main revision. The 2 s shared deadline and
  all-or-error result are unchanged. See
  [known issues](docs/reference/known-issues.md) and
  [ADR-0136](docs/adr/0136-owner-published-counter-reads.md), now Accepted.

### Upgrade notes

- Scripts that call `rbgp` need these replacements:
  `rbgp events … -l N` → `--limit N`;
  `rbgp events … --limit 0` → `--all`;
  `rbgp policy test … --limit 0` → `--all` (or omit `--limit`);
  `rbgp policy stats` without `--direction` → `--direction export` for the
  previous answer (`import` and `both` are unchanged);
  `rbgp policy explain` without `--direction` → `--direction import` for the
  previous answer;
  `rbgp evpn received|advertised --page-size N` and
  `rbgp rib fib --page-size N` → `--limit N`, and `rib fib --page-size 0` →
  omit `--limit` for the full snapshot. An omitted `--direction` or a
  `--limit 0` now exits 2 with a usage error.
- Consumers that compare `GetPolicyStats` export `policy_generation` values
  (or `rbgp --json policy stats` export `policy_generation`, previously
  `null`) now receive a nonzero counter-instance id instead of 0. It changes
  whenever the export counters restart: at each session registration unless
  the peer rejoins an update group that other members kept, at a policy
  replacement that installs a new chain, and when a peer moves to another
  update group. Compare it
  only for equality; the values are process-wide and not per-peer sequences.
- `rbgp policy chain set-import|set-export|clear-import|clear-export` without
  `--global` or `--neighbor`, and `rbgp gshut` without `--all` or
  `--neighbor`, now exit 2 and send nothing; 0.72.0 printed a deprecation
  warning and applied the daemon-wide scope. Add `--global` or `--all` to keep
  that behavior. Human output of `rbgp events`, `rbgp watch`,
  `rbgp neighbor <peer>`, `rbgp health` and the `rbgp config` transaction
  trailer changed layout and labels, and event lines show RFC 3339 UTC times
  instead of epoch seconds; scripts should parse `--json`.
- Additive machine-output changes: the `rbgp --json-lines rib` stream
  advances to `rbgp-rib/1.1`, whose end record adds `next_page_token`, so a
  consumer that matches the format version exactly must accept `1.1`. The
  `rbgp rib --json --limit` envelope adds `next_page_token`, and
  `rbgp -j events`/`watch` records add `timestamp_unix_seconds`.
- BGP Role (RFC 9234): with a local `role` configured, a peer whose Role
  capability carries an unassigned value (5-255) or a length other than 1 is
  now refused with 2/11 instead of establishing as if it sent no Role.
  `bgp_role_mismatch_total` labels such an OPEN `remote_role="unrecognized"`,
  and `remote_role="none"` now means only that the OPEN carried no Role
  capability. The mismatch warning log adds `remote_role_raw`, and its
  `local_role` and `remote_role` fields carry the metric label values, such
  as `customer`, instead of Rust debug forms such as `Some(Customer)`. Alerts
  and log pipelines that match on those values need updating.
- Session behavior that can change an existing peering:
  a nonzero `add_path.receive_max` now also caps retained IPv4/IPv6 unicast
  Add-Path IDs per prefix locally and applies `max_prefix_action`, whose
  default `"shutdown"` sends Cease/1 and latches the peer (previously the
  value was only advertised); a zero-length `CLUSTER_LIST` from an internal
  neighbor withdraws the UPDATE's routes; from the second consecutive
  NOTIFICATION teardown, a configured neighbor's inbound connection during
  the reconnect wait is closed without an OPEN
  (`bgp_inbound_connections_dropped_total{reason="notification_backoff"}`);
  the losing side of a connection collision is closed from `OpenConfirm`
  with Cease 6/7 and never sends a KEEPALIVE; and a burst of plain
  ROUTE-REFRESH messages for one family is answered by one re-advertisement.
- Advertised capabilities and encoding: GR and LLGR forwarding-state bits are
  now set for control-plane-only families, so helpers retain our routes
  across a restart; families with a configured FIB, blackhole-discard or EVPN
  kernel installer keep them clear. Families a peer lists only in its LLGR
  capability are retained as LLGR-stale instead of withdrawn, and
  `bgp_gr_stale_routes` counts LLGR-stale routes. With Extended Next Hop
  negotiated, IPv4 unicast routes with an IPv4 next hop and all IPv4 unicast
  withdrawals are sent in the classic UPDATE body instead of `MP_REACH_NLRI`
  / `MP_UNREACH_NLRI`.
- Process and startup: the daemon raises its soft `RLIMIT_NOFILE` to the hard
  limit; an unexpected metrics/readiness server exit now tears down and exits
  1; a `[event_history] required = true` store the daemon cannot open or
  write for host reasons now stops startup instead of being quarantined and
  replaced; a failed `fib-owned.json` write holds FIB installs
  (`bgp_fib_owned_state_persist_failures_total`) and rejects a runtime FIB
  table change with no kernel effect; crash reports are named
  `panic-<ts>-<pid>-<n>.toml`. Until the configured neighbor roster is
  installed, peer-scoped gRPC reads return retryable `UNAVAILABLE` and
  `GetPolicyStats` returns `NOT_FOUND` for configured neighbors.
- `[global.telemetry] log_format = "text"` is new, and
  `rustbgpd --init-config lab` now emits it; other profiles and existing
  configs keep `"json"`. A config that sets `"text"` does not load on 0.72.0.
  Canonical config persistence now omits default-valued optional sections,
  so a persisted file no longer gains an unused `[flowspec]` table.
- Queued unicast UPDATEs are now distributed in bounded windows. A prefix
  that changes several times inside one window is advertised once, in its
  final state, and export-policy counters count that one evaluation.
  `bgp_rib_actor_work_duration_seconds` records one `distribute_flush`
  observation per window, so that series counts windows, not UPDATE
  messages. `bgp_rib_ingest_channel_depth` also counts the one update a
  window may hold while deciding whether to extend, so it can read one above
  capacity; a sustained reading at or above capacity means the channel is
  full or within one message of full.
- Embedders of the published crates: `rustbgpd-wire` 0.22.0 and
  `rustbgpd-fsm` 0.9.0 carry breaking API changes, and `rustbgpd-rpki` 0.4.0
  moves to wire 0.22; upgrade the three together. See the
  [wire](crates/wire/CHANGELOG.md), [fsm](crates/fsm/CHANGELOG.md) and
  [rpki](crates/rpki/CHANGELOG.md) changelogs.

## [0.72.0] — 2026-09-23

### Added

- Opt-in received FlowSpec feasibility validation against the unicast RIB,
  including automatic revalidation after unicast changes. Set
  `[flowspec] validation = "rfc9117"` at startup; the default remains `"off"`.
  Infeasible candidates remain available through the received-peer FlowSpec
  view with their reason and pending state. Local injection remains trusted
  origination, and validation does not add a FlowSpec dataplane. The RIB
  actor-work histogram adds the `flowspec_validation` work-unit label.
- `rbgp rpki aspa CUSTOMER_ASN` and `rbgp rpki verify-path --role ROLE
  --neighbor-asn ASN "AS_PATH"` expose bounded merged-provider lookup and
  literal eBGP-unicast path verification through two `sensitive_read` RPCs.
  Results distinguish unavailable ASPA data, missing attestations, and
  authoritative empty data; verification reuses the ingress verifier and
  reports the first proven invalid customer/provider pair when available.
- `examples/route-reflector/config.toml`: a starter for an IPv4/IPv6 unicast
  route reflector with a client peer group, a dynamic client range, a
  non-client peer to the second reflector, Add-Path send, and GR/LLGR
  retention. It passes `rustbgpd --check --strict` as shipped.
- The confirm-window automatic rollback now reports when it is overdue. It
  still waits for the runtime-config coordinator without giving up its single
  acquisition, and while waiting the transaction stays `pending`, no rollback
  failure is recorded and the revert journal is untouched.
- `ListEvpnNexthops` and `rbgp evpn nexthops` now report
  `l3_orphan_nexthops_count` and `l3_pending_delete_count` (text output:
  `l3-orphan-nexthops`, `l3-pending-deletes`) for L3 (all-active Type 5)
  FDB nexthops. Previously an L3 nexthop or nexthop group whose kernel
  delete kept failing was retried but did not appear on any status
  surface, because the existing `pending_delete_count` and
  `orphan_nexthops_count` fields count only L2 FDB nexthop IDs. Those two
  fields keep their L2 meaning.
- In IXP Manager mode, `rs-config-render` now adds IXP Manager v7.4's
  informational large communities to accepted routes, where its BIRD
  templates add them: `RS:1000:1` RPKI valid, `RS:1000:2` RPKI unknown,
  `RS:1000:3` RPKI not checked, `RS:1001:1` IRRDB valid and `RS:1001:2` IRRDB
  not checked. An RPKI-valid route skips the IRRDB prefix check, so it carries
  only `RS:1000:1`. The existing `ixp-manager-own-as-export-scrub` removes the
  tags toward members, as IXP Manager's export filter does.
- `bgp_rpki_cache_connected{cache}` reports whether the daemon has an RTR
  session to each configured cache (`1` connected, `0` otherwise, seeded at
  `0`). An ordinary session loss keeps the cache's contribution until the
  effective expire (default 7200 seconds, up to two days), so
  `bgp_rpki_cache_end_of_data_ready` and `bgp_rpki_vrp_count` stay unchanged
  and the existing alerts fired only after expiry. A flush (a fatal Error
  Report or corrupt data) still drops the contribution at once. The shipped
  `RpkiCacheDisconnected` alert (warning, 15 minutes at `0`) and a
  daemon-side `rbgp doctor` check, `rpki.cache.<addr>.session`, read from
  `ListCaches`, now report the outage while the retained data is still in
  use. See [RPKI cache unreachable](docs/reference/operations.md#rpki-cache-unreachable).

### Changed

- This release publishes `rustbgpd-rpki` 0.3.1 → 0.3.2, a patch on the
  `0.3` line that adds `AspaTable::providers`,
  `aspa_verify::validation_context` and
  `VrpManager::with_connectivity_observer`, publishes the first accepted empty
  VRP and ASPA tables, and caps a configured RTR `retry_interval` at the
  RFC 8210 §6 maximum of 7200 seconds. No public item was removed or changed.
  `rustbgpd-rpki` 0.3.2 requires wire 0.21.2 or later on the 0.21 line.
  `rustbgpd-wire` 0.21.2 and `rustbgpd-fsm` 0.8.2 are not republished this
  cycle: their source changes since those releases are documentation and test
  fixtures only.
- The v1 stable-surface inventory now pins the RFC 8212 posture pair: root
  `config_epoch` (with its `ConfigEpoch` type) joins the stable `Config`
  fields and `[global] ebgp_requires_policy` joins the stable `Global`
  fields, replacing their `outside_v1` classification. The contextual default
  is part of the promise: an omitted boolean resolves to `false` without an
  epoch or at epoch 1 and to `true` at epoch 2, and an explicit value keeps
  its stated meaning. The inventory's new `config.contextual_posture` entry
  names the existing matrix, legacy-advisory, and schema-representation tests,
  and the release checker requires each to stay live and to keep asserting
  its cells. This widens the compatibility promise only; runtime resolution,
  the `rustbgpd --check --strict` readiness advisory for legacy omission, raw
  presence, canonicalization, and the restart-required boundary are
  unchanged, and the rest of `[global]` is not promoted.
- The example `BgpPeerAdjRibInEmpty` alert rule now sums `bgp_rib_prefixes`
  across its `all`, `evpn` and `flowspec` series per peer, so an Established
  peer that sends only EVPN or only FlowSpec routes no longer fires it.
  VPN, labeled-unicast, BGP-LS and RTC paths are not counted by the gauge, so
  a peer that sends only those families still fires; silence the rule for
  such peers as for send-only peers.
- Release notes for a change now start as one fragment file under
  `changelog.d/` instead of an edit to the `[Unreleased]` section, so
  concurrent pull requests no longer conflict on `CHANGELOG.md`. Release
  preparation runs `scripts/assemble-changelog.py`, which merges the fragments
  into `[Unreleased]` in category order and deletes them; the metric
  release-note check reads `[Unreleased]` plus every fragment, and
  `just gate-release --mode release` refuses a release commit while a fragment
  remains. The published changelog format is unchanged.
- `rbgp shutdown`, a global `rbgp policy chain set-import`, `set-export`,
  `clear-import` or `clear-export`, and an all-peers `rbgp gshut` now ask
  for confirmation when stdin and stdout are both terminals. The prompt
  names the target endpoint and the scope, for example `Clear the GLOBAL
  import chain on unix:///var/lib/rustbgpd/grpc.sock? This affects every
  neighbor without its own chain. [y/N]`; any answer other than `y` or
  `yes` aborts with exit code 1 and changes nothing. `-y`/`--yes` skips the
  prompt. The chain commands gain `--global` and `gshut` gains `--all` to
  select the daemon-wide scope explicitly; each conflicts with `--neighbor`.
  An empty or blank `--neighbor` on these commands is now a usage error
  (exit 2) instead of reaching the daemon, where an empty `gshut` address
  meant every peer.
- `rbgp doctor --pre-upgrade` now quotes the daemon's status text in the
  `upgrade.transaction` detail for a confirmed transaction that is pending
  with a deadline, as it already did for applying, rollback-failed, and
  ambiguous transactions. An overdue automatic rollback now reports there,
  not only in `rbgp config status`, that it is waiting for the runtime-config
  coordinator.
- The `[[ethernet_segments]]` link-drain hold-off key is now
  `recovery_delay_seconds`, matching the other `_seconds` timer keys. The
  earlier spelling `recovery_delay_secs` is still accepted as an alias, so
  existing configs load unchanged, and the JSON Schema keeps it as a
  deprecated property with the same bounds so schema-validating editors
  accept it too.
- `ListFibTables` (`rbgp fib-table list`) no longer acquires the exclusive
  runtime-config coordinator lock across its actor query. The configured table
  set is read directly from the authoritative committed configuration snapshot,
  so operator reads during apply-before-persist, failed persistence, or
  transaction rollback expose only the coherent committed table set, never an
  uncommitted candidate. While an actor read is in flight or stalled, unrelated
  config mutations and SIGHUP reloads can acquire the coordinator and complete
  without waiting on the FIB reconciler.
- `ListFibTables` (`rbgp fib-table list`) no longer sends a `GetTables` query
  to the FIB reconciler. It serves the committed table set and checks only
  whether the reconciler's command channel is open, so concurrent reads can no
  longer fill the command queue that `SetFibTable` and `DeleteFibTable` use.
  `runtime_available = true` now means the reconciler was started and its
  command channel is open; it is not a responsiveness guarantee. Use the
  mutation response and `ListFibRoutes` for the actual apply outcome. A closed
  channel still returns retryable `UNAVAILABLE`, and a reconciler that never
  started still reports `runtime_available = false`.
- Log events name a BGP peer's address in one event field, `peer`. Events
  from the peer manager, reload and the TCP listener used four other names,
  which are renamed: `address` to `peer` (peer-manager lifecycle and policy
  events, and the reload `neighbor added`, `neighbor changed`,
  `neighbor removed` and `neighbor hot-applied in place` events);
  `peer_addr` to `peer` (peer-manager inbound connections, session
  notifications and dynamic-peer dead-lettering); `peer_ip` to `peer`
  (inbound connection admission and the listener's `inbound TCP connection`
  event); and `addr` to `peer` (peer-manager graceful-shutdown toggles,
  export-knob refresh and daemon-shutdown teardown). The session span field
  `peer_addr` is unchanged.
- Smaller log-format changes that follow the same convention: `esi` fields
  now use the `01:02:…` text form everywhere, instead of a Debug byte array
  or struct in EVPN segment, projection and dataplane-reconcile events; VRF
  route `prefix` fields in dataplane-reconcile events and the blackhole
  kernel-drift event use the prefix text form instead of Debug output;
  dataplane-reconcile errors are logged as `error` instead of `e`; and the
  two startup policy-resolution failures log the error as an `error` field
  instead of in the message. Events from a BGP session's connect path and
  socket writer now carry the session's `peer` span, so the per-peer
  `RUST_LOG` span filter and `log_level` also select them.
- The route-server example's `hygiene.rpol` no longer adds RFC 8097 `OV_*`
  origin-validation-state extended communities. Route-server-client export
  keeps extended communities, so every member received the tag, and
  [draft-ietf-sidrops-avoid-rpki-state-in-bgp §6](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-avoid-rpki-state-in-bgp-12#section-6)
  says operators MUST NOT signal RPKI-derived validation state over eBGP
  across administrative boundaries. The tag also turned an RTR cache outage
  into a replacement UPDATE for every tagged route to every member. Accept
  and reject decisions are unchanged, and rpol can still add `OV_*`
  communities. `rs-config-render` in IXP Manager mode embeds this file, so
  its rendered `policy/ixp-hygiene.rpol` drops the same terms.
- In arouteserver mode, `rs-config-render` no longer adds RFC 8097 `OV_*`
  origin-validation-state extended communities in `rs-hygiene.rpol`. The
  `tag-ov-valid` and `tag-ov-not-found` terms, and `tag-ov-invalid` when
  `reject_invalid` is off, are gone. Route-server-client export keeps
  extended communities, so every member received the tag, and
  [draft-ietf-sidrops-avoid-rpki-state-in-bgp §6](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-avoid-rpki-state-in-bgp-12#section-6)
  says "Operators MUST NOT signal RPKI-derived validation states using BGP
  Path Attributes carried over EBGP sessions across administrative
  boundaries." The renderer now matches ARouteServer as well as the draft:
  ARouteServer 1.23.2 tags RFC 8097 state internally, but BIRD and OpenBGPD
  strip non-transitive extended communities on eBGP export, so its clients
  never receive it. The `reject-rpki-invalid` term is kept, and no accept
  or reject decision changes.
- RT-Constrain (RFC 4684) membership now filters EVPN export as well as
  VPNv4/VPNv6. A peer that negotiated both RT-Constrain and L2VPN EVPN
  receives only the EVPN routes whose Route Targets fall inside its
  advertised membership (RFC 7432 §7.10); Type 4 Ethernet Segment routes
  match on their ES-Import Route Target (RFC 7432 §7.6). A membership
  change announces or withdraws the affected EVPN routes without a session
  reset, and `rbgp evpn explain` reports the `rt_membership` gate. Peers
  that did not negotiate RT-Constrain stay unfiltered, and there is no new
  configuration.
- A further SIGINT or SIGTERM during coordinated shutdown now fail-stops an
  owned runtime-config settlement instead of waiting out its budget: the
  owner is fenced with the new closed reason `operator_forced` and the daemon
  exits 70 through the existing settlement watchdog path after the five-second
  grace, leaving the pending transaction on disk for boot-time recovery. A
  signal after an RPC-initiated shutdown escalates the same way; with no
  owner the signal keeps its "stop waiting" meaning and the exit status is
  unchanged.
- Peer-scoped views now return `NOT_FOUND` (`neighbor <address> not found`)
  when they find no rows and the address names no known peer, instead of an
  empty result. This covers `ListReceivedRoutes` with a neighbor,
  `ListAdvertisedRoutes`, received-mode `ListFlowSpecRoutes`,
  `ListReceivedEvpnRoutes`, `ListAdvertisedEvpnRoutes`, `ExplainEvpnRoute`
  with `received_from` or `advertised_to`, and `GetBfdSessions` with a peer.
  A known peer is a configured neighbor, an accepted dynamic peer, or an
  address whose Adj-RIB-In still retains Graceful Restart stale routes; it
  keeps its `OK` empty result when down or silent. See
  [unknown peers](docs/reference/api.md#unknown-peers-in-peer-scoped-views).

### Fixed

- A well-formed ORIGINATOR_ID or CLUSTER_LIST received from an external (eBGP)
  neighbor is now discarded, as RFC 7606 §7.9 and §7.10 require. Previously
  only the length and Partial-flag error cases were removed, so a well-formed
  attribute from an eBGP peer was kept in the stored route attributes in the
  RIB, took part in best-path selection in every address family, and was
  evaluated by the RFC 4456 reflection-loop check. Internal (iBGP) neighbors
  are unchanged.
- Aborting a commit-confirmed config transaction (`rbgp config abort`, gNMI
  commit cancel) and the confirm-timeout auto-revert no longer fail when a BGP
  session goes up or down inside the confirm window. The rollback replayed the
  post-commit runtime snapshot token, which also covers live update-group
  membership, so an ordinary session flap made it fail with
  `FAILED_PRECONDITION` ("runtime config snapshot changed"), left the
  transaction `abort_failed` / `auto_revert_failed`, and kept the config
  mutation fence closed until the candidate was confirmed or the daemon was
  restarted.
- Coordinated shutdown can no longer wait forever on runtime-config work that
  nothing owns. A coordinator permit held outside settlement ownership (a read
  stalled on an unresponsive actor) and the join of a SIGHUP task with no owner
  are each bounded at five seconds; previously either could keep the daemon
  from exiting until the service manager sent `SIGKILL`.
- With `[flowspec] validation = "rfc9117"`, a received FlowSpec rule that
  arrives again unchanged (route refresh, graceful-restart re-sync, periodic
  re-send) now stays selected instead of being withdrawn from downstream peers
  and re-announced after revalidation. Only a changed payload is revalidated.
- The received FlowSpec view reports `local_covering_unicast` for an eBGP rule
  whose best-match cover is a locally injected unicast route without an
  AS_PATH, instead of `missing_as_path`; the infeasible verdict is unchanged.
  With validation enabled and no received rules retained, unicast changes no
  longer probe the FlowSpec dependency index.
- Advertised-route explain JSON now includes each ORR candidate's inbound
  `path_id`, distinguishing Add-Path candidates that share a peer and next hop.
  The opt-in `rbgp-json` envelope advances to version 1.1 for this additive field;
  the separate `rbgp-rib` streaming format remains at 1.0. Exhaustive projection
  fixtures now guard the remaining curated RPC JSON views against field loss.
- Controller-injected unicast replacements and withdrawals now share the
  existing deferred attribute collection bound: 4,096 displaced routes or
  a one-second actor deadline for large intern tables. Route visibility,
  per-prefix distribution and successful RPC acknowledgement semantics are
  unchanged. Controller paths keep the same immediate-collection rule as
  sessions: small tables and a withdrawal that empties the injected table
  still collect immediately.
- The first accepted empty VRP and ASPA tables are now published to validation
  consumers, so RPKI operator queries report authoritative empty data
  correctly. Identical replays remain suppressed, and pre-accept disconnects do
  not fabricate available data.
- Live RIB readiness stays responsive during selection-deferral release and
  collision-failback staging, including all released route families. Readiness
  reports the current unicast Loc-RIB count while general reads and mutations
  remain queued; family convergence and table-before-EoR ordering are preserved.
  A release longer than 30 seconds fails readiness closed under its own
  `RIB selection-deferral release stalled` reason, and its readiness waits are
  recorded under the new `selection_release` seam of
  `bgp_rib_readiness_query_wait_seconds` instead of the export-policy
  transition reason and seam.
- `SetFibTable`, `DeleteFibTable` and a FIB-table config transaction no
  longer wait without limit for the FIB reconciler's table read that begins
  them. A reconciler that accepted the read and never answered left the
  mutation waiting for as long as the client kept waiting. The read now fails
  after ten minutes, so the stall is bounded at ten minutes rather than
  removed. `ListFibTables` no longer queries the reconciler at all; see its
  Changed entries.
- Config transaction confirm, abort and rollback, and gNMI `Set`, no longer
  wait without limit for the runtime-config coordinator. After ten minutes
  they fail before taking ownership and without any runtime or persisted
  effect, as `ApplyConfigTransaction` already did: `DEADLINE_EXCEEDED` for the
  config transaction RPCs and `UNAVAILABLE` for gNMI `Set`. The automatic
  revert of an unconfirmed transaction deliberately keeps waiting, so a busy
  coordinator delays the revert instead of cancelling it.
- `rbgp config effective` now stops with a `deadline exceeded` error and exit
  code 1 when the daemon accepts the request but never completes the response,
  instead of waiting indefinitely. It uses the same allowance `rbgp doctor`
  already applies to this read: the server's 30-minute effective-config
  operation plus 30 seconds of response transfer.
- `SubscribeFromEvent` durable replay no longer skips events silently when
  `[event_history]` retention evicts them while the replay is still in
  progress. Every replay chunk now reads the retention floor together with its
  rows, so every retained event that matches the subscription is delivered and
  every evicted id is covered by a gap event's `missed_count`. That count is
  over the global committed stream, not the filtered subset, so it can exceed
  the number of matching events lost.
- `bgp_as_path_loop_detected_total` now counts the EVPN routes and FlowSpec
  rules of an UPDATE discarded for an `AS_PATH` loop. Those announcements
  were already discarded, but the counter skipped them, so a looped UPDATE
  carrying only EVPN or FlowSpec NLRI left it unchanged.
- The config JSON Schema rejected the BGP `role` values `"rs"` and
  `"rs-client"`, which the daemon accepts as aliases of `"route_server"` and
  `"route_server_client"`, so schema-validating editors flagged working
  configs. The schema now lists both spellings. The reference docs now present
  the snake_case names as canonical, since the daemon writes those names when
  it saves a config, and list the short forms as aliases.
- An inbound connection that has received the peer's OPEN is no longer closed
  with Cease 6/7 as a "local wins" connection collision while the configured
  session has no connection of its own (Idle, Connect or Active). The BGP
  Identifier comparison now applies only against a session in OpenConfirm or
  OpenSent, and the session's state is read when the OPEN arrives rather than
  when the connection was accepted. Previously a neighbor with the lower BGP
  Identifier that connected first could be torn down on every attempt while
  the local outbound retry kept losing to it, so the session could stay down
  for as long as that race repeated. A session that is already Established
  still keeps its connection and the new one is closed. RFC 4271 §6.8 makes
  the OpenSent case optional: "A BGP speaker MAY also examine connections in
  an OpenSent state if it knows the BGP Identifier of the peer by means
  outside of the protocol." rustbgpd deliberately counts the identifier in the
  inbound connection's OPEN as that knowledge, as FRR does, so that two
  speakers following the same rule cannot both close their connections in a
  simultaneous open.
- The config JSON Schema advertised a minimum of 0 for
  `duplicate_mac_detection.window_seconds`, `threshold`, and
  `recovery_seconds`, so schema-driven editors accepted values the daemon
  rejects. The schema now carries the validator's bounds: each field is at
  least 1, and `recovery_seconds` is at most 31536000. The Ethernet Segment
  `recovery_delay_seconds` schema entry now carries its maximum of 3600.
- Removing a gNMI dial-out target on reload now removes its
  `gnmi_dialout_queue_depth` and `gnmi_dialout_last_publish_timestamp_seconds`
  series for good. Previously, a response the transport was still sending when
  the target was removed could recreate those series. `/metrics` then exported
  a stale series for a target that no longer existed, until the daemon
  restarted.
- IPv4-unicast `MP_UNREACH_NLRI` withdrawals and `MP_REACH_NLRI`
  announcements with a 4-octet IPv4 next hop are now applied on sessions that
  did not negotiate Extended Next Hop (RFC 4760, RFC 8950 §4). Previously both
  were ignored with a log line, so a peer that withdrew IPv4 routes this way
  left them in the Adj-RIB-In, and a route server kept advertising them until
  the session reset.
- The comments printed by `rustbgpd --init-config lab` now match the profile's
  RFC 8212 enforcement. Omitting the written-out permit-all chains rejects
  routes rather than permitting them, and deleting one leaves the session
  Established with no routes in that direction rather than stopping it. The
  run hint names `config.toml`, the file the quickstart saves.
- A live policy-impact config transaction whose peer manager accepted the
  live policy re-apply but dropped its reply could be reported as an
  ordinary `UNAVAILABLE` error, although sessions may already have been
  running the candidate policy. For a confirmed apply, this also removed the
  commit-confirm revert authority. The lost acknowledgement is now an
  `acknowledgement_lost` recovery fence, as it already was for the reverse
  (rollback) apply: the revert authority is retained, config mutations are
  blocked, and the daemon exits 70 for supervised recovery.
- A live policy-impact config transaction whose post-commit runtime
  snapshot re-plan failed (the peer manager was unavailable or dropped the
  reply) was reported as an ordinary clean error even though the candidate
  was already durable and live. For a confirmed apply, this removed the
  commit-confirm revert authority, so the unconfirmed candidate could no
  longer roll back automatically. The failure is now a `known_divergence`
  recovery fence: the revert authority is retained, config mutations are
  blocked, and the daemon exits 70 for supervised recovery, as it does for
  other post-commit finalization failures.
- The gRPC TCP, gRPC Unix-socket and metrics listeners no longer spin a
  runtime worker when `accept()` fails with EMFILE, ENFILE, ENOMEM or ENOBUFS.
  They now back off like the BGP listener, from 100 ms doubling to a 1 s cap
  and resetting on the next accepted connection. Previously each failed
  accept was retried immediately. The metrics listener also logged every
  failure at `ERROR`.
- `SetPeerGroup` without an MD5 password reads the existing group to keep
  its password, and that read now uses the 2-second peer-manager read bound
  that `GetPeerGroup` uses instead of the 10-minute mutation bound. A
  stalled peer manager now fails the request after 2 seconds with
  `DEADLINE_EXCEEDED` and nothing applied, instead of holding the
  runtime-config lock, and every other config mutation, for up to 10
  minutes. The config persister's writes, fsyncs and renames also moved
  off the async runtime worker threads, so a hung config filesystem no
  longer ties up one of those threads.
- A daemon shutting down after a component failure no longer writes a second,
  spurious panic report when a config-persistence write was still queued. The
  runtime cancels that queued write at shutdown, and the persister treated the
  cancellation as a panic. The cancelled write is still not reported as
  published.
- Best-path selection now treats a route received with the `LLGR_STALE`
  community as least preferred, as RFC 9494 §4.3/§4.4 requires, in IPv4
  and IPv6 unicast and every route-reflection family (VPN, labeled unicast,
  EVPN, FlowSpec, BGP-LS and RTC). Previously only routes this speaker had
  itself moved into long-lived stale state were demoted, so a path another
  helper had already tagged competed on `LOCAL_PREF` and the later steps,
  and a reflector could select and reflect it over a fresh alternative. Two
  least-preferred routes still fall back to normal tie-breaking.
- `rs-config-render recover rollback --apply` exited 5 (`rollback did not
  settle`) and left `current` on the rollback target when the daemon rejected
  the rollback's reload without runtime effect, although the daemon was still
  running the generation it had before. The verb now uses the same
  `rbgp metrics` proof as `activate` (one new `rejected_no_effect` SIGHUP
  outcome from the same process, no settlement in progress, checked again
  after `current` is re-pointed back). With that proof, or when the activation
  command could not start, it restores `current` to the generation it rolled
  away from and changes nothing else.
- An `[rpki] cache_servers[].retry_interval` above the RFC 8210 §6 maximum of
  7200 seconds is now applied as 7200 seconds. Retry paces reconnects before
  any End of Data can lower it, so a larger value parked the first reconnect
  at a far-future deadline and the daemon never retried a cache that was down
  at startup. Values from 1 to 7200 seconds are unchanged.
- In arouteserver mode, `rs-config-render` now also scrubs the other
  fixed-value communities arouteserver's `scrub_communities_in()` removes from
  received routes: the internal `rpki_bgp_origin_validation_valid`,
  `rpki_bgp_origin_validation_unknown`, `rpki_bgp_origin_validation_invalid`
  and `reject_cause_map_*` communities, and every `custom_communities` entry.
  The renderer sets none of them, but a member-sent copy used to reach other
  clients unchanged. `reject_cause` is still not scrubbed, because rpol cannot
  remove its `dyn_val` range; see the filter-pipeline cookbook,
  `docs/cookbook/ixp-filter-pipeline.md`.
- In arouteserver mode with `rpki_bgp_origin_validation.reject_invalid:
  false`, `rs-config-render` accepted RPKI-invalid routes and announced them
  to every member through the permit-all export chain. ARouteServer keeps
  such routes but never announces ordinary ones to clients. The rendered
  `rs-hygiene.rpol` now defines `rs-rpki-invalid-export`, which leads every
  client's export chain, ahead of site-local hooks and the blackhole export
  policy, and rejects ordinary RPKI-invalid routes. They stay in the
  Adj-RIB-In for `rbgp rib received` and explain, and a VRP change re-runs
  export, so a route that becomes valid is announced and one that becomes
  invalid is withdrawn. Authorized BLACKHOLE requests are exempt, as in
  ARouteServer and
  [RFC 7999 §3.3](https://www.rfc-editor.org/rfc/rfc7999.html#section-3.3):
  they are not origin-validated and follow each client's blackhole export
  policy. `reject_invalid: true` output is unchanged.
- In arouteserver mode, `rs-config-render` now scrubs every configured
  `*_validated_*` tag community (`route_validated_via_white_list`,
  `prefix_validated_via_rpki_roas`, `prefix_validated_via_arin_whois_db_dump`,
  `prefix_validated_via_registrobr_whois_db_dump`) from received routes,
  whether or not `irrdb.tag_as_set` is on or the feature that sets the tag is
  enabled, as arouteserver's `scrub_communities_in()` does. Previously only
  the white-list and ROA tags were scrubbed, and only when the render also set
  them, so a member could send a lookalike validation tag that other clients
  received unchanged.
- An unparseable directive in `RUST_LOG` no longer discards the whole
  variable. The daemon previously fell back to `info` without saying so when
  any directive failed to parse; it now keeps the valid directives and drops
  only the bad ones.
- A SIGHUP after any runtime mutation no longer logs false restart-required
  `ERROR` lines ("config_epoch or [global].ebgp_requires_policy differs from
  the live config", and "[global] changed" when the boolean was omitted) on
  every reload until restart. The canonical rewrite makes an omitted
  `config_epoch` or `ebgp_requires_policy` explicit without changing the
  effective posture: epoch 1 with the boolean omitted becomes explicit
  `false`, and epoch 2 with the boolean omitted becomes explicit `true`. The
  reload now keeps the running values silently in that case. A real epoch or
  enforcement-mode edit is still pinned and logged as restart-required.
- A config store that never acknowledges a staged runtime-config candidate
  no longer fail-stops the daemon. Before this fix, a hung or very slow
  config filesystem kept the owned mutation waiting until the 30-minute
  settlement budget expired, fenced it as `budget_expired` and exited 70,
  although nothing had been applied. Waits before the first runtime effect
  now end at a pre-effect deadline that reserves a tenth of the budget, up
  to 30 seconds, before the budget expires. The mutation fails as
  `UNAVAILABLE`, the late stage is discarded, and the daemon keeps running.
  This covers the stage acknowledgement in FIB-table, neighbor, peer-group
  and policy CRUD and config transactions, the FIB-table read in FIB-table
  CRUD and in config transactions, the config-transaction persistence-slot
  reservation, the peer-manager handoff in FIB-table, neighbor, peer-group
  and policy CRUD until the command is accepted, and the peer-group `Set`
  read.
- `rbgp top` now exits when its terminal hangs up, for example when an SSH
  session drops or a tmux server dies. Previously it kept running at a full
  core and ignored SIGTERM and SIGHUP until killed with SIGKILL. Keys are now
  read on a separate thread that watches the terminal for hangup, so the
  display loop and the termination signals no longer wait behind a terminal
  read. An `rbgp` command that fails after its terminal has hung up now exits
  with status 1 instead of panicking with status 101.

### Documentation

- The operations reference and deployment guide gave the per-peer `RUST_LOG`
  filter as `peer{peer_addr=10.0.0.1}=debug`. That form does not parse, so
  it never selected the peer's events; how the daemon now handles an
  unparseable directive is in the `RUST_LOG` entry under Fixed. Both now
  give the bracketed `[peer{peer_addr=10.0.0.1}]=debug`. The operations
  reference also says which events the span filter selects, and shows how to
  select a peer's out-of-span events from the JSON log by the `peer` field.
  CONTRIBUTING gains a logging-style section covering field names, `%` and
  `?`, error fields and levels.
- The `rbgp policy test` reference and `--help` text and the `TestPolicy`
  API reference now state that an import dry run evaluates the retained
  post-policy Adj-RIB-In: routes admitted by import policy when they were
  received or last re-evaluated. Under an active GR/LLGR window, or before a
  Route Refresh replay re-evaluates routes after an import-policy change, it
  can hold routes the installed chain would now reject. The dry run does not
  show routes a candidate would newly admit;
  `rbgp rib received PEER --rejected` lists recent rejections within the
  `[policy.reject_retention]` bound. See the
  [`.rpol` reference](docs/reference/rpol-language.md#live-rib-policy-dry-runs).
- The [quickstart](docs/tutorials/quickstart.md) now brings up a throwaway
  FRR test peer and shows the expected `rbgp summary` output. Its reload
  preview and explain commands run as written, the link-local neighbor is
  marked as a placeholder, `rbgp doctor` runs before `rbgp shutdown --yes`,
  and the kernel-dataplane drop-in moved out of the main install block.
- The operations reference's `grpc_authz` audit queries read `tier`,
  `result` and `principal` at the top level of each JSON log line, but the
  daemon nests event fields under `.fields`, so the operator-only, denial and
  per-principal queries matched nothing. They now read `.fields.*` and skip
  the plain-text startup banner that shares the unit's journal. The same page
  now describes current `RUST_LOG` handling (bad directives are dropped and
  reported, valid ones kept), the management-listener accept-backoff log lines,
  and the `rbgp top` terminal requirement.
- Reference corrections: the settlement-watchdog guide's ten-minute
  pre-ownership bound covers Confirm, Abort, Rollback and gNMI `Set` as well
  as Apply; the policy resolution order now covers RFC 8212 deny-all for eBGP;
  the reload matrix notes that an unedited canonical rewrite no longer pins the
  RFC 8212 posture; `ListBlackholeDiscards` lists the emitted `reason` values;
  `GetIpVrf` shows real not-ready lines; the Grafana guide says jemalloc is
  the default allocator; and a known-issues entry describing a FlowSpec AFI
  defect that does not exist was removed.
- The `bgp_rib_prefixes` help text and the
  [operations reference](docs/reference/operations.md) now name the
  `afi_safi` values the gauge actually carries: `all` is IPv4 and IPv6
  unicast combined, with each Add-Path path counted individually, and `evpn`
  and `flowspec` are those tables; there is no per-family series such as
  `ipv4_unicast`, so a selector for one matches nothing. The reference rows
  for `bgp_rib_loc_prefixes` and `bgp_rib_adj_out_prefixes` note that their
  `all` value is unicast too, and the example `BgpPeerAdjRibInEmpty` rule's
  comment no longer describes `all` as an aggregate across every family.

### Upgrade notes

- **Downgrade to 0.71.0 needs a config edit.** The daemon's canonical config
  writer always emits the new `[flowspec]` table (`validation = "off"` when
  unset), and 0.71.0 rejects that table as an unknown field. After this
  release persists the config once (any durable runtime change, such as
  gRPC neighbor CRUD, a config transaction, or a rollback), 0.71.0 refuses
  to start on it. Before rolling
  the binary back, delete the `[flowspec]` table from the persisted file or
  restore an older copy; restoring an older copy discards API-made changes
  since the upgrade. Config-history rows written by this release cannot be
  restored by 0.71.0 either. A persisted `[[ethernet_segments]]`
  `recovery_delay_secs` is also written back as `recovery_delay_seconds`,
  which 0.71.0 does not accept. The earlier spelling is still read as an
  alias, and the reference docs and validation errors now use the new name.
- `rbgp top` now requires a terminal on both stdin and stdout and checks this
  before connecting. With either redirected (`rbgp top < /dev/null`,
  `rbgp top > file`, `rbgp top | cat`) it exits 1 with `rbgp top needs an
  interactive terminal on stdin and stdout`, where it previously wrote escape
  codes into the file or drew through the pipe. An `rbgp` command that fails
  after its terminal hangs up exits 1 instead of panicking with status 101.
- `rbgp shutdown`, the global `rbgp policy chain set-import`, `set-export`,
  `clear-import` and `clear-export`, and an all-peers `rbgp gshut` prompt for
  confirmation when stdin and stdout are both terminals; an interactive shell
  script running them on a terminal now stops at the prompt unless it passes
  `--yes`. Non-interactive runs never prompt. Omitting both `--neighbor` and
  the new `--global`/`--all` scope flag still selects the daemon-wide scope
  but prints a deprecation warning on stderr; a future release makes that a
  usage error (exit 2), so scripts should pass `--global` or `--all` now. An
  empty or blank `--neighbor` on these commands is now a usage error (exit 2).
  See the [operations reference](docs/reference/operations.md).
- Peer-scoped views return `NOT_FOUND` for an address that names no known
  peer. `rbgp rib received|advertised`, `rbgp evpn received|advertised`,
  `rbgp flowspec received` and `rbgp bfd show` exit 1 with `Error: not found:
  neighbor <address> not found` in text, `-j`, `--count` and `--json-lines`
  output, where they previously printed an empty table or a zero count and
  exited 0. API clients that treated an empty listing as "no such peer"
  receive the status instead; the Birdwatcher adapter answers 404.
- An IPv6 next hop on IPv4-unicast NLRI from a peer that did not negotiate
  Extended Next Hop is now a malformed `MP_REACH_NLRI`: the session resets
  with UPDATE Message Error / Optional Attribute Error (RFC 7606 §7.11),
  counted in `bgp_update_malformed_total`, where the UPDATE was previously
  ignored with a log line. A peer that sends that form without the
  capability, such as GoBGP or ExaBGP over IPv6 transport to a neighbor
  configured for IPv4 unicast only, now has its session reset; see
  [the RFC notes](docs/reference/rfc-notes.md#rfc-8950--extended-next-hop).
- RT-Constrain now filters EVPN export. A reflector client that negotiates
  RT-Constrain and EVPN receives no EVPN routes until it advertises RT
  membership, and then only the tenants it asked for; the default
  (zero-length) membership restores the unfiltered feed. Before this release
  such a peer received every EVPN route the export policy permitted.
- Best-path selection can change in three places. A route received with the
  `LLGR_STALE` community now loses to any fresh or GR-stale alternative,
  whatever the LLGR state of its session, and explain reports the step as
  `llgr_stale_community` (see the [explain guide](docs/how-to/explain.md)).
  Between external peers, a received ORIGINATOR_ID no longer replaces the
  peer's BGP Identifier in the identifier tie-break and a received
  CLUSTER_LIST no longer lengthens the cluster-list tie-break, and such a
  peer's routes are no longer dropped as reflection loops when the attributes
  carry the local router ID or cluster ID. Each removal increments
  `bgp_path_attribute_discarded_total{type_code="9"}` or `{type_code="10"}`,
  so that counter is no longer limited to `discard_path_attributes`; pre-policy
  BMP still mirrors the UPDATE as received.
- Log events name a BGP peer's address in one field, `peer`. The previous
  `address`, `peer_addr`, `peer_ip` and `addr` event fields are renamed, so a
  log pipeline or alert that selects on them must select on `peer`; the
  session span field `peer_addr` is unchanged. The gRPC
  `grpc_tls_client_certificate` and `grpc_tls_client_certificate_expiry`
  events rename `peer_addr` to `client` (the client's `address:port`, omitted
  when unavailable), and the metrics endpoint's `metrics connection error`
  event renames `peer` to `client`. The `adding peer from config` and
  shutdown-time `rejecting inbound BGP connection` events log `peer` as the
  bare address, and the rejected unconfigured link-local inbound event logs
  the bare address with `port` and `scope_id` fields.
- The gRPC TCP, gRPC Unix-socket and metrics listeners back off on descriptor
  or memory exhaustion. The per-failure `metrics server accept error` record
  is replaced by `listener accept failing; backing off` at `ERROR`, naming the
  listener, logged on the first failure and then about once a minute while
  exhaustion persists; `listener accept recovered` at `INFO` marks the end. A
  listening socket that becomes unusable logs `listener socket unusable;
  stopping its accept loop` and stops; for gRPC, that shuts the daemon down
  through the existing listener-exit handling. Transient per-connection
  accept errors now log at `DEBUG`.
- Other log changes: collision log lines carry a `rule` field
  (`no_primary_connection`, `primary_established`, `primary_state_unknown` or
  `identifier_comparison`) and the primary's state; an RTR `retry_interval`
  above 7200 seconds logs `RTR configured timer outside the §6 range,
  bounded` with the configured and applied values; each unparseable
  `RUST_LOG` directive is reported as one `warning:` line on stderr at startup
  and on SIGHUP (the reload also logs a `warn` event), and a `RUST_LOG` that
  is empty, comma-only or whitespace-only is now treated as unset (`info`)
  instead of disabling all logging. The confirm-window automatic rollback
  logs `confirmed config transaction auto-revert is overdue: waiting for the
  runtime-config coordinator` ten minutes past the deadline, repeated every
  ten minutes, and `rbgp config status` / `GetConfigTransactionStatus`
  `human_text` says the same until the rollback runs or the transaction is
  confirmed, aborted or re-armed.
- Recovery fences and exit 70. A live policy-impact config transaction whose
  re-apply reply is lost, or whose post-commit re-plan fails, no longer
  returns `UNAVAILABLE`: it records `fence_reason="acknowledgement_lost"` or
  `"known_divergence"`, blocks config mutations, exits 70 for supervised
  recovery, and a confirmed apply boot-reverts from its retained authority on
  restart (`known_divergence` also turns readiness red). A further SIGINT or
  SIGTERM during coordinated shutdown fences an owned runtime-config
  settlement with the new `fence_reason="operator_forced"`, logs the signal
  line at `ERROR`, and ends in exit 70, which `Restart=on-failure` restarts; a
  unit stopped with `systemctl stop` is not restarted. Conversely, a stalled
  config store now yields an `UNAVAILABLE` error ("config persistence did not
  stage the candidate in time", nothing applied) instead of exit 70; waits
  after the first runtime effect keep the fail-stop contract. See
  [settlement-watchdog.md](docs/how-to/settlement-watchdog.md#the-fence-reasons)
  and [ADR-0127](docs/adr/0127-config-transaction-settlement-watchdog.md).
- Shutdown: `SIGTERM`/`SIGINT` now always reach teardown unless an owned
  runtime-config mutation is still settling. An unowned coordinator permit or
  SIGHUP join is bounded at five seconds, after which the daemon logs what it
  stopped waiting for, skips the optional warm checkpoint and continues; the
  exit status is unchanged. A second `SIGTERM` or `SIGINT` with no owned
  mutation means "stop waiting": it skips the waits that have no deadline
  (the unowned permit, the EVPN IMET sweep, the peer-manager drain, the BMP
  shutdown enqueue, and the RIB event stage) while bounded kernel, BFD, and
  event-history cleanup still runs. A runtime-config mutation or SIGHUP reload that obtains the
  coordinator after shutdown has begun is refused with `UNAVAILABLE`
  (`runtime config coordinator is closed`) before it changes anything.
  `TimeoutStopSec=32min` in the shipped unit is unchanged.
- Config transaction abort and the confirm-timeout auto-revert restore the
  recorded pre-commit snapshot without a token check, so a session flap no
  longer fails them; a caller's own Plan→Apply token still goes stale on a
  session change and must be re-planned. Config transaction confirm, abort
  and rollback fail after ten minutes waiting for the coordinator with
  `DEADLINE_EXCEEDED`, and gNMI `Set` with `UNAVAILABLE`, without any effect.
- `rbgp fib-table list` no longer takes the runtime-config coordinator or
  queries the FIB reconciler. It no longer blocks concurrent config
  transactions or SIGHUP reloads, never shows an uncommitted candidate table,
  and returns the committed tables immediately against a wedged reconciler
  instead of waiting up to ten minutes. `runtime_available = true` now means
  the reconciler was started and its command channel is open, not that it is
  responsive; use the mutation response and `ListFibRoutes` for the apply
  outcome.
- `rbgp doctor --pre-upgrade` quotes the daemon's status text in the
  `upgrade.transaction` detail for a pending transaction ("Confirmed config
  transaction is awaiting confirmation.") and the following instruction now
  starts "Confirm it", in human and `--json` output; the check's status and
  exit code are unchanged. A shutdown after a component failure writes one
  crash report to `<runtime_state_dir>/crash/` and `rbgp doctor` bundles, not
  an extra "`JoinError` reason is not a panic" report.
- `SubscribeFromEvent` can now deliver the cursor-gap
  `BGP_EVENT_TYPE_STREAM_LAGGED` event mid-replay, not only as the first
  response, with reason `retention evicted events during replay`; its
  `missed_count` covers exactly the evicted ids of the global committed
  stream. `bgp_event_outbox_cursor_gap_total` counts each such event. A
  cursor whose whole replay range was already evicted, leaving the store
  empty, now gets the leading gap event too, and no gap count includes ids
  above the replay watermark, which still arrive from the live stream.
- Metrics and alerts: the example `BgpPeerAdjRibInEmpty` alert no longer
  carries an `afi_safi="all"` label, so routes or silences that match on it
  need updating. `bgp_as_path_loop_detected_total` now advances for
  loop-rejected EVPN and FlowSpec announcements and is described as announced
  NLRI of every address family. New series: `bgp_rpki_cache_connected{cache}`
  with the shipped `RpkiCacheDisconnected` alert and the `rbgp doctor` check
  `rpki.cache.<addr>.session`; `fence_reason="operator_forced"` on the
  settlement metrics; `work_unit="flowspec_validation"` on the RIB actor-work
  histogram; and the `selection_release` seam of
  `bgp_rib_readiness_query_wait_seconds`, which now records selection-deferral
  release waits that were previously counted under the export-policy
  transition seam. The opt-in `rbgp-json` envelope advances to version 1.1.
- `rustbgpd.schema.json` gains `"rs"` and `"rs-client"` in the BGP role enum
  and carries the validator's `minimum`/`maximum` bounds for
  `duplicate_mac_detection` and `recovery_delay_seconds`; accepted configs are
  unchanged.
- `rs-config-render` output changes on the next render, and candidate hashes
  change with it. In IXP Manager mode, accepted routes carry IXP Manager's
  informational large communities, so looking-glass badges such as RPKI VALID
  and IRRDB VALID appear after cutover; rejected routes still carry only the
  adapter's `RS:1101:*` reason (see the
  [IXP Manager cookbook](docs/cookbook/ixp-manager-route-server.md#the-boundary)).
  In both modes the rendered hygiene policy and the route-server example stop
  tagging RFC 8097 `OV_*` validation-state communities, so a member policy
  that matched them loses that signal; configs derived from the example can
  drop the `tag-ov-valid`, `tag-ov-not-found` and `tag-ov-invalid` terms and
  their tests. In arouteserver mode, `reject_invalid: false` sites gain an
  export policy that stops announcing ordinary RPKI-invalid routes to
  members; `rs-hygiene.rpol` gains `scrub-rpki-ov-*`, `scrub-reject-cause-map`,
  `scrub-custom-communities` and per-tag `scrub-*-tag` terms; an `ext` form
  or malformed value of those communities or of the ARIN or registro.br tag,
  and a client's non-empty `attach_custom_communities`, are refused with
  exit 2; and a configured `rejected_route_announced_by` is refused under
  every `reject_policy`. `rs-config-render recover rollback --apply` now exits
  2 (`current restored, nothing changed`) when the daemon rejected the
  rollback's reload without runtime effect, or 5 with `restoring current
  could not be re-proven` (see the
  [manual-recovery runbook](docs/cookbook/activation-manual-recovery.md#2-keep-the-candidate-or-roll-back)).

## [0.71.0] — 2026-09-20

### Added

- Per-member BFD attachments now apply on SIGHUP: add or remove a neighbor,
  enable or disable BFD, or inherit it from a peer group without restarting
  the daemon. Non-strict attachment changes preserve BGP sessions; strict
  coupling continues to withhold BGP until BFD permits it. The first BFD
  session can be enabled after startup. Profile definitions remain
  restart-required, and BFD changes remain unsupported in config transactions.
  Apply attachment edits separately from TCP-AO rotation or edits to existing
  listener MD5/GTSM settings; mixed candidates are rejected before any effect.
  Peer-group RPC edits preserve file-defined BFD settings and reject effective
  BFD membership changes with instructions to use SIGHUP.
- `rbgp -j --json-version 1` emits a versioned `rbgp-json` document for
  supported inspection and management commands, preserving the existing result
  under `data`. Ordinary `-j` output and existing streaming formats are unchanged.

### Changed

- This release publishes documentation-only patch releases of two
  independently versioned crates: `rustbgpd-wire` 0.21.1 → 0.21.2, whose
  RFC 9003 shutdown-communication encoder now documents the deliberate
  128-byte sender cap alongside the 255-byte receive limit, and
  `rustbgpd-fsm` 0.8.1 → 0.8.2, whose `PeerConfig` timer fields now document
  that the FSM does not validate local timer settings and that the embedding
  application must enforce the RFC 4271 and RFC 9687 ranges. No public item
  was added, removed, or changed in either crate, and no encode, decode, or
  state-machine behavior changed, so each stays on its current compatibility
  line. `rustbgpd-fsm` 0.8.2 requires wire 0.21.2 or later on the 0.21 line.
  `rustbgpd-rpki` 0.3.1 is unchanged this cycle and is not republished.

### Fixed

- Service live RIB readiness during initial table export, including negotiated
  Add-Path limit replay. Bounded checkpoints and an executor handoff allow
  health replies to complete while the synchronous export still owns the RIB;
  ordinary reads and mutations remain queued, and health deadlines are unchanged.

- Skip closed session receivers in VPN, labeled-unicast, RTC, EVPN, BGP-LS,
  and FlowSpec distribution as well as unicast. Outbound prefix-limit recovery
  also discards closed receivers, including entries parked behind selection or
  ORF gates, so they cannot keep retrying before session teardown. Live peers
  retain their withdrawals, backpressure retries, and prefix-limit state.

- All-hot peer-group changes on SIGHUP now update already accepted dynamic
  sessions' inherited runtime knobs, including inbound prefix limits and GR
  retention caps. These updates retain the session identity and participate in
  generation compensation. Mixed session-shaping group edits still defer those
  dynamic settings until reconnect.
- Skip outbound update preparation for closed session receivers awaiting RIB
  teardown, avoiding repeated shutdown warnings and failed-send accounting.
  Healthy peers still receive withdrawals, and full live channels retain their
  backpressure warnings and resync retries.

- Unrelated SIGHUP changes and policy-only transactions no longer fail merely
  because an accepted IPv6 link-local peer's interface is temporarily missing.
  Hot updates retain its accepted scope, and configuration impact and checkpoint
  metadata projections no longer need a fresh socket scope. New and replacement
  sessions still require a resolvable interface before any reload effects.
- Unicast UPDATE replacement and withdrawal no longer sweep a large global
  attribute-intern table on every message. Collection runs after at most 4,096
  displaced routes (plus the triggering chunk) or a one-second actor deadline;
  a final source withdrawal still collects immediately. Small tables and
  explicit teardown paths retain immediate collection. The existing
  `bgp_rib_actor_work_duration_seconds` histogram adds `work_unit="attribute_gc"`
  for deadline-triggered sweeps outside ingest chunks.

### Upgrade notes

- A BFD attachment that SIGHUP previously ignored now takes effect. Review
  pending neighbor and peer-group BFD edits before reloading, because a
  reload that was previously a no-op for BFD now establishes or tears down
  BFD sessions. New profile definitions still require a restart before
  members can use them, and BFD changes remain unsupported in config
  transactions.
- In `--diff --json`, `restart_required.bfd_changed` now describes profile
  definitions only; an attachment change appears in the neighbor and
  peer-group diff instead. A consumer that gates a restart on that field sees
  a BFD attachment edit as an ordinary reload from this release on.
- An all-hot peer-group change applied by SIGHUP now updates the inherited
  runtime knobs of already accepted dynamic sessions, including inbound
  prefix limits and graceful-restart retention caps. A lowered inbound prefix
  limit therefore applies to a live dynamic session at reload rather than at
  its next reconnect. Mixed session-shaping group edits still defer those
  dynamic settings until reconnect.
- Unicast attribute-intern collection is now deferred until at most 4,096
  displaced routes, plus the triggering chunk, or a one-second actor
  deadline, so the interned attribute table can read larger immediately after
  a large replacement than it did before. A final source withdrawal, explicit
  teardown, and small tables still collect immediately.
  `bgp_rib_actor_work_duration_seconds` gains the `work_unit="attribute_gc"`
  label series for deadline-triggered sweeps outside ingest chunks; a
  dashboard that enumerates `work_unit` values sees one more.
- Upgrading directly from 0.70.0 also picks up the `bgp_event_outbox_storage_failed`
  gauge added in 0.70.2. It reads `1` once the event-history storage thread has
  stopped while the daemon runs, which is when the outbox refuses producer
  events and durable cursor subscriptions and `bgp_event_outbox_degraded` is
  also `1`. It distinguishes that runtime failure from shutdown-time drops and
  does not auto-clear; restart the daemon to recover.

## [0.70.2] — 2026-09-18

### Added

- `rs-config-render` in IXP Manager mode now renders members with multiple
  router connections on the peering LAN, emitting one `[[neighbors]]` block
  per VLAN interface keyed by `vlan_interface_id`. The renderer permits
  repeated customer IDs and ASNs across distinct interfaces and addresses,
  and requires `peering_ips` to be exactly the member's own interface
  addresses. A member whose interfaces disagree on IRR filtering or
  more-specifics is refused. Sessions operate under
  `next_hop_ownership = "strict_peer"`; routes announcing a sibling router's
  address as next hop are rejected with the `next_hop_ownership` reason,
  which the Birdwatcher adapter reports as IXP Manager reject reason 8
  ("NEXT HOP NOT PEER IP").
- `rs-config-render` in IXP Manager mode now renders members with IRRDB
  filtering disabled (`irr_filter: false` / `irrdbfilter` off): policies
  enforce hygiene and first-AS checks, plus RPKI-invalid rejection when the
  router has RPKI enabled, while omitting IRR prefix and origin dataset
  terms. On a router with RPKI off, such a member is filtered only by
  hygiene and the first-AS check. Render receipts record
  IRRDB-disabled members in `irrdb_disabled_clients` and `warnings`, and the
  render command prints each warning on stderr.
- The IXP Manager export skin emits a customer's UI-filter rows once per
  router even when the member has several interfaces on the VLAN.
- `just gate-ci` runs `just gate` plus the other `ci.yml` checks that need no
  privileges: `just test-feature-gated`, the new `just gate-ci-steps`, which
  runs the named script steps of the core and scale/receipt jobs straight
  from the workflow, and the new `just gate-msrv`, which checks the workspace
  on the `rust-version` toolchain. `CONTRIBUTING.md` lists the checks that
  remain CI-only.
- `just gate-release` runs locally the checks that otherwise first fail on a
  release commit in hosted CI: the metric release-note contract, the
  published-crate README freshness check, and the changelog heading of every
  crate whose manifest is ahead of the published record. On a release commit
  it also requires dated crate changelog headings, released crate README
  wording, and the root changelog section the release workflow extracts;
  `--heavy` adds `cargo audit`, the release build, and the publish dry-run.
  The `semver-checks` workflow now also runs on every `v*` tag push, and the
  CI and Interop workflows accept a manual dispatch.

### Changed

- The RTR client now caps a configured `expire_interval` above the RFC 8210 §6
  maximum of 172800 s (two days) at that maximum, with a warning. Such a value
  only mattered when the cache omitted its own expire. A non-zero value below
  the §6 minimum of 600 s is kept unchanged, because expiring early is safe.
  For `rustbgpd-rpki` library callers, `RtrClient::new` also raises a zero
  `expire_interval` to 600 s and bounds a `Some` `max_expire_interval` the
  same way; daemon configuration validation already rejects a zero
  `expire_interval` and a `max_expire_interval` above two days.
- This release publishes patch releases of the independently versioned
  crates: `rustbgpd-wire` 0.21.1 (a `FlowSpecAction::TrafficAction`
  documentation correction), `rustbgpd-fsm` 0.8.1 (ORF receive families
  limited to the negotiated MultiProtocol families), and `rustbgpd-rpki`
  0.3.1 (RTR client refresh, retry, and expire interval bounds). No public
  item was added, removed, or changed, so each stays on its current
  compatibility line; FSM 0.8.1 and RPKI 0.3.1 require wire 0.21.1 or later
  on the 0.21 line.

### Fixed

- SRv6 service eligibility now treats the compressed End.DT2M flavors,
  End.DT2M with NEXT-CSID (behavior 68) and End.DT2M with REPLACE-CSID
  (behavior 124), as argument-capable, as RFC 9819 section 3 specifies.
  Previously only End.DT2M (24) was accepted with a nonzero Argument Length,
  so EVPN BUM routes over uSID/CSID SRv6 that carried an ESI-filtering
  argument were reported as `srv6_sid_invalid`, excluded from selection, and
  withdrawn from peers. As for End.DT2M, a behavior 68 or 124 SID advertised
  without a SID Structure is now ineligible (RFC 9819 section 2); such routes
  were previously selected.
- The Linux EVPN dataplane now retries a failed delete of an L3 (all-active
  Type 5) FDB nexthop or nexthop group on later reconcile passes, as it
  already did for L2 FDB nexthop groups. Previously the orphaned kernel object
  stayed until the periodic drift sweep removed it. Retry bookkeeping is also
  cleared whenever the kernel confirms a delete. Previously, if the drift
  sweep removed a nexthop whose failed delete was queued for retry, the queued
  retry could later delete a new L2 FDB nexthop that had reused the same ID.
  `pending_delete_count` in `ListEvpnNexthops` still counts only L2 FDB
  nexthop IDs.
- A peer that advertises the Outbound Route Filtering Send role for an
  address family outside the session's negotiated MultiProtocol families no
  longer counts as ORF-negotiated for that family. A peer whose only ORF Send
  entries were for such families was kept out of update-group sharing for the
  whole session, and `rbgp rib --prefix P advertised PEER --explain` reported
  an `orf_pending` stop for such a family, which no ROUTE-REFRESH could lift,
  instead of the family not being negotiated. Route advertisement was
  unaffected.
- SIGHUP now applies a route-server member join or leave with its datasets
  when the member carries `md5_password` or `ttl_security` (GTSM). The change
  applies as one compensated runtime generation, not as a rejected compound
  candidate, so `rs-config-render activate` settles these candidates for MD5
  members and GTSM fleets without a restart, and unchanged members keep their
  sessions. The daemon installs the joining member's listener MD5 key or GTSM
  selector before it adds the session, and withdraws a leaving member's entry
  only after the session is removed. If the generation fails later, the prior
  member set, dataset bindings, and listener MD5 keys and GTSM selectors are
  restored. A static neighbor added or removed with its own authentication
  but without dataset changes also takes the generation route now, instead
  of the sequential route. Changing the password or GTSM setting of a
  neighbor that stays configured is still sequential on its own and rejects
  when combined with dataset changes. The runtime refusal for adding an
  authenticated neighbor through a config transaction now says that SIGHUP
  applies the join, datasets included, as one generation.
- `rs-config-render activate` and `ixp-manager-lifecycle run` now roll back
  when the daemon rejects the reload without runtime effect, instead of
  returning exit 5 for manual recovery. Examples are a generation combined with
  an honor-knob edit, or a dataset change combined with an in-place MD5 or GTSM
  edit. The helper reads `rbgp metrics` before the activation command, then
  re-points `current` at the previous generation. It exits 7 (`rolled_back`,
  release callback delivered) only when a second read shows the same daemon
  process recorded exactly one SIGHUP outcome, `rejected_no_effect`, no
  runtime-config settlement is in progress, and the daemon still runs the
  previous generation. A settle timeout without that outcome, a dropped or
  additional reload, a daemon restart, a partial apply, or an unreachable
  daemon still returns exit 5.
- `rs-config-render` no longer rejects an RPKI-valid route that lacks an IRR
  route object when the incumbent accepts it. In IXP Manager mode with RPKI
  on, the client's `reject-irrdb-prefix-filtered` term now rejects only a
  route outside the member's prefix set that is not RPKI-valid, after the
  origin-AS check, as IXP Manager v7.4's BIRD templates do. In arouteserver
  mode, `irrdb.use_rpki_roas_as_route_objects` was ignored; it now renders an
  accept term for an RPKI-valid route whose origin is in the client's AS-SET,
  tags it with `prefix_validated_via_rpki_roas` when configured with
  `tag_as_set`, and scrubs that tag on entry. RPKI-invalid routes are still
  rejected by shared hygiene. Before the RTR cache's first End of Data, every
  route reads `not-found`, so these routes are rejected until the cache syncs
  wherever IRR prefix enforcement is on. In an arouteserver context with
  `irrdb.enforce_prefix_in_as_set` off there is no prefix term to fail, so an
  authorized origin is accepted regardless of RPKI state, and the generated
  in-language self-check for that case expects `accept`.
- `rbgp config plan`, `config apply`, and `config rollback` now exit 3 when the
  daemon rejects the transaction. A rejected plan previously exited 2, the
  same code as a committable plan, and a rejected apply or rollback exited 0,
  the same code as a commit. The full receipt, including `--json` output, is
  still printed before the non-zero exit. A receipt with an unrecognized
  status now exits 1 instead of passing as a commit or as changes present.
- VPNv4/VPNv6 and labeled-unicast best-path selection now breaks a tie
  between routes from the same peer on the lower Add-Path path identifier, as
  IPv4/IPv6 unicast selection already did. Two Add-Path routes from one peer
  with identical attributes previously tied through every step, so the
  selected route, the Add-Path send ranking, and the Optimal Route Reflection
  per-vantage choice followed arrival order: withdrawing and re-advertising
  the selected path could move selection to the other one. FlowSpec selection
  gains the same final step; FlowSpec does not negotiate Add-Path, so its
  selection does not change.
- Durable event history now stops cleanly when its storage thread exits or
  panics while the daemon runs. Previously the outbox kept accepting events
  and dropped every batch, while new `SubscribeFromEvent` streams were
  admitted and never received an event. The outbox now closes producer
  admission, ends open `SubscribeFromEvent` and gNMI `Subscribe ON_CHANGE`
  streams with `DATA_LOSS`, and refuses new `SubscribeFromEvent` requests with
  `UNAVAILABLE`. It logs `event-history storage stopped` and sets the new
  `bgp_event_outbox_storage_failed` gauge and `bgp_event_outbox_degraded` to
  `1`. The example Prometheus rules add a critical
  `BgpEventOutboxStorageFailed` alert. A restart is required to recover. A
  SQLite commit failure is still a per-batch loss and does not stop the
  outbox.
- Event history no longer quarantines its database after a single failed
  open. It retries once after 200 ms and quarantines only if the retry also
  fails, so a brief lock or I/O error no longer discards the stored history.
  A quarantine no longer overwrites an earlier one: an existing
  `events.db.stale` set moves to `events.db.stale.1` (or the next unused
  number) first. The configuration reference now documents how to restore a
  quarantined store by hand.
- Best-path selection now gives a locally originated route a fixed place at
  the BGP Identifier step (RFC 4271 §9.1.2.2 step (f)): it ranks ahead of
  every session-learned route, and two locally originated routes tie there.
  The step previously had no value for such a route and passed the pair on
  to the CLUSTER_LIST and peer-address steps, which made the comparison
  intransitive for a locally originated route that carried a CLUSTER_LIST
  or a peer address other than `0.0.0.0`. With such a route among iBGP
  candidates tied down to this step, the selected best path depended on the
  order the candidates were examined in, and sorting a larger candidate set
  could panic. The daemon builds every locally originated route with the
  `0.0.0.0` local peer and no CLUSTER_LIST, and that shape already won the
  later steps against every session-learned route, so the selected route
  does not change for them. The unicast, ORR, VPN, labeled-unicast,
  FlowSpec, BGP-LS, RT-Constrain, and EVPN chains share the change.
- `rbgp config import` now prefixes its stderr errors with `Error:`, like
  every other `rbgp` command, instead of `error:`. Scripts that match the
  lowercase prefix on import failures need updating. Exit codes are
  unchanged.
- The event-history outbox now releases its `event_id` allocator explicitly
  when a batch insert fails after ids were assigned, so the rolled-back batch
  is counted as a per-batch loss and the next batch commits. Previously, in
  debug builds, the allocator's leak check panicked the storage thread on that
  rollback, which closed the outbox until restart. Release builds were
  unaffected.
- The `[[fib_tables]]` reconciler now wakes for install-candidate changes
  that keep the winning best path. An equal-cost member added, withdrawn,
  lost to a session drop, or re-advertised with a new next hop under
  `maximum_paths > 1` reaches the kernel on the event path (about 200 ms
  debounce) instead of waiting for the 30 s periodic pass. The RIB
  publishes a payload-free candidate-change signal, bumped once per unicast
  distribution batch, beside the existing route events; the reconciler
  treats both as the same wake and the periodic pass remains the backstop.
  Route events themselves are unchanged: they still report best-path
  changes only. The interop ECMP lanes wait 30 s for a kernel row again.
- The event-history outbox no longer quarantines an `events.db` whose
  `schema_version` is newer than the daemon supports. The open now fails with
  a message naming both versions and the two remedies (upgrade the daemon, or
  move the store aside by hand); with `[event_history].required = true` the
  daemon exits 1, otherwise it continues in live-only mode. Previously the
  recovery ladder treated the newer store like corruption, moved it to
  `events.db.stale`, and started an empty one. No released daemon has bumped
  the schema version yet, so this only affects a future downgrade.
- A peer that has been sent a ROUTE-REFRESH response no longer keeps its
  update group out of the clean export-policy transition. Previously an
  export-policy reload for a group containing such a peer took the slower
  fallback path until the peer's next outbound resync. Advertised routes were
  unaffected.

### Upgrade notes

- A daemon downgraded onto an `events.db` written by a newer daemon now stops
  (`required = true`) or runs live-only (`required = false`) with the store
  untouched, instead of moving the store aside and starting an empty one.
  Upgrade the daemon again, or move `events.db` and its `-wal` / `-shm` files
  aside before starting the older daemon.

- `rs-config-render` render receipts gain two keys, `irrdb_disabled_clients`
  and `warnings`. Activation, `status`, and `recover rollback` accept both
  the previous six-key shape and the new one, so generations rendered before
  this release remain valid current generations and rollback targets. Zero
  `counts.prefixes` or `counts.origins` are accepted only when every client
  is listed in `irrdb_disabled_clients`.
- `rbgp config diff` and `rustbgpd --diff` report
  `SIGHUP reload route: generation` for a member join or leave that carries
  `md5_password` or `ttl_security`, where they previously reported
  `rejected` (with datasets) or `sequential` (without). Such a reload now
  needs no restart. A generation that applies but cannot withdraw a departed
  member's listener entry returns a known-partial receipt with bucket
  `listener_auth.withdraw`. The entries it leaves cover only addresses that
  are no longer configured.
- A candidate that the daemon rejects without runtime effect now makes
  `rs-config-render activate` and `ixp-manager-lifecycle run` exit 7 instead
  of 5, with `current` back on the previous generation, the activation receipt
  `rolled_back`, and no host fence. Wrappers that branch on the exit code need
  no change: 7 already means the candidate was not applied and a retry is safe.
  The exit-7 stderr text is now `candidate not applied; prior generation
  restored` (`...; lock released` for the lifecycle). The helper also makes one
  `rbgp metrics` call per activation, which needs the same gRPC read access as
  `rbgp health`. If `current` was restored but the rejection could not be
  re-proven, exit 5 now leaves `current` on the previous generation.
- `rs-config-render` output changes for IXP Manager sites with RPKI enabled:
  each `policy/client-<id>.rpol` prefix term gains `&& route.rpki != valid`
  and three in-language tests, so candidate hashes change once and members'
  RPKI-valid routes without IRR route objects are accepted after activation.
  As in IXP Manager, no option restores the stricter prefix-set-only term.
- arouteserver contexts with `irrdb.use_rpki_roas_as_route_objects.enabled`
  now render the ROA accept term, emit `[rpki]`, and require `--rtr-cache`
  even with origin validation disabled; the flag also requires
  `irrdb.enforce_origin_in_as_set`. Enabled
  `irrdb.use_arin_bulk_whois_data` or `irrdb.use_registrobr_bulk_whois_data`
  now refuses the render (exit 2) instead of being ignored. An unknown key in
  the general `irrdb` section or under its `use_*` options fails the render
  with exit 1.
- Scripts that gate on `rbgp config plan`, `config apply`, or
  `config rollback` now see exit 3 for a rejected transaction. `plan` keeps 0
  for noop and 2 for committable. `apply` and `rollback` keep 0 for a commit
  and also exit 0 for a noop; the receipt's `status` field tells them apart.
  A wrapper that applies after `plan` exits 2 no longer reaches an apply the
  daemon would refuse. A wrapper that treats every `plan` exit other than 1
  as "changes present" must handle 3 as a rejection.
- After an event-history storage failure, event producers see a closed
  outbox. The accepted events that could not be written count as
  `bgp_event_outbox_dropped_total{reason="db_error"}`, and events refused after
  the failure count as `reason="closed"`, the label that previously meant only
  shutdown. Use `bgp_event_outbox_storage_failed` to tell the two cases apart.
  New gNMI `Subscribe ON_CHANGE` streams end with `DATA_LOSS` until the daemon
  restarts.
- Earlier event-history quarantines are now kept as `events.db.stale.<n>`
  files, which are full copies of the store and are never deleted
  automatically. Remove them when they are no longer needed. A failed
  event-history open now delays startup by 200 ms before quarantine.
- When a locally originated best route ties a session-learned route down to
  the BGP Identifier step, explain output now reports `lower_bgp_identifier`
  with detail `bgp_identifier local < <identifier>` (EVPN:
  `effective BGP identifier local versus <identifier>`) instead of
  `shorter_cluster_list` or `lower_peer_address`. When that session-learned
  route is the runner-up, BMP path marking for a unicast best route carries
  the "router ID" reason code instead of the peer-address code or no reason
  code. The selected route is unchanged.

## [0.70.1] — 2026-09-15

### Security

- **`rustls` 0.23.43 → 0.23.45 clears RUSTSEC-2026-0285** (TLS 1.3 handshake
  messages accepted across encryption level boundaries). The crate is
  transitive via `tokio-rustls`/`tonic` and `ureq`, which makes the TLS gRPC
  listener and rustls-based clients the exposed surfaces. Lockfile-only: no
  configuration change is needed.

### Added

- `rs-config-render`'s IXP Manager router document accepts an optional
  `listen_port`, which defaults to 179 and refuses `0`.

### Changed

- `[global].dynamic_neighbor_limit` is now reload-applied instead of
  restart-required. Changing the limit in the configuration and reloading
  updates the dynamic peer admission ceiling immediately without dropping
  existing sessions or requiring a daemon restart. If the limit is lowered
  below the current connected dynamic peer count, active sessions are
  retained and new connections are refused until natural session departures
  bring the count below the new ceiling. Capacity and headroom metrics
  (`bgp_dynamic_neighbor_slots_limit`, `bgp_dynamic_neighbor_slots_headroom`)
  update on reload.

- **Operator-visible:** `rbgp config diff` and `rustbgpd --diff` now print
  `datasets: contents not compared (N declared); a reload re-reads them`
  whenever the candidate declares `[policy.datasets]`, and no longer print
  `No changes.` for such a candidate, because previews compare configuration
  and bindings but never dataset file contents. The JSON output adds
  `declared_datasets_count` under both `summary` and `reload_applied`. Exit
  codes are unchanged: an IRR-only refresh that changes dataset files while
  the TOML stays identical still exits 0, so reload on every rendered refresh
  rather than gating the reload on the diff's exit code.

### Fixed

- `rbgp config diff`, `plan`, and `apply` now resolve relative `rpol_files`,
  `rpol_roots`, and `[policy.datasets.*].path` references against the candidate
  file's parent directory before sending the candidate TOML to the daemon. The
  daemon evaluates gRPC configuration candidates without an inherited working
  directory, so relative policy and dataset paths previously failed with
  missing-file errors when comparing or planning candidates outside the daemon's
  working directory.

- A daemon started with a relative config path (for example
  `cd /etc/rustbgpd && rustbgpd config.toml`) now records absolute
  `rpol_files`, `rpol_roots`, and `[policy.datasets.*].path` values, as an
  absolute launch already did. `rbgp config diff` no longer reports false
  policy path changes against such a daemon, and `rbgp config plan` and
  `apply` no longer reject every candidate that declares `rpol_files` or
  datasets. `rbgp config effective` and configs persisted by such a daemon
  now show absolute paths. `rustbgpd --diff` resolves both files the same
  way, so the same file spelled relatively and absolutely compares equal.

- SIGHUP now applies `[policy.datasets]` binding changes through the same
  compensated runtime generation as dataset contents instead of rejecting
  them. Adding, removing, or re-mapping a dataset, together with the matching
  `[[neighbors]]` change, applies without a daemon restart, so a route-server
  member join or leave with its own datasets no longer flaps every other
  member. A late failure restores the prior binding set, dataset contents,
  policy chains, and sessions and rejects cleanly; a newly declared dataset
  that fails to load rejects the candidate before any effect. Binding changes
  combined with TCP-AO rotation, listener MD5/GTSM changes,
  `[[dynamic_neighbors]]`, EVPN runtime tables, `[[fib_tables]]`, or the honor
  knobs still reject before any effect.
- `rs-config-render activate` now rewrites `[policy.datasets.*].path` into the
  activation `current/` tree for its `rbgp config diff` comparison, the same
  way it already rewrites `rpol_files` and `rpol_roots`. The daemon resolves a
  gRPC candidate without a base directory, so a candidate with relative
  dataset paths previously failed the settle check with a missing-file error
  and `activate` exited 5 against a healthy daemon. Every rendered IXP
  candidate declares per-client datasets, so member joins and leaves through
  `activate` now settle and exit 0.
- `SetGlobalImportChain`, `SetGlobalExportChain`, `ClearGlobalImportChain`, and
  `ClearGlobalExportChain` no longer fail with `policy_state_non_established`
  while a configured neighbor is positively Idle, Connect, or Active. That
  session holds the new chain and installs it, with its RIB outbound
  registration, at `PeerUp`. Ambiguous observations (the session is gone or
  its state query times out) still fail closed with `INTERNAL` and full
  compensation. Routes retained under an active GR/LLGR window stay evaluated
  under the prior chain until re-sync.

### Upgrade notes

- Route-server member joins and leaves that add, remove, or re-map
  `[policy.datasets]` bindings now apply through SIGHUP without a restart and
  without flapping other members, and `rs-config-render activate` settles such
  candidates and exits 0. A join or leave of a member that carries
  `md5_password` or `ttl_security` (GTSM), which covers every join and leave
  in a fleet whose members use GTSM, also changes the listener's MD5/GTSM keys
  and is still rejected before any effect. For those fleets
  `rs-config-render activate` does not settle, and a restart is still required
  to apply the change. Binding changes combined with the listed
  authentication, dynamic-neighbor, EVPN, FIB, or honor-knob changes still
  reject before any effect.
- `rbgp config diff` and `rustbgpd --diff` print a
  `datasets: contents not compared` notice, and no longer print `No changes.`,
  for a candidate that declares `[policy.datasets]`. JSON output adds
  `declared_datasets_count` under `summary` and `reload_applied`. Exit codes
  are unchanged, so an IRR-only refresh still exits 0: when datasets are
  declared, do not gate the reload on the diff's exit code.
- `[global].dynamic_neighbor_limit` is now reload-applied. Lowering it below
  current occupancy keeps existing dynamic sessions and refuses new
  connections until the count falls under the new limit.
- `rbgp config diff`, `plan`, and `apply` send relative `rpol_files`,
  `rpol_roots`, and dataset paths as absolute paths resolved from the
  candidate file's directory. The daemon opens those paths itself, so run
  these commands on the daemon's host with candidate files the daemon can
  read. A daemon started with a relative config path now records absolute
  policy and dataset paths, so `rbgp config effective` and configs it
  persists show absolute paths, matching an absolute launch.
- Global import and export chain set and clear calls no longer require every
  configured session to be Established: a positively down session adopts the
  new chain when it comes up. An ambiguous session state still fails with
  `INTERNAL`.

## [0.70.0] — 2026-09-13

### Added

- Added a verified release installer that resolves one release tag, matches a
  per-architecture checksum manifest, and supports explicit tags,
  download-only, and tarball-prefix modes without starting a service.

- The RIB logs one `post-commit first general query timing` record per
  committed export-policy transition that an operator read follows within
  ten seconds: the terminal commit poll's duration, the general queries and
  primary updates queued at commit, the wall-clock wait from the end of that
  poll to the first general or summary query dispatched, elapsed wall time in
  completed route-chunk, primary-update, and dirty-resync work units, and the
  unattributed remainder (including other actor work, idle time, and
  scheduling delays). A synchronous owner still running when a summary
  dispatches from the frozen view or during retirement remains unattributed.
  This describes the RIB side before query execution,
  not end-to-end operator latency. The historical event name is retained;
  `query_lane` identifies the dispatch lane and `queued_summary_queries` adds
  its queue depth at commit.

- Added `bgp_rib_actor_work_duration_seconds{work_unit}` and
  `bgp_rib_readiness_query_wait_seconds{seam}`. The first times route-chunk
  construction and processing, coalesced outbound distribution, and subsequent
  exact-export rejection retirement separately. The second measures admitted
  readiness queries until actor service, including service after caller timeout,
  through both ordinary drains and synchronous replacement checkpoints. These
  support correlation rather than identifying every probe timeout: distribution
  services readiness internally, and query waits exclude admission wait, prior
  peer-manager work, and reply delivery. Both use the shared RIB actor latency
  buckets, including an exact 200 ms boundary. Actor scheduling is unchanged.

- Added `bgp_peer_manager_operator_query_wait_seconds{seam}`, timing each
  operator-lane read (neighbor snapshots, policy stats, dataset status) from
  send until peer-manager service begins, including bounded-channel admission
  wait. Service after the caller's deadline still contributes a sample; sends
  canceled before admission and reads never drained do not. The wait excludes
  work before the send, service execution, and reply delivery. The closed
  `seam` set is `unfenced`, `prestage` (policy preflight, cohort selection,
  destination prestage and session setup), `forward_transition`,
  `commit_batches`, and `rollback`. It reports the current command's policy
  marker, or the latest completed marked command overlapping the wait;
  intervening ordinary commands preserve it. A marker includes trailing
  command work. Reads report their entire wait under one label, not the
  time caused by each phase. Fenced phases
  produce samples only after reads are drained, so per-seam counts depend on
  arrival timing and are not phase load. Buckets retain the shared RIB actor
  latency edges and add an exact 2 s edge: 100 ms, 500 ms and 2 s are caller
  budget boundaries, and `count - bucket{le="2"}` counts waits over 2 s.

- Authenticated `ControlService.CheckLiveness` and `rbgp health --liveness`
  answer without topology disclosure using the `read` authorization tier.
  The new RPC is outside the narrow v1 contract. Ordinary `rbgp health`
  retains its actor-readiness checks and detailed output.

- Experimental `rbgp neighbor PEER replay-out` schedules one peer's IPv4/IPv6
  unicast replay for eligible outbound-only BMP collectors. It requires a
  unicast-only negotiated session and a unique address among managed peers. The new
  `ReplayOutbound` RPC acknowledges scheduling; terminal BMP EoRs follow local
  writer completion. See the [bounded replay contract](docs/reference/api.md#replay-one-peers-unicast-routes-with-terminal-eors).

- Added `bgp_update_malformed_causes_total{peer,type_code,reason,disposition}`
  with bounded reported cause labels, including typed RFC 9774 prohibited
  AS sets, and the final applied disposition. The existing malformed-UPDATE
  counter keeps one increment per message; mixed attribute-discard and ASPA
  first-AS failures now increment only the final treat-as-withdraw row.

- SIGHUP reloads of static neighbors, peer groups, inline policy, changed
  `.rpol` content, and dataset contents with unchanged bindings now settle as one owned
  runtime generation. The daemon
  resolves the complete candidate once and derives one session action per
  peer, so a peer-group reshape and an explicit edit of one of its members
  rebuild that session exactly once and a replacement receives its final
  policies directly. The prior config, compiled `.rpol` registry, resolved
  chains, dataset snapshots and loader errors, and captured session configs
  are retained through the whole
  operation: a later step failure restores them from memory and reports a
  clean rejection with the candidate file left in place, instead of adopting
  a partial result. Lost acknowledgement or a failed restore still fences the
  daemon. `rustbgpd --diff` and the runtime config-diff API report the
  `SIGHUP reload route` the candidate would take (`sighup_reload` in JSON).

- `rbgp doctor --pre-upgrade CONFIG` adds read-only pre-upgrade checks to the
  existing doctor run, against the config file the upgraded daemon will boot:
  `upgrade.transaction` (the same evidence as `rbgp config status`),
  `upgrade.settlement` (the runtime-config settlement watchdog gauge), and
  `upgrade.posture` (the candidate's resolved RFC 8212 epoch/posture against
  the live effective posture, with the documented omitted-versus-explicit
  rules). A pending, applying, rollback-failed, or ambiguous confirmed
  transaction, an active settlement owner, a posture mismatch, and any
  unavailable, denied, or unimplemented evidence are red with the operator
  action to take; the mode never confirms, aborts, rewrites, or stops
  anything. Plain `doctor` keeps its check set, RPC set, JSON shape, and exit
  contract; the mode adds a `pre_upgrade` object with the observation instant
  to `--json` output and a `pre_upgrade` section to the bundle manifest.

- `just fuzz-list` and `just fuzz <crate> <target>` run the cargo-fuzz
  inventory from the crate that owns each `fuzz/Cargo.toml`, which is the only
  directory cargo-fuzz can resolve a target from. Both recipes read the target
  list from the existing inventory check and select the reviewed nightly from
  `fuzz/rust-nightly.txt`. `just hooks` installs the commit and push hooks.

- Accepted normalized configs larger than 10 MiB now record bounded,
  metadata-only config-history rows with hashes, byte count, and a redacted
  summary. They share the twenty-row chronology with rollback-capable v2
  entries, and API/CLI listings explicitly mark them rollback-ineligible.
  History listing rejects an over-cap directory before decoding any final.

- Policy stats audit records retain per-stage elapsed time, remaining budget at
  entry, and gRPC outcome for peer validation, export, import, and datasets.
  Debug tracing exposes the same stage timings for reload diagnostics.

- VPN and EVPN Prefix-SID API, CLI JSON, and text views include an optional
  `reconstructed_sid` alongside the raw advertised SID when a single route
  supplies an unambiguous Function transposition. Missing labels, ambiguous
  structures, invalid ranges, and Argument-dependent composition leave it
  absent; raw attributes and route selection are unchanged.

### Changed

- Prepare the independently versioned `rustbgpd-wire` 0.21.0 crate with
  additive UPDATE error-context APIs and diagnostic refinements, alongside
  `rustbgpd-fsm` 0.8.0 and `rustbgpd-rpki` 0.3.0 for the matching public
  wire-type boundary. Registry examples remain on the last verified
  published versions until those releases are published. RPKI 0.3.0 also makes
  `RtrPdu`, `RtrDecodeError`, `RtrEncodeError`, and `RtrError` non-exhaustive:
  downstream exhaustive matches need a fallback. Existing constructors and
  fields are unchanged; `ProviderAuth` and `VrpUpdate` remain exhaustive.

- Import policy statistics read the selected session's installed live counters
  without waiting for its command queue. The shared two-second deadline,
  cancellation and all-or-error responses remain. Success establishes counter
  availability rather than session progress; numeric fields are sampled during
  collection, with generation and labels tied to one installed chain.

- The route-server flagship soak analyzer now fails its `/readyz` gate on
  three consecutive breached samples rather than on a single one. This follows
  Kubernetes's default failure count; the soak's 30-second interval and 250 ms
  response limit remain separate choices from Kubernetes's 10-second and
  one-second defaults. It tolerates isolated breaches while rejecting missing
  observations. The verdict reports the total breach count, the longest consecutive
  run, and the first 20 offending samples, separating a non-200 status
  (including a failed request) from a late 200. See the
  [readiness acceptance policy](docs/soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes).

- The container healthcheck now uses `rbgp health --liveness`: it checks gRPC
  responsiveness rather than core-actor readiness. Override it with
  `--health-cmd='rbgp health'` to retain the previous probe. Successful `read`
  authorization audits now log at DEBUG; counters and other audit levels
  are unchanged. Deployment guidance includes bounded container log retention.

- gRPC credential rotation on SIGHUP now runs after the runtime generation is
  acknowledged, so a candidate rejected at preflight or restored after a
  failure has no credential effect. Rotation failure remains non-fatal with
  the last-known-good generation active.

- Local checks that compile now serialize on one lock in the target directory,
  so `just gate` and a concurrent commit or push wait for each other instead of
  building the same workspace twice at once. Separate worktrees with separate
  target directories are unaffected.

- The container image now pins its account to uid/gid 999 and declares a
  numeric `USER`, so a base-image rebuild cannot shift the uid that
  deployment docs tell operators to chown host bind mounts to, and
  Kubernetes `runAsNonRoot` verifies the image without the pod spec
  repeating `runAsUser`. The container workflow asserts the built image's
  uid and gid.

- The image healthcheck now uses `rbgp health`'s exit status instead of
  matching pretty-printed JSON text. The previous probe required a space
  after the colon in `"healthy": true`, so a change of JSON writer would
  have reported every healthy daemon unhealthy. The container workflow
  now exercises the declared healthcheck in both the reachable and
  unreachable directions.

- Published-crate documentation now refreshes with one command after registry
  verification. Preparation and CI use an offline version record; release
  updates no longer require editing contract tests.

### Fixed

- `GetPolicyStats` now returns `DEADLINE_EXCEEDED` when a backend reply is
  observed at or after its shared two-second deadline, including a ready final
  dataset reply. Stage audit status reflects the same deadline decision.

- Canceling outbound replay now releases the session while BMP admission,
  enrollment, or RIB admission is blocked. Once the BMP queue accepts the
  replay-begin event, ordinary mirrored EoRs remain suppressed even if enrollment
  is abandoned, preventing a partial capture from appearing complete; BGP EoR
  transmission is unchanged.

- Shared update-group consumers yield at their bounded chunk checkpoints even
  when the encoder has already completed, allowing other tasks to enqueue
  session-state and import-counter reads during the drain. Encoder election,
  command ordering, and writer failure handling are unchanged.

- The route-server flagship soak drains its management probes before releasing
  the engine's final session shutdown. The analyzer checks this ordering against
  the daemon log, preventing natural teardown from being counted as a stable
  prefix failure while preserving every recorded probe result.

- **Operator-visible:** Forward API policy transactions and policy-only
  publication-failure compensation now admit session
  snapshots, import-policy statistics, and dataset status at the same
  peer-manager waits as SIGHUP applies. `TestPolicy` uses that operator lane
  for its live peer context while retaining the route-page version fence.
  Reads report live observations without a shared generation across their
  sources; session ACK/bookkeeping fences, other transaction stages, and RIB
  work can still exhaust caller deadlines.

- Export-policy counters and the RIB portion of neighbor status can be read
  during synchronous export replacement, rollback, and dataset reevaluation.
  A separate bounded summary lane serves values captured before the operation.
  The daemon hands the executor to sibling tasks during this synchronous scope,
  allowing the RPCs woken by those replies to run; general route queries and
  mutations retain their fences. Reads return current
  RIB values after completion. Existing RPC deadlines remain unchanged, and
  peer-manager/session observations in the same response remain independent.
  Projection capture must finish before this service begins; capture and
  retirement timings are available in diagnostic builds.

- RIB backlog draining before timers, export-policy destination preparation,
  and deferred initial registrations now serves bounded reads and yields
  between route chunks and primary messages. Earlier route payloads still
  complete before later End-of-RIB messages or timer release; an aggregate
  of short ingest work can no longer bypass the ordinary actor fairness seam.

- **Operator-visible:** The peer manager now serves session snapshots,
  import-policy statistics, and dataset status while a rejected reload awaits
  enqueue or completion of its batched RIB restore. These reads report live
  state, including sessions whose restoration failed; they do not promise a
  common policy generation. Mutations and the rollback's two-minute batch
  budget are unchanged.

- Outbound refresh, GSHUT refresh, and live export-knob refresh share one
  five-second budget for RIB queue admission and acknowledgement. Refresh
  and replay scheduling serve readiness and operator reads while waiting;
  hot-knob refresh keeps reads fenced until manager metadata catches up with
  the session. An already-admitted read retains its own deadline if scheduling
  expires or its caller disconnects. Later mutations remain queued until that
  read and the scheduling step settle.

- Forward policy transactions admit bounded operator reads during read-only
  qualification and state probes, authoritative per-peer RIB waits, and between
  acknowledged session policy steps, including SIGHUP honor-knob fan-outs.
  Dataset settlement carries explicit forward or compensation admission through
  RIB capacity and reply waits; legacy dataset
  refresh also bounds RIB capacity using the existing five-second allowance.
  Individual session acknowledgements keep their fences; clean generation
  compensation admits live reads, while earlier restoration failures retain the
  fence against inconsistent metadata. Existing operator RPC deadlines and
  mutation ownership are unchanged.

- **Operator-visible:** `rbgp policy stats` and `rbgp neighbor` no longer fail
  with `DEADLINE_EXCEEDED` when they arrive while a SIGHUP reload's batched
  export-policy transition is in progress. Both actors previously parked
  operator reads behind the whole RIB transition, so a read arriving more than
  about 0.8 s before the commit exhausted its two-second budget at 1000 peers.
  The peer manager now keeps serving session snapshots and import-statistics
  collections while it awaits the batched RIB reply, on the same terms as
  during destination prestaging, and the RIB answers general queries from the
  pre-commit state between its pre-commit transition polls. Reads that arrive
  during the short commit batches still wait for the commit, which remains the
  single switch point; a paged route listing started before the commit cannot
  be continued across it. Budgets, the reload's atomic commit, and rollback
  fencing are unchanged.

- **Operator-visible:** a configuration reload could be rejected with no runtime
  effect when one peer's session-state query was slow during heavy RIB load.
  The slow peer was excluded from the batched export-policy cohort and fell to
  the serial authoritative walk, where each per-peer RIB command was allowed
  only five seconds — while that command performs a full Loc-RIB distribution
  pass of its own and can legitimately take longer under load. The walk and the
  RFC 8212 presence proofs that precede it now share one absolute two-minute
  deadline for RIB channel admission and replies across the walk, matching the
  batched cohort's allowance for equivalent work. Session-only preflight and
  hot-apply work before the first RIB command do not start the deadline.
  Single-peer inline policy edits retain a five-second allowance, now covering
  channel admission as well as the reply. Because the budget is now a total
  rather than a fresh allowance per peer, a whole-fleet fallback that previously
  accumulated unbounded time across peers is bounded and fails sooner. Rollback retains
  its separate budget and existing exact-state restoration or fail-closed
  handling. The graceful-shutdown and blackhole knob fan-outs and the dataset
  dependent proofs carried the same per-peer exposure and are bounded the same
  way.

- The scale matrix now finishes and records each active management probe before
  shutting down the daemon, preventing orphaned CLI requests and missing final
  CSV rows. Cleanup waits for owned processes and retains the daemon exit status;
  a native daemon that exceeds its shutdown deadline is killed and the cell fails.
  After final evidence capture, BGP stubs stop churn, send Cease, and drain
  incoming output before exiting; task failures or a fleet timeout fail the cell.

- IPv4-unicast reflection with an unchanged IPv6 next hop now suppresses
  export to peers without Extended Next Hop support, instead of emitting
  classic IPv4 NLRI without NEXT_HOP. Ordinary eBGP and export-policy rewrites
  that supply an IPv4 next hop remain eligible.

- NOTIFICATION diagnostics now describe the maintained registered code/subcode
  table, including Connection Rejected and Other Configuration Change. Unknown
  pairs retain numeric values as `unassigned(code/subcode)` or
  `reserved(code/subcode)`, including inside Hard Reset notifications.

- FlowSpec byte/packet traffic-rate helpers now interpret and construct
  negative rates as zero, following RFC 8955 sections 7.1 and 7.2. They also
  canonicalize NaN and negative zero to positive zero as a local choice,
  preserving positive rates including positive infinity. This affects typed
  action interpretation and construction, including byte-rate API views and
  injection; raw extended-community storage and reflection remain unchanged.

- `rbgp --json flowspec` now includes raw `extended_communities` as numeric
  values, preserving their order and duplicates alongside the curated actions.

- `rbgp --json flowspec` now includes ordered `component_details` records with
  the API component type, prefix, value, and offset. The existing formatted
  `components` array is unchanged.

- gNMI neighbor snapshots now use the operator-read lane on TLS and Unix
  listeners and for dial-out subscriptions. `Get` and subscription snapshots
  can complete during policy waits that admit operator reads, retaining live
  session values, the two-second peer-manager deadline, and terminal stream
  errors when a snapshot is unavailable.

- `rbgp doctor` attributes local process limits and config freshness to the
  connected Unix-socket peer, with process-start verification and reconnect
  updates. Co-resident daemons no longer contribute unrelated low-limit
  failures. TCP and unavailable local identities do not trigger process scans
  or borrow another daemon's config; an unreachable local socket retains the
  packaged-file first-deploy fallback.

- M83 waits for the latest BIRD session's captured OPEN, exact initial route
  inventory, and End-of-RIB before stopping packet capture. Incomplete capture
  snapshots remain pending within a bounded wait, and timeout retains diagnostics;
  the final closed-file and wire-attribute checks remain mandatory.

- AS_PATH prepend policy validation now rejects AS 0 in TOML and literal
  `.rpol` actions, and rejects `.rpol` parameters resolving to AS 0 when a
  chain is attached. Invalid policies previously reached evaluation before
  the existing wire encoder rejected the resulting AS_PATH.

- SIGHUP generations no longer reinstall unchanged RPOL chains solely because
  an unreferenced literal set changed in the same source file. The runtime keeps
  installed counters while adopting the candidate policy catalog; pending
  retries and dataset-dependent refreshes still run. Policies with local set
  bindings, loops, or collapsed set aliases, and mixed TOML/RPOL chains retain
  their existing structural comparison. Exact-equal chains also retry pending
  import refresh or export application instead of skipping that work.

- The IXP matrix retains timestamped health-probe errors alongside its latency
  CSV, so failed operator checks identify the daemon error in the receipt.

- Export policy changes now update the accepting session’s collision-recovery
  record. Promoting a surviving session preserves its accepted policy, including
  explicit permit-all and rollback. Superseded session records release their
  compiled policy ownership; registry and other runtime owners remain separate.

- The route-server and route-reflector flagship soak analyzers now require
  valid daemon-log evidence and fail on every daemon `ERROR`, including
  metrics listener failures that successful client probes can miss. Verdicts
  also report `WARN` counts by message.

- `rbgp policy stats` now allows backend waits up to one shared 2-second
  deadline, increased from 500 ms. This lets reads wait through longer
  `.rpol` reload transitions that temporarily queue RIB queries. Reloads or
  congested backends that exceed the budget still return `DEADLINE_EXCEEDED`
  with no partial rows.

- Periodic BMP statistics no longer park peer-manager reads or shutdown
  indefinitely on a full RIB mailbox. Loc-RIB sampling bounds queue admission and reply together;
  session, peer-RIB, and Loc-RIB sample waits run concurrently instead of
  accumulating three separate waits. Unavailable values are still omitted.

- The paired route-server cookbook now starts the RFC 8671 post-policy BMP
  capture before RS2's member sessions establish: the `rib_out_post` stream
  sends no dump to a collector that connects later, and
  `rbgp diff snapshot from-bmp` refuses a capture missing a peer's End-of-RIB.
  Neither `rbgp neighbor <peer> refresh-out` nor a member's ROUTE-REFRESH
  completes a late capture. The comparison step now passes
  `--ignore-attribute unknown` for the OTC attribute a route server attaches
  on the wire.

- Dataset content refreshes now recompute shared export-policy results before
  refreshing advertisements. Grouped peers previously replayed cached results,
  leaving newly denied routes advertised and newly permitted routes absent.
  Each affected group is recomputed once, including per-client-best groups;
  unrelated groups and installed policy counters are preserved.

- Config transactions now durably stage their candidate next to the config
  file before touching any session, catalog, or policy state. An ordinary
  disk failure — an unwritable or read-only config directory, a full
  filesystem, or a candidate the daemon cannot derive from its accepted
  config — is reported as `FAILED_PRECONDITION` while every live session
  keeps its identity, uptime, and counters. Previously every transaction
  family applied its runtime change first and compensated after the write
  failed, so a peer-group or neighbor edit could rebuild sessions the
  failure then rebuilt again. A rename that fails after the stage is still
  compensated exactly as before; an ambiguous publication or a lost
  acknowledgement still fences and exits 70.

- Removing the global export chain through SIGHUP now remains effective when
  a peer reconnects. The daemon previously restored its startup fallback
  chain when the peer's current effective chain was empty. Export policy
  statistics now report installed peer chains without a separate `global`
  fallback row; this row was not an aggregate of peer counters.

- The update-group registry now releases unused compiled policy contents
  after regrouping or discarded preparation. Across repeated distinct
  reloads, the registry retains only live group and transition payloads;
  historical ID slots remain so retired IDs cannot alias another policy.

- Export-policy rollback into an occupied compatible update group now shares
  the movers' policy delta and encoding without rebuilding the group or
  replaying its unchanged members. Dataset-dependent policies and other
  nonqualifying transitions retain the existing per-peer fallback; dirty
  members keep their ordinary resync and withdrawal recovery.

- `rbgp doctor` now shares one parsed effective-config document across checks
  and probes explicit BGP listener addresses instead of substituting loopback.
  Local failed binds remain red; default wildcard probes tolerate one unavailable
  address family, and remote listener probes identify their CLI vantage.

- Policy-statistics reads can proceed while a normal neighbor inventory or
  detail read waits for session state. Additional neighbor reads remain bounded,
  and peer mutations wait for the active snapshot to finish or be canceled.
  Request deadlines and policy-transaction fences are unchanged.

- Neighbor and policy-statistics reads can complete during a forward SIGHUP
  generation's export-destination prestaging, before installed policies or
  datasets change. Later policy application, rollback, and standalone mutations
  remain fenced; existing read deadlines and complete-result requirements remain.

- Session-state and import policy-statistics reads can proceed while grouped
  unicast updates are encoded or streamed. Reads preserve command order across
  queued policy changes and other mutations; the shared statistics deadline and
  complete-result requirements are unchanged.

- Service RIB readiness probes throughout synchronous export-policy
  replacement and rollback, including construction, per-peer work, and
  cleanup. Ordinary queries remain fenced, and readiness replies retain the
  exact Loc-RIB count and the existing transition-age limit.

- Native SIGHUP measurement and flagship soak runners now require terminal
  daemon success as well as receiver delivery before recording a reload as
  complete. Rejection or rollback fails that cycle before A/B alternation can
  turn it into a misleading later re-advertisement stall.

- Canceled session diagnostics no longer hold later neighbor and import-counter
  reads behind an unfinished shared update stream. Cancellation releases reads
  already deferred by the session; queued mutations keep their FIFO position
  even when their acknowledgement receiver has closed.

- Neighbor and import-counter reads can complete while a live explicit outbound
  replay waits for BMP admission, collector enrollment, or RIB admission. Replay
  retains its original five-second deadline and channel queue positions; deferred
  mutations and live diagnostics keep later commands behind them.

### Upgrade notes

- Embedders using the prepared wire 0.21, FSM 0.8, or RPKI 0.3 source
  versions must upgrade dependencies that exchange public wire types together.
  The wire additions preserve existing parse and validation signatures, but
  the new 0.x dependency line gives those types a different crate identity.

- The container healthcheck now checks gRPC liveness with `rbgp health
  --liveness`. Deployments that require core-actor readiness should override
  it with `--health-cmd='rbgp health'`. Ordinary `rbgp health` retains its
  readiness checks.

- Consumers of `GetPolicyStats` or `rbgp policy stats` should use the installed
  peer rows. The daemon no longer reports a `global` export fallback row.

- A config transaction whose candidate cannot be staged on disk now fails
  before any session is reset. Expect no session churn from such a failure;
  the successful path, its response, and its history rows are unchanged.
  File-driven SIGHUP reload is unaffected: an operator-managed or read-only
  config file acquires no API write requirement.
- A green `rbgp doctor --pre-upgrade` result is an observation at one instant,
  not a maintenance fence: a config transaction can start after it. The
  race-free package upgrade procedure remains preflight, coordinated stop,
  verify the service is inactive, repeat the candidate `rustbgpd --check
  --strict` and any offline authority checks, then install and start; the
  runbook now names the diagnostic as its preflight step and keeps the
  post-stop checks explicit.

- A SIGHUP candidate that changes static neighbors, peer groups, inline
  policy, `.rpol` content, or dataset contents **together with**
  `[[dynamic_neighbors]]`, EVPN runtime tables, `[[fib_tables]]`, or
  `honor_graceful_shutdown` / `honor_blackhole` is rejected before any effect.
  Dataset content generations require unchanged names, kinds, file mappings,
  and handles; binding changes require a restart. Dataset changes combined
  with listener MD5/GTSM authentication or TCP-AO rotation also reject.
  Without dataset changes, authentication-bearing candidates retain the
  sequential path, which offers no restoration of earlier steps.
- Dataset content generations reject malformed input before publication and
  require local dependent-refresh settlement. Established import dependents
  need Route Refresh; offline peers remain eligible when their state is known
  and no GR/LLGR routes are retained. A failed generation restores dataset
  contents at a new monotonically increasing generation, then refreshes every
  potentially affected peer. Lost acknowledgements or unknown state fence the
  daemon. This does not promise remote replay completion or atomic visibility
  across datasets or BGP sessions.
- Generation-class reload failures no longer produce a known-partial
  runtime receipt; the sequential path keeps its known-partial semantics.

- After config-history v3 publication, stop the daemon and preserve/move the
  complete history directory aside before starting an older writer that
  ignores v3. Metadata rows cannot restore oversized configs; keep deployment
  sources independently. Commit-confirm v3 recovery remains a separate lifecycle.

- `bgp_update_group_interned_chains` now counts currently retained registry
  payloads, rather than all contents seen since startup. The
  `bgp_update_group_keys` gauge still counts historical key slots. Group IDs
  remain stable while their policy contents are live and across no-op
  reloads; reinstalling a fully retired policy creates a new ID.

## [0.69.0] — 2026-09-07

### Added

- Config diff impact reasons now name directly changed `.rpol` policy terms
  for static neighbors and dynamic ranges. Text and JSON preserve the existing
  reasons and reload classifications; ambiguous structural changes retain
  broader attribution.

- Native gRPC TLS expiry visibility through
  `bgp_grpc_tls_certificate_not_after_seconds{kind}` for the active server leaf,
  supplied server bundle minimum, and supplied client CA bundle minimum.
  Successful client handshakes log observed leaf expiry. The restart-required
  `tls_expiry_warning_seconds` setting defaults to `0` (warnings off); a
  positive window adds startup, reload, client-handshake, and config-check
  warnings. Plain `--check` retains exit 0 for warnings and `--strict`
  returns 1. Bundle dates are metadata, not effective handshake cutoffs, and
  expiry visibility does not introduce date-based startup rejection.

- VPN and EVPN route views now expose optional Prefix-SID raw bytes and flags,
  advertised SRv6 SID values, numeric endpoint behavior, and SID Structure
  fields. EVPN explain and current/previous event snapshots retain the same
  view. CLI text summarizes advertised values; JSON retains complete raw
  attribute hex and reports malformed stored data without partial decoding.
  This adds inspection only, with no SID reconstruction or forwarding.
- Prepared wire `0.20.0`, FSM `0.7.0`, and RPKI `0.2.0` compatibility lines
  for the new public Prefix-SID inspection API and shared wire types. Registry
  dependency examples continue to name the currently published versions.

- Python gRPC client example under `examples/python-client/`: an export-gate
  explain script and a controller script that checks health, watches the live
  event stream, and injects then withdraws a route. Both call only v1-stable
  methods, attach the bearer token as channel-composed call credentials rather
  than per-call metadata, and set an explicit deadline on every RPC. The README
  covers stub generation and warns that an owner-only Unix socket authorizes
  its clients at operator tier, so a local run proves nothing about the
  authorization the deployed identity will meet.

- Explicit `rbgp --json-lines` output for accepted unicast best, received,
  and advertised routes. The versioned stream emits routes page by page and
  ends with matching-row counts and completeness; ordinary JSON arrays and
  limited envelopes retain their existing output and failure behavior.

- Website ingest manifest in `docs/site-manifest.json`, checked in the public
  docs workflow so moving a consumed page without updating its source mapping
  fails CI. Site destinations remain independent of repository page paths.

- Read-only Model Context Protocol server (`rustbgpd-mcp`) exposing the
  explain surfaces to an MCP host over stdio: export-gate ladder, import
  decision, best-path selection, retained rejections, neighbors, and health.
  It runs on the operator's workstation as a gRPC client, adds no process to
  the daemon host, and ships in no release artifact — build it with
  `cargo build -p rustbgpd-mcp`. Read-only rests on two controls: no write
  tool exists in the binary (fenced by a contract test against the gRPC
  method inventory) and a listener capped at `max_tier = "sensitive_read"`.
  Remote HTTPS connections verify the server and present a client certificate;
  every tool bounds the complete gRPC response at 30 seconds. See the
  [how-to](docs/how-to/mcp-server.md) and
  [ADR-0131](docs/adr/0131-read-only-mcp-server.md).

- `rbgp_explain_evpn_route` on the MCP server: exact EVPN route explain
  (RFC 7432 Types 1-5) carrying the selection story and the export gate ladder
  from `ExplainEvpnRoute`. The response states in words that an empty retained
  source is neither an import-rejection explanation nor proof the peer never
  sent the key, and that a deferred selection means the installed best may
  differ from fresh selection.

- Per-neighbor EVPN received and advertised route views through additive
  `ListReceivedEvpnRoutes` / `ListAdvertisedEvpnRoutes` RPCs and
  `rbgp evpn received|advertised PEER`. Type/RD filters and bounded pages
  expose accepted post-policy input and committed output while preserving
  each route's source peer. Continuation tokens reject table changes.

- Exact EVPN route explain through `ExplainEvpnRoute` and
  `rbgp evpn explain`: typed selectors cover Types 1–5, including both
  Type 1 forms and distinct MAC-only / MAC+IP keys. The response separates
  retained accepted input, installed best, fresh selection, current export
  eligibility, and committed outbound state. Import rejection history and
  remote receipt or installation are not inferred.

- Reproducible EVPN reflector fanout runner with separate initial-load and
  churn phases, exact withdrawal checks, and a dated receiver-count baseline.
  The load generator accepts `--churn-delay-sec` (default zero).

- EVPN discard visibility by wire route type through the additive
  `bgp_evpn_nlri_discarded_by_type_total{peer,route_type}` counter and one
  warning per type per TCP connection. The existing peer aggregate counter
  and RFC 7606 discard behavior are unchanged; repeated discards continue
  counting without repeated warnings.

- `just lab quickstart up|verify|break|explain|down`: a guided local BGP
  exercise using the Docker Compose demo. Verify a route, remove its import
  policy, explain the RFC 8212 rejection, and restore the policy.
  See the [operator lab guide](docs/tutorials/operator-labs.md).

- **Operator-visible:** EVPN interop receipts for an IPv6 VXLAN underlay,
  the first in the suite to run tunnel endpoints, BGP transport, and EVPN
  next hops entirely on IPv6. M109
  (`tests/interop/m109-evpn-ipv6-underlay-vtep.clab.yml`) covers the L2 path
  against FRR 10.7.1 — Type 3 IMET and Type 2 MAC-only plus MAC+IP in both
  directions with the originator's IPv6 VTEP address as a 16-octet next hop,
  and remote-MAC kernel FDB rows carrying an IPv6 `dst` — and runs in hosted
  `kernel-dataplane` CI. M110
  (`tests/interop/m110-evpn-ipv6-underlay-irb.clab.yml`) covers symmetric
  Interface-less IRB over the same underlay and is a manual leg. Both
  topologies assert that the underlay carries no IPv4 address, so no
  fallback path can satisfy an assertion. `docs/reference/limitations.md` now records
  that Interface-less IRB has no `RTA_VIA`: under an IPv6 VTEP only IPv6
  tenant prefixes are carried.

- **Operator-visible:** a received Address-Prefix ORF entry whose maximum
  length is below its own prefix length (for example `10.0.0.0/8 le 4`) can
  never match a route. The daemon installs it exactly as before and now logs
  one `warn` line per ORF update naming the peer, the family, and each
  impossible window (`<prefix> min <n> max <n>`). The entry is not rejected:
  RFC 5291 §5.2 clears the whole list on a malformed entry, which would fail
  open to permit-all.
- `rbgp policy explain --direction <import|export>`. The default `import`
  is the existing per-session import-decision cache lookup and still
  requires `[policy.explain] enabled = true`; `export` runs the read-only
  export dry run behind `rbgp rib --prefix <cidr> advertised <peer>
  --explain` (unicast, unlabeled, best source) and needs no configuration.
  `--path-id` with `--direction export` is rejected before the daemon is
  dialed, pointing at the `rib advertised --explain --source-peer` /
  `--source-path-id` flags for Add-Path source selection. Shell completions
  regenerated.
- Tiered `just` recipes for the local developer loop: `check-fast`,
  `check-contracts`, `check-devtools`, `check-clippy`, `docs`, `test-crates`,
  `test-bins`, and `test-integration` split `just gate` into runnable
  pieces, and `test-feature-gated`, `test-ignored`, and `netns` expose the
  feature-gated, ignored, and privileged network-namespace test surfaces that
  hosted CI runs. `just gate` runs the same commands in the same order as
  before.

- **Operator-visible:** RFC 5883 multihop BFD. Setting
  `bfd = { profile = "...", multihop = true }` on a static global neighbor
  uses UDP/4784 with the same profiles, inspection, metrics, events, and RFC
  5882 coupling as single-hop BFD. Both modes transmit with TTL/Hop-Limit 255;
  multihop has no receive minimum-TTL knob. When configured,
  `[global].listen_addresses` supplies the per-family multihop transmit source.
  M108 validates Up, forwarding-loss Down and BGP teardown, and recovery
  against FRR over routed /32 loopbacks.

- `tcp_mss` on `[[neighbors]]` and `[peer_groups.<name>]` clamps the TCP
  maximum segment size (`TCP_MAXSEG`, 88..=32767 bytes) for sessions behind
  tunnels or reduced-MTU paths. **Operator-visible:** the clamp is installed
  on the active-open socket before connect. Each bound passive listener socket
  takes the smallest effective value across resolved static neighbors of the
  same address family before listen, so an IPv4 tunnel constraint does not
  down-clamp IPv6 sessions. Every accepted child inherits its family's clamp.
  Dynamic-range peer groups cannot set `tcp_mss`. Omitting the field leaves it
  unset; values outside the kernel range are rejected at load. The field is
  restart-required.

- **Operator-visible:** `rs-config-render` now renders arouteserver IRR white
  lists instead of refusing them: `white_list_pref` and `white_list_asn` join
  the client's prefix and origin datasets, and each `white_list_route` entry
  becomes an ordered accept term ahead of IRR enforcement, bound to the
  entry's origin ASN when given and tagged with the site's
  `route_validated_via_white_list` community (standard and large forms; the
  hygiene policy scrubs the tag on entry). The render receipt counts each
  client's white-listed routes. A configured `ext` form or a malformed tag
  value is now refused, as are arouteserver's four IRR result communities,
  which the daemon cannot preserve; all five were previously ignored.

- **Operator-visible:** `rs-config-render` now renders an effective
  `rfc8950: true` IPv6 session for a uniform IPv6 fleet: the session carries
  both unicast families, so the daemon negotiates the RFC 8950 extended next
  hop, and `next_hop_ownership = "strict_peer"` binds IPv4 routes to that
  session's IPv6 address. A fleet that also has IPv4-session members, or an
  active `blackhole_filtering.policy_ipv4`, is still refused (ADR-0128 keeps
  next-hop translation demand-gated).

- `NeighborService.ResetNeighbor` (outside v1, `mutating` tier) and
  `rbgp neighbor <addr> reset [--reason <text>]` bounce one enabled session:
  Cease / Administrative Reset with the optional RFC 9003 shutdown
  communication and TCP close without changing the peer's enable/disable
  state. Static active-open peers retry on their normal schedule; an accepted
  dynamic peer is removed when it reaches Idle and must dial in again. Unknown
  peers return `NOT_FOUND`; disabled peers return `FAILED_PRECONDITION`.
- **Operator-visible:** the daemon now speaks the systemd notify protocol
  without a new dependency: `READY=1` once every configured gRPC listener is
  bound, the configured peer roster is installed, and BGP ingress is active;
  a gRPC bind failure enters the existing shortened startup teardown instead.
  `STOPPING=1` marks coordinated shutdown, and `WATCHDOG=1` is sent at half
  `WATCHDOG_USEC` while the PeerManager and RIB actors answer the same bounded
  core-actor probe `/readyz` uses. PID 1
  independently applies the five-minute watchdog deadline. The
  shipped `rustbgpd.service` and `rustbgpd@.service` units switch to
  `Type=notify`, `NotifyAccess=main`, `WatchdogSec=5min`, and
  `TimeoutStartSec=10min`;
  `Restart=on-failure` already covers a watchdog kill. Without `NOTIFY_SOCKET`
  nothing changes.
- `examples/peer-loop`: a minimal BGP speaker whose rustbgpd dependencies are
  `rustbgpd-wire` and `rustbgpd-fsm`. It dials one peer, drives the FSM to
  Established, performs the required socket, timer, and session actions,
  sends KEEPALIVEs on the negotiated timer, and prints each successfully
  parsed UPDATE. Its loopback tests exercise the library-embedding shape in
  `docs/reference/embedding.md`.
- `[[rpki.cache_servers]]` accepts `md5_password` (RFC 2385) or a
  neighbor-shaped `tcp_ao` keyring (RFC 5925); the key is installed on the
  RTR socket before connect. **Operator-visible:** key material the kernel
  refuses is a startup error, a cache holding a different key never completes
  the handshake and is logged as `RTR connection failed` after a 10 s bound,
  and there is no plaintext fallback. Both fields are redacted by
  `rbgp config effective`, rejected when the `<redacted>` placeholder is
  loaded back, and restart-required like the rest of `[rpki]`. RTR over TLS
  or SSH remains unimplemented. `rustbgpd-rpki` gains
  `RtrClient::with_dialer` for embedders that open the connection themselves.

- `rs-config-render --help` now lists its rendering, activation, status,
  pruning, recovery, and IXP Manager lifecycle command paths.

- `rbgp --pager auto|always|never` now provides terminal-aware paging for
  complete human best, received, and advertised unicast RIB listings.

- `rbgp rib lookup <IP|CIDR>` now performs one atomic IPv4/IPv6
  longest-prefix match against the global Loc-RIB and renders the existing
  best-path explanation in human or JSON form. Invalid targets, no covering
  route, and daemons without the outside-v1 RPC remain distinct failures; the
  CLI never falls back to a route-table scan.

- Accepted received, best, and advertised RIB queries now share typed RPKI and
  ASPA verdict filters plus exact numeric `AS_SEQUENCE`/`AS_SET` membership via
  `--as-path-contains`. All predicates compose with count and bounded listing,
  bind continuation-token identity, and reject unknown verdicts or ASN 0.

- Add a self-contained IPv4 two-member `--init-config route-server` starter
  with fail-closed import policy and explicit transparent export.

- `rbgp top` now opens an on-demand route explorer from peer detail: `v`
  cycles the global unicast Best table and the selected peer's Received,
  Advertised, and Rejected tables, `f` toggles IPv4/IPv6 unicast, `/` applies
  an exact prefix filter with a longer-prefixes toggle, `Space`/`PgDn` move
  within a server page while `n`/`p` follow server page tokens, and `e`
  explains any typed prefix for the peer. Every scope change cancels the
  in-flight request and restarts at page 1; a stale page token restarts once
  and is named in the status line.

- **Operator-visible:** `max_prefixes_received_ipv4` / `max_prefixes_received_ipv6`
  (neighbor and peer-group, hot-applied) bound the unique unicast prefixes a
  peer announces **before** import policy: accepted and rejected prefixes count
  once each, Add-Path identities share one slot, and withdrawals and
  enhanced-route-refresh sweeps release slots exactly. Violations use the same
  latched Cease/1 teardown, RFC 4486 data, Notification GR encapsulation, and
  timed-restart contract as the accepted-route bounds, and the
  `bgp_max_prefix_usage`/`_limit`/`_headroom` gauges gain the
  `ipv4_unicast_received` and `ipv6_unicast_received` scopes while the bound is
  configured. Enabling the bound on an Established session requests a route
  refresh so existing rejections are recounted (ADR-0108 amendment).

- **Operator-visible:** `max_prefix_action = "block" | "warning"` and
  `max_prefix_warning_percent` (neighbor and peer-group, hot-applied) add the
  non-teardown max-prefix modes. `block` withholds net-new prefixes beyond a
  full per-family bound while the session stays Established (already accepted
  prefixes keep taking attribute changes and Add-Path identities), opens a
  blocking episode visible as `bgp_max_prefix_blocking{peer,scope}` and an
  `inbound_prefix_limits[]` row with reason `inbound_prefix_limit_reached` in
  `rbgp neighbor <addr>`, counts each blocking episode once in
  `bgp_max_prefix_blocked_total{peer,scope}` when the first prefix is withheld,
  and requests one route refresh when usage falls back under the bound or
  blocking is disabled. Peers without route-refresh support require
  reannouncement or a session reset to recover withheld routes. Admission
  reserves net-new prefixes across a whole UPDATE, so one batch cannot
  overshoot either bound. `warning`, or a
  `max_prefix_warning_percent` threshold under any action, emits one warn log
  line, one `max_prefix_warning` session event, and one
  `bgp_max_prefix_warning_total{peer,scope}` increment per crossing. Neither
  mode latches the peer; `block` requires the aggregate `max_prefixes` to be
  unset and both exclude `max_prefix_restart_seconds`. The neighbor API and
  CLI gain `inbound_prefix_limits[]` (one row per finite bound) and report
  `max_prefix_action` as `block`/`warning` when configured.

- **Operator-visible:** export one
  `bgp_peer_info{peer,interface,remote_asn,description,peer_group}` identity
  gauge per configured and dynamic peer so dashboards and alerts can name a
  member instead of its bare address. The row is published on install,
  replaced in place on a description, peer-group, or learned-ASN change, and
  reaped with the other per-peer series on delete; `description` and
  `peer_group` are scrubbed of control characters and bounded to 128
  characters. The shipped overview dashboard adds a **Peer identity** row
  with a `group_left(remote_asn, description)` join, and
  `BgpSessionNotEstablished` now carries `remote_asn`, `description`, and
  `peer_group` labels with a fallback that still fires for peers without an
  identity row. No existing metric family or label changes.

- **Operator-visible:** `birdwatcher-adapter` serves
  `GET /routes/table/{table}/filtered`, the table-wide retained-reject dump
  Alice-LG's single-table source reads for its prefix-lookup routes store.
  Rows render exactly as the peer filtered view; the retention envelope sums
  the table's live sessions (capacity, evictions, `may_be_incomplete`) and
  an inventory-stability retry rechecks the neighbor inventory and returns
  HTTP 502 after three changed snapshots. The endpoint adds no truncation
  beyond each peer's bounded retention store. The pinned IXP compatibility
  gate now runs Alice-LG 6.2.0 with `enable_prefix_lookup = true` and proves an
  AS-path-loop and an import-policy rejection through Alice's filtered view
  and global prefix lookup.

- `just lab ixp up|verify|break|explain|down`: a local route-server exercise
  with two FRR members and a pinned RPKI cache. Introduce an invalid origin
  and a prefix-length rejection, explain the import and export decisions,
  then restore and verify transparent route delivery to the other member.

- `just lab rr up|verify|break|explain|down`: diagnose an unintended
  duplicate origin, inspect the route reflector's identifier tie-break and
  split-horizon export decision, and restore the intended source.

- `just lab monitoring up|verify|break|explain|down`: stop a BMP collector
  while BGP remains live, inspect delivery diagnostics, and verify a decoded
  Loc-RIB route snapshot after the collector reconnects.

- Add optional EVPN `duplicate_ip_detection` diagnostics per L2VNI, disabled
  by default. Conflicting local/local and local/remote IPv4 or IPv6 ownership
  uses an M/N window, with `evpn_duplicate_ip_moves_total{vni}` and
  `evpn_duplicate_ip_threshold_exceeded_total{vni}` counters and an
  IP-specific warning. Replayed bindings, sticky MACs, same-segment peer-sync
  routes, and duplicate-MAC-quarantined contenders are excluded. This slice
  does not quarantine IPs, probe neighbors, or change routing actions.

- `rbgp policy check --coverage-matched-min PCT` independently gates the
  percentage of source terms matched by in-language tests. Coverage reports
  include matched totals; existing evaluated-term percentages and
  valid `--coverage-min` semantics remain unchanged. Matched coverage does not
  guarantee branch coverage or detect every widened guard.

- Opt-in `.rpol` policy fallbacks with `default-action accept|reject`,
  declared before terms. Omission keeps accept-and-continue behavior;
  a rejecting fallback stops the chain and discards staged changes.
  Defaults also apply to parameterized policies and `apply` predicates.

### Changed

- Refreshed the transitive HTTP/gRPC stack: `hyper` 1.8.1 → 1.11.1 and `h2`
  0.4.16 → 0.4.19. This lockfile-only update applies upstream HTTP/2 trailer
  handling and frame-budget hardening to the tonic gRPC and gNMI listeners.

- Refreshed internal TLS dependencies to tokio-rustls 0.26.5, rustls 0.23.43,
  rustls-webpki 0.103.15, and rustls-pki-types 1.15.1. tokio-rustls can return
  more data from a stream read; provider selection and TLS configuration remain
  unchanged.

- `rbgp rib add` uses `--next-hop` as the canonical flag, retaining
  `--nexthop` as a visible compatibility alias. The default RIB pager now
  wraps long lines (`less -FRX` in auto mode, `less -RX` in always mode);
  explicit `RBGP_PAGER` and `PAGER` arguments remain unchanged.

- Root `rbgp` help and the man-page command index group commands by task,
  preserving command paths, aliases, and subcommand help.

- The three example programs (`event-bridge`, `peer-loop`, `birdwatcher-adapter`)
  now build under the same lint policy as the workspace crates
  (`deny(unsafe_code)`, `deny(clippy::all)`, `warn(clippy::pedantic)`).

- `rustbgpd-wire` 0.19.0 → prepared 0.20.0 compatibility line. Its additive
  `mrt` API adds `decode_table_dump_v2_mp_reach_next_hop`, the RFC 6396 §4.3.4
  `TABLE_DUMP_V2` RIB-entry `MP_REACH_NLRI` next-hop decoder, now shared by
  the daemon's warm-checkpoint reader and `rbgp diff snapshot from-mrt`.
  `rustbgpd-fsm` is prepared at 0.7.0 and `rustbgpd-rpki` at 0.2.0; their
  public signatures expose wire types, so the wire requirement follows the
  prepared workspace pin to `^0.20.0`.

- **Operator-visible:** the EVPN MAC and ESI text forms are parsed by one
  grammar shared by the configuration loader and the gRPC services: exactly
  six (MAC) or ten (ESI) colon-separated groups of exactly two hex digits,
  either case. `AddEvpnRoute`, `DeleteEvpnRoute`, and
  `ClearDuplicateMacQuarantine` previously accepted one-digit and
  three-digit MAC groups (`2:0:0:0:0:1`, `00f:00:00:00:00:01`) that
  configuration load refused, and both entry points accepted a signed
  two-character group (`+2:+0:+0:+0:+0:+1`). All three forms are now
  rejected everywhere. gRPC refusals read `invalid MAC "<input>": <reason>`;
  the configuration reason for a wrong MAC group count now reads
  `expected 6 colon-separated hex octets`. `ListEthernetSegments` and
  `SetEthernetSegmentDrain` already parsed `esi` with the configuration
  grammar but likewise accepted a signed group
  (`+0:11:22:33:44:55:66:77:88:99`); they now refuse it with
  `INVALID_ARGUMENT`. Canonical zero-padded MAC and ESI input is
  unaffected.

- EVPN: a local bridge-port move of a MAC advertised as MAC+IP now
  re-advertises every (MAC, IP) Type 2 route for that MAC with the MAC
  Mobility sequence incremented (RFC 9721 §5.1/§6.2); such moves were
  previously not signalled. Duplicate-MAC accounting now counts one move per
  MAC event instead of one per IP.

- Prometheus metric help strings and runtime `warn` messages no longer carry
  internal tracker identifiers; the behavioral explanation is kept and metric
  names are unchanged. The public-text checker now also covers exported
  runtime strings (metric help text and `tracing` message literals) in crate
  sources, leaving comments, lint reasons, and test assertions untouched.

- The reload log line for a changed `[global]`, `[rpki]`, `[bmp]`, or `[mrt]`
  section (`... changed — requires full restart to take effect`) is now
  emitted at `ERROR`, the level the reload matrix documents for
  restart-required edits and the level the other restart-required reload
  sites already use; it was `WARN`. The message text is unchanged, so
  filters keyed on it still match.
- Policy prefix entries now reject `ge`/`le` bounds whose derived length range
  can never match: `le` below the prefix length, `ge` above `le`, or either
  bound below the prefix length or above the address-family maximum. TOML
  `[policy.definitions]` statements, `.rpol` prefix sets, `test` dataset
  overrides, and dataset snapshot files share one validator and one wording.
- `md5_password` on a neighbor or peer group is now validated at load to the
  kernel `TCP_MD5SIG` key bound, 1..=80 bytes, with the same wording the
  `[[rpki.cache_servers]]` check already uses.

- **Operator-visible:** best-path selection now applies RFC 4271 §9.1.2.2
  step (f), preferring the route received from the speaker with the lowest
  BGP Identifier. A route's ORIGINATOR_ID substitutes for the identifier when
  present (RFC 4456 §9); otherwise the advertising peer's BGP Identifier from
  its OPEN is used. Previously the step ran only when both routes carried
  ORIGINATOR_ID, and it ran after the CLUSTER_LIST comparison. The order below
  eBGP-over-iBGP (and the RFC 9107 ORR interior cost where it applies) is now
  lowest effective BGP Identifier, shorter CLUSTER_LIST, lowest peer address.
  Pairs that include a locally originated route skip the identifier step. The
  unicast, VPN, labeled-unicast, FlowSpec, BGP-LS, and RT-Constrain chains all
  follow this order, as does the EVPN chain (next entry). Explain output and
  BMP path marking report the new `lower_bgp_identifier` reason when at least
  one side was compared by its peer's identifier and keep `lower_originator_id`
  when both carried ORIGINATOR_ID; both map to the path-marking "router ID"
  reason code.

- **Operator-visible:** EVPN best-path selection now runs the same order
  below eBGP-over-iBGP as every other family: lowest effective BGP Identifier
  (ORIGINATOR_ID when present, else the advertising peer's BGP Identifier),
  shorter CLUSTER_LIST, lowest peer address. Previously the EVPN chain
  compared CLUSTER_LIST length before the identifier, and it compared a
  locally originated VTEP route by its `0.0.0.0` injection sentinel. A pair
  that includes a locally originated route now skips the identifier step, as
  the other chains already do; such a pair is decided by CLUSTER_LIST length,
  then the peer-address step, which the sentinel still wins, so its outcome is
  unchanged.

- Reject AS 0 in received and locally encoded AS paths and aggregators per RFC
  7607. Malformed ordinary paths are treated as withdraw, while affected AS4
  compatibility and aggregator attributes are discarded without entering
  canonical route state.

- Replace `bgp_session_lifecycle_source_dropped_total{reason}` with
  `bgp_session_event_source_dropped_total{kind,reason}` so dropped state changes
  and notifications are counted separately before peer-manager publication.

- **Operator-visible:** config transactions no longer reject a full-snapshot
  candidate merely because `[policy] rpol_files` / `[policy.datasets]` are
  declared. The planner now captures every declared external file at plan and
  apply time and admits the transaction when its byte identity matches the
  accepted snapshot's recorded identity (ADR-0130) — restoring plan, apply,
  commit-confirm, and rollback for `.rpol`/dataset deployments whose external
  sources are unchanged on disk. Any drift (an edited dataset or `.rpol`
  module, including comment-only rewrites), a missing/unreadable file, or a
  rollback across an external-content change still rejects without mutation,
  and gNMI Set full-snapshot candidates remain rejected whenever external
  inputs are present.

- Intentionally narrow `[global.telemetry].log_format` to JSON only. Other
  strings were previously ignored but now fail configuration parsing; migrate
  them to `log_format = "json"`.

- `rbgp doctor` now describes config freshness as an mtime comparison with the
  daemon's last config-file marker rather than claiming effective runtime
  agreement. The Prometheus alert pack reports authoritative partial
  SIGHUP reloads and failed retained reload tasks over a reset-safe ten-minute
  window.

- The rrtransport receipt verifier now tolerates at most 4 MiB of Linux
  `/proc` `VmHWM` accounting drift between checkpoints while retaining raw
  observations. `VmHWM` below `VmRSS`, larger regressions, and the 2 GiB RSS
  ceiling remain fail-closed.

- The hosted M43 TCP-AO rotation and crash-recovery proof now uses
  checksum-built BIRD 3.3.2. Before either mode starts BIRD, it verifies the
  exact container image, sleeping command, runtime version, and all four bound
  configurations; the existing proof semantics and archive-unavailable
  tolerance remain unchanged.

- `rbgp events watch --from-event-id` now resumes after clean stream EOF or
  gRPC `UNAVAILABLE`, preserving every filter and reconnecting from the highest
  fully written and flushed top-level event ID with 1-to-30-second exponential
  backoff. Lag frames do not advance the cursor; all other RPC and output
  failures remain terminal, and cursorless event watches remain one-shot.

- Release containers are now built and runtime-verified on native Linux amd64
  and arm64 runners before a single exact two-platform GHCR manifest is
  published. A fail-closed dry-run dispatch exercises both native builds
  without registry authentication or publication.

- **Operator-visible:** `rs-config-render` accepts ARouteServer's
  `max_prefix.count_rejected_routes: true` (its default) instead of refusing it:
  an effective `true` renders the pre-policy `max_prefixes_received_ipv4`/`_ipv6`
  bounds and `false` renders the accepted-route `max_prefixes_ipv4`/`_ipv6`
  bounds. The render receipt reports each client's limits under the emitted key
  and `null` under the other. `max_prefix.action: block` and `warning` are
  accepted as well and render `max_prefix_action = "block"` / `"warning"`
  (reported in the receipt as `max_prefix_action`); `restart_after` is ignored
  for them, as ARouteServer does.
- **Operator-visible:** a session that keeps falling to Idle because of a
  NOTIFICATION (sent or received, including an OPEN exchange that ends in
  one) now doubles its reconnect wait per consecutive failure, from
  `connect_retry_secs` up to 300 s, instead of retrying at a fixed
  interval. The streak clears after five minutes Established, on
  `rbgp neighbor <addr> enable`, or on an administrative reset. Resetting an
  enabled static peer that is already Idle also starts its connection
  immediately. TCP connection failures, the max-prefix latch, disable, and
  graceful shutdown are unchanged. `NeighborState.reconnect_in_seconds`, the
  `rbgp neighbor <addr>` detail row `Reconnect In`, and its JSON key
  `reconnect_in_seconds` report the remaining wait. Older daemons leave the
  API field absent; JSON omits the value when absent or zero.
- Add `[global] max_as_path_length` (default `750`, `0` disables), a ceiling
  on the number of AS numbers accepted in a received `AS_PATH`. A longer path
  carrying reachable NLRI is handled as RFC 7606 treat-as-withdraw and counted
  under `bgp_update_malformed_total{disposition="treat_as_withdraw"}`; without
  reachable NLRI, RFC 7606 section 5.2 requires a session reset.
- The rustdoc gate (`just gate`, the pre-push hook, and CI) now documents the
  `rustbgpd` and `rbgp` binaries in addition to the workspace libraries. The
  root lib target shares its name with the daemon binary, so the previous
  `--lib`-only run documented an empty stub and cargo skipped every daemon
  module; one intra-doc link that pointed at a test-only item is now plain
  text.
- The library run of the rustdoc gate now passes `--document-private-items`,
  so doc comments on private items in the workspace library crates are checked
  the way the binary runs already checked theirs. Twenty-eight doc comments
  that the previous run never saw are corrected: twenty-one unresolved
  intra-doc links (paths re-pointed, one of them at a renamed constant, or
  plain text where the target is private to another module or lives in another
  crate), six unclosed HTML tags in the route-distinguisher parser docs, and one
  redundant explicit link target.

### Fixed

- EVPN best, received, and advertised JSON route rows now retain standard and
  extended communities returned by the daemon. Standard communities use the
  existing display strings and extended communities retain raw unsigned
  64-bit values, matching exact-explain JSON.

- IXP Manager lifecycle requests now abort slow control-response bodies when
  the global request budget expires. Uncertain update-lock acquisition stays
  in manual recovery instead of continuing the lifecycle.

- VPNv4 sessions now advertise RFC 8950 IPv6 next-hop receive support,
  including VPN-only configurations. Reflection preserves the IPv6 next hop
  and exports it only to recipients advertising the matching capability.
  An ineligible replacement withdraws the old advertisement; IPv4 next-hop
  VPNv4 routes and VPN withdrawals retain their existing behavior.

- SRv6 service routes with no semantically valid applicable SID now remain
  retained but cannot win selection, Add-Path, ORR, or ECMP. Invalid-only
  input withdraws existing advertisements; a corrected replacement recovers
  normally. Unicast and EVPN explain identify `srv6_sid_invalid`, including
  successful unicast API/CLI explanations with candidates and no best route.

- gRPC Unix sockets now reject unsafe parent directories and ancestor paths,
  bind without a permission window, and preserve existing live or uncertain
  sockets. Descriptor-relative operations and cooperative startup locking
  protect endpoint creation and cleanup. UDS authorization diagnostics now
  recommend owner-only access, and token-protected UDS listeners report
  `authn = "bearer_token"` without changing their principal or role.

- Prefix-SID SRv6 L3/L2 Service TLVs now validate nested framing under
  RFC 9252 §7. Recognized service malformation returns the additive
  `DecodeError::MalformedSrv6ServiceTlv` and uses treat-as-withdraw in revised
  decoding; generic Prefix-SID length errors keep attribute-discard. Valid
  opaque values and unknown/reserved fields remain unchanged. These framing
  checks are separate from RIB service eligibility and do not originate or
  forward SRv6 services.

- EVPN local MAC/IP activation now advertises above the effective sequence of
  a different imported remote MAC holding the same IPv4 or IPv6 address
  (RFC 9721 §6.1). The retained floor applies to the local MAC and its IP
  children without treating the different MAC as a duplicate-MAC move.
  Repeated observations, remote updates, and suppression recovery do not
  repeatedly raise this floor.

- Locally learned EVPN MACs now adopt a higher sequence from a peer on the
  same nonzero Ethernet Segment, including all locally learned IPv4/IPv6
  bindings. Adoption uses the exact sequence without a mobility increment,
  preserves local sticky state, and does not count as duplicate-MAC or
  duplicate-IP movement. Only matching import RTs, VNI, tag zero, and a
  nonlocal next hop qualify; peer routes alone do not create local ownership.

- Gate 8b MAC-churn receipts aggregate all duplicate-MAC series and retain
  raw scrapes, process epochs, and actual daemon logs. An opt-in proof mode
  requires ten active minutes after readiness, sustained churn, recovery,
  and owned-resource cleanup without treating missing scrapes as zero.

- `rbgp policy check --coverage-min` rejects nonfinite and out-of-range
  percentages instead of allowing `NaN` or negative values to bypass the
  evaluated-coverage gate. Valid thresholds retain their existing behavior.

- Reject explicitly incompatible EVPN encapsulations before local VXLAN
  forwarding, mobility, and gateway or alias/backup resolution. Absent
  encapsulation uses the configured VXLAN fallback; advertised sets containing
  VXLAN remain eligible. Global retention and reflection are unchanged.

- Preserve fresh routes and live peer state when GR or LLGR retention expires
  while a re-established peer's initial outbound registration is deferred.
  Stale routes still expire, and the pending registration completes normally.

- `rbgp rib` best-path and advertised explanations reject missing prefixes and
  conflicting or unsupported `--family` selectors before connecting. A conflicting
  family no longer produces a successful explanation for the prefix's family.
  Matching IPv4/IPv6 aliases and omitted-family inference remain supported.

- `rustbgpd-wire` shutdown communication errors now implement `Display` and
  `std::error::Error` for downstream error propagation, with bounded static
  descriptions. Decoding and structured log categories are unchanged.

- Withdraw every IPv4/IPv6 FlowSpec path immediately when a restarting
  peer's Graceful Restart capability omits that family. Recompute the best
  rule and downstream advertisements, selecting an alternate source when
  available, while keeping GR-covered families stale. Keep the FlowSpec
  Adj-RIB-In gauge current through GR/LLGR expiry, End-of-RIB cleanup, and
  peer teardown.

- **Operator-visible:** an IPv6 FlowSpec rule whose destination component
  carries a non-zero offset no longer presents the unshifted address as its
  destination prefix. RFC 8956 §3.1 matches the address shifted right by the
  offset, so the rule names no routable prefix: import and export policy
  prefix terms no longer match it, and RPKI origin validation of the
  destination no longer runs against a prefix the rule does not name, the
  same treatment as a rule with no destination component. The wire form is
  still accepted unchanged.

- **Operator-visible:** an IP that rebinds to a new MAC in the kernel
  neighbour table now withdraws the old MAC+IP Type 2 route before the new
  one is advertised. The kernel replaces the neighbour row's link-layer
  address in place with one `RTM_NEWNEIGH` and sends no delete for the old
  binding; the Linux observation layer now delivers that change as
  `IpRemoved` for the displaced MAC followed by `IpAdded` for the new one.
  Previously the old MAC's cached binding was silently overwritten and its
  MAC+IP route stayed advertised until that MAC aged out of the bridge FDB.

- **Operator-visible:** the daemon's warm-checkpoint reader and `rbgp diff
  snapshot from-mrt` now share one decoder for the `MP_REACH_NLRI` inside a
  `TABLE_DUMP_V2` RIB entry. It accepts both the RFC 6396 §4.3.4 reduced form
  (next-hop length, next hop) and the full RFC 4760 form some collectors
  write (AFI, SAFI, next-hop length, next hop, optional reserved octet), told
  apart by the leading octet (a next-hop length is never 0), and rejects a
  next-hop length other than 4, 16, or 32, a truncated next hop, an AFI that
  disagrees with the next-hop length, and octets trailing the next hop.
  Previously the two readers disagreed: warm-checkpoint loading accepted
  only the reduced form with an exact length match, while `from-mrt` also
  accepted the full form and ignored trailing octets, so one collector dump
  converted in one place and was rejected in the other. The decoder,
  `decode_table_dump_v2_mp_reach_next_hop`, lives in `rustbgpd-wire`, which
  both readers already depend on.

- `rbgp top` now restores the terminal (leaves the alternate screen, shows
  the cursor, disables raw mode) when the process is terminated by SIGTERM,
  SIGINT, or SIGHUP; the signal quits the dashboard the same way Ctrl-C does
  and the process exits with status 0.

- **Operator-visible:** `rustbgpd --diff` now exits 2 when the current
  config (the second path) cannot be loaded, as documented and as the
  candidate side already did; it previously exited 1, the code that means
  the diff carries actionable changes. The diagnostic text is unchanged.
  Daemon boot and `--check` still exit 1 on a config that cannot be loaded.
- `birdwatcher-adapter` route views now emit `bgp.ext_communities` (an empty
  array when the route carries none), so Alice-LG shows route targets and
  other extended communities instead of nothing. Each entry is birdwatcher's
  `[kind, key, value]` string triple as parsed from BIRD 2.0.12 text: `rt` /
  `ro` for the transitive two-octet-AS, IPv4-address, and four-octet-AS
  families, `unknown 0x<type>` for other subtypes of those families, and
  `generic` with the two 32-bit halves in hex for every other type. The
  pinned IXP compatibility live fixture carries the empty array; filtered
  routes are unchanged.
- `birdwatcher-adapter` `/routes/noexport/{id}` now diffs each Loc-RIB page
  against the peer's advertised prefix set as it arrives and applies
  `--max-routes` to the retained candidates per page, so a request retains
  only the advertised keys plus at most `--max-routes` candidate rows instead
  of the entire Loc-RIB with its attributes. Rendered output is unchanged; an
  oversized view fails with the same 403 on the page that crosses the cap.

- An UPDATE that changes only the link-local companion of an IPv6 next hop
  (RFC 2545 two-address form) is now re-advertised to downstream peers instead
  of being suppressed as an unchanged Adj-RIB-Out entry.
- `bgp_route_refresh_in_progress` and `bgp_route_refresh_stale_entries` are
  now reset when a peer session ends while an enhanced route refresh is in
  progress, including graceful-restart entry and session fail-over.
  Previously the gauges kept their last values until the peer was removed
  from configuration.
- Extended community accessors in `rustbgpd-wire` now match the type byte
  exactly instead of masking it with `0x3F`, so values in the IANA
  experimental-use range (type bit `0x80`) are no longer decoded as EVPN,
  opaque encapsulation, default-gateway, route-target, or route-origin
  communities.
- Add-Path and extended-next-hop negotiation in `rustbgpd-fsm` are now
  limited to the negotiated address families. A peer advertising Add-Path or
  Extended Next Hop Encoding for a family outside the MultiProtocol
  intersection no longer leaves that family in the session's Add-Path or
  extended-next-hop set; the Add-Path case previously suppressed RFC 9972 BMP
  Adj-RIB-In counts for sessions that never negotiated the family.
- `rs-config-render` renders the transit-free filter only when
  `transit_free.action` is `reject`; a null or absent action with
  `transit_free.asns` populated no longer emits reject terms arouteserver
  would not generate.
- Mutation RPCs (`AddPath`, `DeletePath`, `AddFlowSpec`, `DeleteFlowSpec`,
  `AddEvpnRoute`, `DeleteEvpnRoute`, `TriggerMrtDump`, and the peer-manager
  mutations routed through the shared request path) now return `UNAVAILABLE`
  instead of `INTERNAL` when the actor command channel is closed, matching
  the documented status-code contract. A reply dropped after the actor
  accepted the command still returns `INTERNAL`.

- **Operator-visible:** `rs-config-render` now states `rs_control_communities`
  on every rendered member session instead of inheriting the daemon default:
  off when the site configures no control community, on only when the site
  configures exactly the daemon's fixed RFC 7947 §2.3.2 / RFC 8195 matrix.
  Any differing value, a matrix key left unset while another is configured,
  or a configured `add_noexport_to_*` / `add_noadvertise_to_*` community is
  refused (exit 2) naming the key. Previously every rendered session
  interpreted and scrubbed the daemon's matrix regardless of what the site
  had declared to arouteserver.

- Policy and peer-group mutations now report unavailable when configuration
  persistence admission is closed or temporarily full.

- Redirected daemon diffs no longer contain terminal color escapes, and the
  interactive CLI restores normal terminal mode if alternate-screen entry fails.

- Invalid TUI intervals and empty policy-chain replacements now fail locally
  before the CLI attempts to connect to the daemon.

- The CLI now preserves actionable daemon reasons on mid-RPC gRPC
  `UNAVAILABLE` responses instead of replacing them with a generic diagnostic.

- Session enqueue attempts without an active writer now report `WriterClosed`
  instead of falsely reporting success.

- Durable event replay now reports a closed storage mailbox or dropped reply
  as one terminal gRPC `UNAVAILABLE` status with resume guidance instead of a
  clean end-of-stream. Allocator pass-through remains `FAILED_PRECONDITION`,
  and post-admission producer loss remains `DATA_LOSS`.

- `bgp_policy_routes_total` now retires stale policy/action label identities
  after successful settled policy replacement while preserving exact values
  for every identity the installed peer chains can still emit.

- RTR v2 now rejects IPv4 and IPv6 Prefix PDUs with nonzero host bits as
  corrupt data, sends Error Report code 0 with the offending frame, and avoids
  publishing the incomplete transaction while flushing that cache's previously
  learned data as required for a fatal error. RTR v1 continues accepting nonzero
  host bits; invalid prefix-length and max-length PDUs on either version now
  share the same fatal code-0 flush disposition.

- `rbgp rib received` and `rbgp rib advertised` now expose their prefix,
  longer-prefix, origin-ASN, standard-community, and large-community filters
  after the route view where operators naturally look for them. A single-page
  `--limit 1..1000` query reports explicit completeness and remains usable
  against a churning full table; unbounded walks still fail closed rather than
  emit a torn snapshot.

- RPKI fail-stop receipts now retain the task class behind a panic even when a
  dependent forwarder returns first. The daemon still performs coordinated
  shutdown and exits 1; ordinary RTR reconnect and expiry remain non-fatal.

- Event-history shutdown now reports accepted-but-unreceived terminal loss
  exactly once by category. A closeable acceptance ledger excludes
  pre-admission attempts and actor-received work while remaining the sole
  queue-depth source across shutdown and manager restarts.

- Coordinated shutdown now bounds the gRPC listener drain and removes the
  bound gRPC Unix socket on every exit path. An active streaming RPC no
  longer holds a listener open indefinitely: the listeners share a
  one-second grace deadline, after which the remaining tasks are aborted and
  the count is logged. A guard unlinks the socket path on the cancelled path
  as well as the completing one, and retains the path when it is no longer a
  socket or when its device and inode no longer match the socket the daemon
  bound, so a replacement is never removed. The daemon joins the gRPC task
  before closing the durable event outbox, so active streams cannot outlive
  their dependencies, and a panic in that task during shutdown is reported
  as a component failure and exits 1.
- The `writer: write/flush failed` warning now carries the `peer` and `error`
  fields alongside `error_kind`, matching the other session transport
  warnings; the message text is unchanged.

- `rbgp` now rejects an unknown `--family` value before dialing the daemon,
  so a typo reports `unknown address family: ...` instead of a connection
  error when the daemon is unreachable. The message and exit code are
  unchanged.
- `rbgp top` now bounds each refresh by the refresh interval. A daemon that
  accepts the connection but never answers is reported as unavailable (or
  stale, for data already on screen) by the next tick instead of freezing
  the refresh loop.
- Human-readable `rbgp` output for connected commands now goes through the
  same fallible stdout writer as JSON output, so a reader that closes the
  pipe early (for example `rbgp rib | head -1`) ends the command quietly
  with exit code 1 instead of a `failed printing to stdout` panic. Output
  bytes are unchanged.
- **Operator-visible:** the EVPN local originators no longer treat a Type 2
  received from a PE on the same Ethernet Segment as a MAC mobility
  contender (RFC 7432 §15, RFC 9721 §6.4). The received ESI was discarded
  when the remote contender views were built, so on an all-active multihomed
  pair each PE raised its MAC Mobility sequence against the other's
  advertisement of the same locally learned MAC or MAC/IP and counted the
  echo toward `evpn_duplicate_mac_moves_total`; enough echoes inside the
  duplicate-MAC window could quarantine a legitimately multihomed MAC from
  peer traffic alone. A route whose ESI equals the VNI's own non-zero ESI is
  now dropped from the contender views alongside self-originated routes, so
  it neither raises the local sequence nor counts as a move. Routes with a
  different or zero ESI are contenders as before, and the receive-side
  tiebreak is unchanged.

- Correct MRT Add-Path entry ordering to Peer Index, Originated Time, then
  Path Identifier, and use subtype 10 for IPv6 unicast. Snapshot encoders,
  the reader, and the CLI MRT adapter now follow RFC 8050; subtype 9 is
  treated as unsupported IPv4 multicast. The CLI adapter also rejects
  trailing bytes after a RIB record's declared entries without emitting
  a partial snapshot. Legacy non-Add-Path encoding is unchanged.

- EVPN Linux route withdrawal treats an already-absent kernel route as
  successfully removed, including single-path and ECMP IP-VRF routes. This
  clears owned state instead of retrying the deletion indefinitely.

- Unicast CLI JSON now includes AGGREGATOR and ATOMIC_AGGREGATE when present,
  including best-route and candidate rows in best-path explanations. Routes
  without either attribute retain their existing JSON shape.

- `rbgp neighbor` rejects malformed addresses before connecting, including
  accidental `neighbor list` invocations. Valid scoped IPv6 peer addresses
  remain supported. Help and man pages now distinguish parser/usage exit `2`
  from argument-validation and execution exit `1`, preserving detailed
  per-command exit codes.

- `rbgp top` honors `--no-color` and the presence of `NO_COLOR` with a
  monochrome theme that preserves bold emphasis and selection markers.

- Local EVPN Type 2 consumption now requires a matching instance VNI and
  Route Target, Ethernet Tag 0, and a nonlocal next hop before forwarding,
  mobility, duplicate accounting, or Type 5 gateway-IP recursion. Global RIB
  retention and reflection are unchanged.

- Scope EVPN EAD-per-EVI alias and single-active backup selection to the
  local VNI as well as ESI and Ethernet Tag. Local EAD consumption now
  requires a matching Route Target and zero Ethernet Tag, including Type 5
  ESI overlay resolution. The backup-window gauge counts each VNI separately.

- Bound configured policy chains to 1,000,000 structural IR nodes across
  `.rpol` and TOML members, including legacy inline policies and implicit
  GSHUT/BLACKHOLE tails. Reject oversized candidates before installation;
  `compile_rpol` enforces the same cap when composing zero-parameter policies.

- `rustbgpd --check` and `--check --strict` validate TLS credential content
  through the same staging path as startup, rejecting invalid certificates,
  keys, client CA bundles, and mismatched cert/key pairs before reporting
  success. Neither mode binds listeners.

- Rejected native gRPC TLS handshakes now increment
  `bgp_grpc_tls_handshake_failures_total{reason}`, including handshake timeouts.
  Fixed reason labels distinguish missing, expired, not-yet-valid, untrusted,
  and other invalid client certificates from other TLS or transport failures.
  Request authorization counters continue to count RPC decisions only.

### Documentation

- Publish a descriptive raw bridge event-skew receipt across six pinned Jammy
  Linux 5.15 and Noble Linux 6.8 profile tuples. All 24,000 measured pairs
  completed FDB-first. One run per tuple provides no variance, bound, kernel
  regression, acceptance, or production-behavior claim.

- Publish the current v0.68.0 benchmark evidence bundle: exact-release
  cross-stack import/convergence, exact-source high-N route-server and RIB
  memory results, exact-release FIB and Enhanced Route Refresh refreshes, and
  source-equivalent IXP, route-server-1000, RR1000, and twelve-root IRR reload
  receipts with compact checksummed artifacts and explicit claim boundaries.

- Refresh the comparison matrix and GoBGP parity page against current
  upstream releases: GoBGP re-pinned to v4.9.0 (TCP-AO keychains, JSON
  logging by default), OpenBGPD credited for OpenMetrics output and its OCI
  image, BIRD's exporter-based Prometheus path, a defined looking-glass row,
  a dated latest-release row, and an "Other Rust implementations" section
  covering zebra-rs, Holo, and RustyBGP.

- Refresh standards pins: the ASPA conformance page, a dated ADR-0123
  amendment, rustdoc, and the M59 interop note follow
  draft-ietf-sidrops-aspa-verification-28 (new §5.1 prerequisite AS_PATH
  checks, §5.2–§5.7 renumbering; no verifier change); TCP-AO documentation
  states the mainline Linux 6.7 or downstream-backport requirement;
  RFC_NOTES records the non-automatic validation-state encoding boundary
  from draft-ietf-sidrops-avoid-rpki-state-in-bgp and RFC 9736; the
  rs-config-render README corrects the RTT-community refusal rationale.

- Root, neighbor, and RIB CLI help include practical inspection examples.
  The man page includes subcommand help footers, including examples and
  detailed exit codes. Contributor guidance defines verbs by operation
  semantics without renaming existing commands.

### Upgrade notes

- **VPNv4 IPv6 next hops:** VPNv4 peers advertise the additional receive
  capability on the next OPEN exchange, with no new configuration setting.
  A recipient without RFC 8950 tuple 1/128/2 no longer receives VPNv4 IPv6
  next-hop announcements; exact-export rejection also removes an older
  advertisement when an IPv4 next hop is replaced by an IPv6 next hop.

- **gRPC Unix socket paths:** the immediate parent must be effective-UID-owned,
  readable/searchable and writable by the daemon, and not group/world-writable.
  Paths must be absolute, have no symlink or `..` components, and use trusted
  root/effective-UID ancestors. Sticky ancestors such as `/tmp` are allowed
  only above a protected child directory; move `/tmp/name.sock` to a private
  directory. Linux `/proc/self/fd` must be available. Both the configured and
  descriptor-relative socket paths must fit the Unix socket pathname limit.
  Existing live listeners now cause startup failure instead of losing their
  socket. Token-protected UDS audit labels change from `uds`/`uds_owner` to
  `bearer_token`; permissions-only labels and supported group-sharing roles
  remain unchanged. See the [UDS path requirements](docs/reference/security.md#unix-socket-path-integrity).

- **SRv6 Prefix-SID structural validation:** malformed recognized L3/L2
  Service TLVs now withdraw the UPDATE's reachable routes while preserving
  the session when NLRI can be recovered. Unusable NLRI retains session reset;
  malformed snapshot entries fail admission. Generic Prefix-SID errors retain
  attribute-discard, and valid opaque reflection is unchanged. Embedders using
  prepared wire `0.20.0` can receive `DecodeError::MalformedSrv6ServiceTlv`.

- **EVPN IP ownership sequence:** a newly learned local MAC/IP binding can
  now carry a higher MAC Mobility sequence when another eligible remote MAC
  advertises its IP. Existing higher local and same-segment peer sequences
  are preserved. Local activations wait for the first successful RIB snapshot
  and after a failed refresh; without the event subscription, they wait for
  the next successful scheduled poll. Prolonged query failure can fill the
  bounded deferred queue and backpressure further observations. This remains
  part of the EVPN alpha boundary and does not implement stale-entry probing
  or full duplicate-address resolution.

- **Same-segment EVPN sequence adoption:** locally owned MAC and MAC/IP
  advertisements can now advance to an eligible ES peer's higher sequence.
  Existing higher local sequences never decrease. Withdrawn, quarantined, or
  drained routes stay suppressed until normal local replay permits origination.
  A host learned only from the ES peer is still not originated locally.

- **Coverage thresholds require finite percentages from 0 through 100:**
  invalid `--coverage-min` values now exit 2 before loading the policy file.
  Previously, `NaN` and negative values could pass, while values above 100
  and positive infinity forced a coverage failure (exit 3). Valid percentages,
  including fractional and scientific notation, retain their existing results
  and diagnostic/test-failure precedence.

- **EVPN VXLAN import:** Type 2, Type 5, and EAD-per-EVI advertisements with
  explicit encapsulation sets lacking VXLAN no longer contribute local state.
  Check remote Encapsulation communities before upgrading; absent communities
  continue to use the configured VXLAN profile. See
  [encapsulation compatibility](docs/how-to/evpn-vtep-setup.md#vxlan-encapsulation-compatibility).

- **EVPN RPCs apply the configuration MAC and ESI grammar:** `AddEvpnRoute`,
  `DeleteEvpnRoute`, and `ClearDuplicateMacQuarantine` now parse `mac` and
  `router_mac` with the parser the configuration loader uses: exactly six
  colon-separated groups of exactly two hex digits. Requests carrying a
  one-digit group (`2:0:0:0:0:1`), a three-digit group
  (`00f:00:00:00:00:01`), or a signed group (`+2:+0:+0:+0:+0:+1`) are now
  refused with `INVALID_ARGUMENT`. `ListEthernetSegments` and
  `SetEthernetSegmentDrain` now refuse a signed ESI group
  (`+0:11:22:33:44:55:66:77:88:99`) the same way, and configuration load
  refuses the signed form for MAC and ESI fields, where it previously
  parsed. Clients that send canonical zero-padded MAC and ESI input are
  unaffected.
- **`TABLE_DUMP_V2` RIB-entry `MP_REACH_NLRI` decoding is shared:**
  warm-checkpoint loading now reads dumps whose RIB entries carry the full
  RFC 4760 `MP_REACH_NLRI` form, which it previously rejected as malformed.
  `rbgp diff snapshot from-mrt` now refuses (exit 2, nothing emitted) a RIB
  entry with octets trailing the next hop, which it previously ignored; such
  bytes were never part of a valid entry, so re-export the dump from its
  collector.
- **EVPN local port moves now re-advertise MAC+IP routes:** when a MAC that
  is advertised as MAC+IP moves between local bridge ports, peers receive one
  additional Type 2 per IP bound to that MAC, each carrying the incremented
  MAC Mobility sequence. Because such a move now counts as one duplicate-MAC
  move (rather than none), a multi-IP MAC that flaps between local ports
  reaches the `duplicate_mac_detection` threshold where it previously did
  not; a MAC learned with several pending IPs under remote contention now
  counts one move where it previously counted one per IP, so that shape trips
  suppression later than before.
- **Dead prefix-length ranges are now load errors:** a TOML policy prefix
  entry or an `.rpol` prefix-set member whose `le` is below the prefix length
  (`10.0.0.0/24 le 16`) or whose `ge` exceeds `le` (`10.0.0.0/24 ge 28 le 26`)
  is rejected at load. Such entries previously loaded and matched nothing.
  `.rpol` dataset snapshot files use the same grammar, so a snapshot holding
  such a line is a startup error at initial load and, on SIGHUP reload, keeps
  the prior generation with the existing refresh-failure WARN and counter.
  Remove or correct the entry; the effective policy does not change.
- **Neighbor and peer-group `md5_password` length is checked at load:** an
  empty password or one longer than 80 bytes is now a config error
  (`md5_password must be 1..=80 bytes`) instead of loading and then failing
  when the session or listener socket installs the key. Such a value never
  produced a working session; shorten or remove it.
- **Best-path selection can change after upgrade** between otherwise-equal
  paths from different peers: the lowest advertising BGP Identifier (or
  ORIGINATOR_ID) now decides before CLUSTER_LIST length and peer address,
  where previously peer address decided unless both routes carried
  ORIGINATOR_ID. Expect a one-time best-path change, and the corresponding
  withdraw/announce toward peers, for prefixes that tied down to the peer
  address. `rbgp rib --prefix <cidr> --explain` and BMP path marking report
  the new `lower_bgp_identifier` reason; `lower_originator_id` is retained
  for the both-ORIGINATOR_ID case.
- **EVPN best-path selection can change after upgrade** between
  otherwise-equal routes for the same EVPN key received from different
  peers: the lowest effective BGP Identifier (ORIGINATOR_ID, else the
  advertising peer's BGP Identifier) now decides before CLUSTER_LIST length,
  and a locally originated VTEP route no longer wins the identifier step by
  its `0.0.0.0` sentinel. Expect a one-time best-path change, and the
  corresponding withdraw/announce toward VTEP peers, for keys whose paths
  tied down to CLUSTER_LIST length across different identifiers. Pairs that
  include a locally originated route keep their prior outcome.
- Received `AS_PATH` attributes with more than 750 AS numbers and reachable
  NLRI are now treated as withdraw by default; without reachable NLRI, the
  session resets. Deployments that must relay arbitrarily long paths set
  `[global] max_as_path_length = 0` to keep the previous behavior.
- **Shipped systemd units are `Type=notify`:** `rustbgpd.service` and
  `rustbgpd@.service` now declare `Type=notify`, `NotifyAccess=main`,
  `WatchdogSec=5min`, and `TimeoutStartSec=10min`. A `.deb` or `.rpm`
  upgrade replaces both units under `/lib/systemd/system`, discarding local
  edits to those files, so keep customizations in an
  `/etc/systemd/system/rustbgpd.service.d/` drop-in. Deploy the unit and the
  binary together: a new binary under an old `Type=simple` unit behaves
  exactly as before, because systemd sets no `NOTIFY_SOCKET` and every
  notification is a no-op, but an old binary under the new unit never sends
  `READY=1`, so `systemctl start` blocks until `TimeoutStartSec` and the
  service is then killed and retried on a ten-minute loop. Opting out on a
  native unit requires all three of `Type=simple`, `NotifyAccess=none`, and
  `WatchdogSec=0`; the container unit already stays `Type=simple`.
- **Reconnect wait escalates after repeated NOTIFICATION teardowns:** a
  session that keeps falling to Idle because of a NOTIFICATION — sent,
  received, or an OPEN exchange that ends in one — now doubles its reconnect
  wait per consecutive failure instead of retrying at a fixed interval. At
  the `connect_retry_secs` default of 5 s the wait runs 5, 10, 20, 40, 80,
  160, and then 300 s, which is the cap. Monitoring and automation that
  assumed a worst case near `connect_retry_secs` must widen that
  expectation. The curve has no configuration knob:
  `rbgp neighbor <addr> enable` or an administrative reset clears the streak
  and retries immediately, and five minutes Established clears it on its
  own. TCP connection failures, the max-prefix latch, disable, and graceful
  shutdown keep their existing timing.
- **Config transactions accept unchanged external policy inputs:** a
  full-snapshot candidate that declares `[policy] rpol_files` or
  `[policy.datasets]` is no longer rejected on declaration alone. The
  planner records each declared external file's byte identity and admits the
  transaction when it matches the accepted snapshot, so plan, apply,
  commit-confirm, and rollback work again for `.rpol` and dataset
  deployments whose sources are unchanged on disk. Automation that treated
  the blanket rejection as the expected outcome now sees these transactions
  commit. Nothing that previously succeeded now fails: drift in a declared
  file, including a comment-only rewrite, a missing or unreadable file, and
  a rollback across an external content change all still reject without
  mutation, and gNMI Set full-snapshot candidates remain rejected whenever
  external inputs are present.
- **`rbgp neighbor` reports inbound prefix limits for existing bounds:** any
  peer already configured with `max_prefixes`, `max_prefixes_ipv4`, or
  `max_prefixes_ipv6` now carries an `inbound_prefix_limits[]` row per
  finite bound in the neighbor API, the `rbgp neighbor <addr>` detail
  output, and its JSON, and publishes `bgp_max_prefix_blocking{peer,scope}`
  at 0 for each of those bounds. No configuration change is required to see
  either. Consumers that parse the detail output or pin its JSON keys should
  accept the new section; the `block` and `warning` modes themselves stay
  off until `max_prefix_action` is set.
- **Shipped alert rules join peer identity:** the packaged
  `BgpSessionNotEstablished` rule now joins `bgp_peer_info`, so an alert for
  a peer that has an identity row carries `remote_asn`, `description`, and
  `peer_group` labels. Alertmanager matchers and silences keyed on the
  previous labels still match, but an explicit `group_by` list, grouping and
  deduplication behavior, or a notification template built on the old label
  set should be reviewed before adopting the refreshed rules. Keeping the
  previous rules changes nothing, and the rule's fallback arm still fires
  for peers without an identity row, including against an older daemon.
- **Route-server renders state `rs_control_communities`:**
  `rs-config-render` now writes `rs_control_communities` on every rendered
  member session. A site that configures none of the nine arouteserver
  control-community keys renders `false`, where the previously omitted key
  left the daemon default in force, so re-rendering an otherwise unchanged
  site turns off RFC 7947 section 2.3.2 and RFC 8195 control-community
  interpretation and scrubbing on those sessions. Re-render and diff before
  activating, then either accept the transparent behavior or declare the
  full nine-key matrix exactly as the daemon expands it. A partial or
  differing matrix, and any `add_noexport_to_*` or `add_noadvertise_to_*`
  community, now exit 2 naming the key; both rendered before. The IXP
  Manager render path is unchanged.
- **Route-server renders refuse more IRR community inputs:**
  `rs-config-render` now exits 2 on an `ext` form or a malformed value under
  `communities.route_validated_via_white_list`, and on any of arouteserver's
  four IRR result communities `origin_present_in_as_set`,
  `origin_not_present_in_as_set`, `prefix_present_in_as_set`, and
  `prefix_not_present_in_as_set`. All five were previously ignored and the
  site rendered. A site that declares the white-list tag community also
  gains a hygiene term scrubbing that tag on entry, whether or not it
  configures any white-list entry. Re-render before activating and remove
  the refused keys.
- **Route-server renders accept arouteserver max-prefix inputs:**
  `rs-config-render` previously exited 2 on arouteserver's default
  `max_prefix.count_rejected_routes: true` and on
  `max_prefix.action: block` or `warning`; those sites now render. The
  emitted bound is not equivalent: an effective `true` renders the
  pre-policy `max_prefixes_received_ipv4`/`_ipv6`, which count accepted and
  rejected prefixes before import policy, while `false` keeps the
  accepted-route `max_prefixes_ipv4`/`_ipv6`. Confirm the intended bound
  before activating. Every render receipt also gains the
  `max_prefixes_received_ipv4`, `max_prefixes_received_ipv6`,
  `max_prefix_action`, and `white_list_routes` client keys, so receipt diffs
  and schema consumers see new fields on unchanged sites.
- **EVPN all-active pairs stop ratcheting each other:** on multihomed
  deployments `evpn_duplicate_mac_moves_total` and the MAC Mobility
  sequences advertised for multihomed MACs drop, because a same-segment
  peer's advertisement no longer counts as a move or raises the local
  sequence. Re-baseline alerts keyed on that counter for multihomed VNIs;
  single-homed VNIs are unaffected.

- **MRT Add-Path snapshots and warm checkpoints:** regenerate historical
  Add-Path dumps, whose peer, time, and path-ID fields could be misread by
  external tools. Warm manifests now use format version 2 and reject all
  version-1 bundles before decoding, without automatic conversion. The next
  coordinated shutdown can replace an old checkpoint; the daemon still does
  not restore routes from these artifacts at boot.

- Lightweight native CLI reads now bound the complete RPC response to
  30 seconds per call or page, so stalled TCP or Unix-socket endpoints
  cannot hang scripts indefinitely. Doctor preserves successful evidence
  and marks timed-out sections incomplete, with a separate allowance for
  large effective-config exports. A failed health collection no longer
  leaves the system section marked collected.

- **EVPN local VTEP upgrades:** Type 2 routes with missing or mismatched RTs,
  or nonzero Ethernet Tags, no longer contribute local forwarding or mobility
  state. Check remote advertisements and configured `route_targets` before
  upgrading; see [local Type 2 import](docs/how-to/evpn-vtep-setup.md#local-type-2-import).

- **EVPN EAD import scope:** alias or backup paths previously admitted from
  another VNI, a nonmatching or missing Route Target, or a nonzero Ethernet
  Tag are removed from local forwarding intent. Check remote EAD labels and
  Route Targets if a path disappears after upgrading. Global EVPN RIB
  retention, reflection, and export are unchanged. The
  `evpn_single_active_backup_active` gauge may increase when multiple VNIs
  share an ESI and tag because each forwarding group is now counted.

- **Policy chain size:** chains exceeding 1,000,000 structural IR nodes now
  fail startup/reload validation or return `INVALID_ARGUMENT` on policy API
  mutations. Reduce repeated members or expanded policy structure before
  upgrading. Policy/term/action overhead and nested guards/value expressions
  count; shared set contents and unused definitions do not. Per-policy cost,
  runtime loop fuel, and trusted infallible Rust compilation APIs are unchanged.
  A reload's new definitions combined with its old chain references must also
  fit: shorten chains in a separate reload before loading larger definitions
  when that intermediate combination would exceed the cap.
  See [policy bounds](docs/reference/rpol-language.md#loops--for).

- **Policy language:** `default-action` is optional; existing `.rpol` files
  retain their behavior. Upgrade readers before adding the new declaration,
  since older releases reject its syntax. `default-action accept` continues
  the policy chain; `reject` affects only fallthrough and does not diagnose
  widened guards. Keep negative route assertions when adopting it.

## [0.68.0] — 2026-08-30

> **Release framing — broader control surfaces, faster route-server release.**
> v0.68 closes the externally reported gRPC address-family gap: neighbor and
> peer-group mutations now accept every family the configuration file supports.
> In the [fully reusable homogeneous-wire-profile receipt](docs/perf/artifacts/selection-deferral-release-v0680-2026-08/README.md),
> releasing 400,400 routes across 700 peers drops from a 53.613 s median to
> 0.811 s (about 66x);
> mixed profiles form separate cohorts or keep the exact per-member fallback.
> IPv6 link-local BFD, RPKI cache and validation APIs, structured NOTIFICATION
> telemetry, broader pinned interoperability, `rustbgpd-wire` 0.19.0,
> `rustbgpd-fsm` 0.6.0, and the first `rustbgpd-rpki` 0.1.0 publish alongside.

### Added

- M100 adds a hosted, proof-only 20-cell receiver differential for an exact
  `0xa0` Partial-flag corpus across released rustbgpd 0.67.0, BIRD 2.19.2,
  OpenBGPD 9.2, and FRR 10.3.1. MED, ORIGINATOR_ID, CLUSTER_LIST, MP_REACH,
  and MP_UNREACH outcomes are frozen as accept, same-session withdrawal,
  treat-as-withdraw, or reset with exact UPDATE bytes, route/survivor state,
  observer reconstruction, and ordered `3/4` notification/close/reconnect
  evidence. This adds no production, configuration, or default-behavior change.

- Hosted M85, M93, and M95 interop proofs now run against a shared,
  checksum-built BIRD 2.19.2 image. Each driver verifies the configured image
  and exact runtime before testing; the existing reflection/GR, required-family,
  and RFC 8212 contracts remain exact at 33/0, 8/0, and 31/0.

- M104 adds a hosted current-daemon sibling of the immutable M90
  ARouteServer filtering differential. It reuses the exact M90 site and
  11-route corpus while requiring a 23/23 context-ingestion proof and 74/0
  live verdict/session proof against ARouteServer 1.23.2, staged BIRD 2.19.2,
  GoBGP 4.8.0, and the exact checked-out rustbgpd image.

- Hosted M83 and M101 interop jobs now consume independently cached,
  checksum- and source-version-verified BIRD 2.19.2 and 3.3.2 archives from
  required same-run producers before building their images with dedicated
  Buildx cache scopes. Their Dockerfiles recheck staged bytes before extraction
  and retain a bounded three-attempt download only for cold local builds; the
  existing M43 BIRD 3.3.1 unavailable-upstream tolerance is unchanged.

- M103 adds a sibling hosted GoBGP 4.8.0 route-server differential without
  changing the historical M92 GoBGP 4.7 receipt. Exact normal 56/0 and
  missing-EoR 17/0 runs retain the baseline/mutant/restore contract while
  requiring raw 4.7/4.8 oracle equality after recursive deletion of only
  `age`; route records and trailer remain byte-identical under a separately
  versioned M103 golden.

- `rbgp doctor` warns on a narrowly evidenced first-session GTSM stall when
  effective TTL-security configuration and the authoritative administrative
  metric agree; established, stale, held, disabled, previously established,
  ambiguous, and unattributed peers remain silent.

- Single-hop asynchronous BFD now supports static IPv6 link-local neighbors.
  rustbgpd resolves the neighbor's required `interface` to a startup-pinned
  scope, transmits through the shared IPv6 socket with that scope, and accepts
  control packets only when kernel packet-info reports the same receive
  interface. Missing or unresolvable scopes fail startup before BFD sockets are
  prepared; global IPv4/IPv6 behavior and public BFD peer identity are
  unchanged.

- Decoded inbound and attempted outbound BGP NOTIFICATIONs now emit exactly one
  structured INFO record with peer, direction, outer code/subcode, and a human
  description. Hard Reset records retain outer Cease/9 and identify the valid
  inner error; optional shutdown communication is escaped to ASCII and bounded
  to 512 bytes, while malformed communication remains omitted and warned.

- `RpkiService.ListCaches` and `rbgp rpki caches` expose a bounded,
  deterministic inventory of configured RTR caches, connection state, and
  latest atomically accepted epoch. Accepted-empty tables remain distinguishable
  from initial, expired, and flushed state; responses cap at 256 rows with exact
  omission metadata, and the sensitive-read RPC remains outside narrow v1.

- `EvpnService.ListDuplicateMacQuarantines` and `rbgp evpn
  duplicate-mac-quarantines` expose the current duplicate-MAC local-origin
  quarantine set as one deterministic, key-only snapshot. Responses are capped
  at 4096 rows with exact omission metadata; the sensitive-read method remains
  outside the narrow v1 contract.

- `RpkiService.ValidateRouteOrigin` and `rbgp rpki validate <PREFIX>
  <ORIGIN_ASN>` provide a read-only, bounded explanation of one route-origin
  validation against the latest authoritative VRP snapshot. The complete-table
  verdict is independent of the 256-row diagnostic cap; effective covering
  VRPs are deterministic, report exact omission, retain AS0 rows without ever
  marking them authorizing, and the whole service remains outside the narrow
  v1 contract.

- M102 adds a hosted dual-stack route-server receipt with a digest-pinned
  OpenBGPD 9.2 member and FRR 10.3.1 control. Its exact 32/0 contract covers
  enforced role/family/four-octet-AS negotiation, bidirectional transparent
  routes with standard and Large Communities, independently reassembled raw
  OPEN and IPv4 UPDATE evidence, explicit import/export policy, all four
  directional-family withdrawals, and session continuity. Malformed Partial
  and AS_SET behavior remain outside this receipt.

- `bgp_dataplane_reconcile_planning_failures_total{actor,reason}` exposes
  bounded pre-kernel planning aborts for the general FIB and BLACKHOLE discard
  reconcilers. Each abort emits one structured warning while preserving the
  last successful status snapshot, ownership, unresolved/adoption bookkeeping,
  and kernel state; general-FIB shutdown cancellation is not counted.

- M101 adds a hosted three-node IPv4-unicast route-server receipt against
  checksum-built BIRD 3.3.2 and digest-pinned FRR 10.3.1. A BIRD-originated
  optional-transitive-partial type-40 attribute is pinned as the exact raw
  tuple `e0 28 01 00`; rustbgpd discards only that attribute, preserves the
  route and unrelated communities through post-policy Adj-RIB-In to FRR, and
  advances only the `attribute_discard` malformed-UPDATE disposition. The
  exact 27/0 receipt also covers import and member-scoped export policy
  controls, explain/advertised views, deterministic withdrawal, and stable
  sessions.

- The M86 OpenBGPD route-reflector receipt now pins the reviewed 9.1
  multi-platform image index. Hosted CI verifies its exact linux/amd64
  manifest and image-config digests, and the driver requires both sleeping
  clients to match the local pinned image and exact `OpenBGPD 9.1` runtime
  before either daemon starts. Its reflection, graceful-restart, timing, and
  exact 27/0 receipt remain unchanged.

- The M83 route-server multi-stack receipt now runs its incumbent members as
  checksum-pinned BIRD 2.19.2 and GoBGP 4.8.0 images plus manifest-pinned FRR
  10.7.0, with exact runtime version preflights before capture. Its AS_SET-only
  policy fixture and assertions 1–50 remain unchanged; a fresh local run
  completed the full 57/0 receipt.

- Process-global `bgp_sighup_reload_outcomes_total{outcome}` and
  `bgp_rib_policy_transition_total{outcome}` counters expose bounded terminal
  results without peer, path, configuration, or error-text labels. The
  overview dashboard groups SIGHUP results with config lifecycle activity and
  pins policy-transition outcomes beside the existing transition state and
  actor-duration panels.

- Active-primary session telemetry now exports the exact one-hot
  `bgp_peer_session_state{peer,interface,state}` FSM vector and
  `bgp_session_down_total{peer,interface,reason}`. The down counter records
  each Established epoch once under bounded local/remote notification,
  no-notification, transport-error, or defensive unknown reasons; collision
  candidates remain silent until promotion.

- The M99 FRR receipt now proves RFC 9072 extended OPEN framing at raw-byte
  level. One pinned FRR 10.3.1 process forces a small extended OPEN on one
  link while a second link stays classic; rustbgpd emits its exact 342-byte,
  307-capability-octet maximum production OPEN on the first and its exact
  49-byte classic OPEN on the second. Host tshark exports raw TCP payload,
  while an independent stream oracle permits identical retransmissions,
  rejects gaps or conflicts, consumes every type-2 parameter exactly, requires
  one OPEN per direction and no NOTIFICATION, and proves a non-empty common
  capability inventory on both Established sessions.

- The M16 FRR receipt now gates dual-stack LLGR in hosted interop CI. Exact
  two-route IPv4 and one-route IPv6 inventories cross fresh, GR-stale,
  LLGR-stale, and fresh states around one controlled restart; structured views
  pin both-family MP/GR/LLGR timer negotiation and EoR, while cumulative flap
  and GR-expiry counters each advance exactly once.

- The Enhanced Route Refresh 100k real-session receipt now applies always-on
  adjacent-operation ceilings to its actor-duration histogram: 25 ms for each
  accepted BoRR begin and 250 ms for EoRR or timeout completion. Every phase
  revalidates the exact accepted predecessor and baseline-relative actor counts;
  timed transitions advance exactly one operation while all other counts and
  sums remain unchanged, preventing cumulative averages from masking one slow
  operation.

- A runnable `rustbgpd-container.service` example now supervises the production
  image with Docker host networking, a fail-closed image selection, a
  root-owned state bind, and a read-only config bind. The root container drops
  all capabilities except `NET_BIND_SERVICE`; Docker gets the full 32-minute
  stop grace inside a 33-minute systemd margin, and reload maps to SIGHUP. The
  deployment guide now distinguishes Docker bridge low-port behavior from host
  networking and explains the uid 999 capability and state-owner traps.

- `bgp_session_lifecycle_source_dropped_total{reason}` exposes session state
  changes dropped before process-local, live, and durable event history. Its
  preinitialized `channel_full` and `channel_closed` series feed the shipped
  warning alert, which directs operators to resnapshot current neighbor state.

- Periodic BMP peer statistics now include RFC 9972 type 22 for exact counts of
  current pre-policy IPv4/IPv6-unicast Adj-RIB-In routes rejected by inbound
  policy. Rows are emitted only for negotiated families while rejected-route
  retention remains authoritative; disabled retention or any capacity eviction
  omits them rather than reporting a false lower bound. Path-aware retained
  identities keep the counts exact when Add-Path receive is negotiated.

- The M77 GoBGP 4.8.0 receipt now peer-proves VPNv6 graceful restart and
  long-lived graceful restart over the existing IPv4 sessions. Deterministic
  blue/red VPNv6 routes are retained stale without client churn, reconciled
  exactly at End-of-RIB after a selective re-injection, promoted with the
  LLGR_STALE community, and withdrawn exactly at LLGR expiry; the RR keeps its
  MPLS and IPv6 dataplanes untouched.

- The retained VPN RIB query campaign now gates all three full-run completion
  paths on its unchanged classifier while preserving advisory direct verifier
  use. Gated runs write the classification before returning a follow-up status
  and always recheck source, toolchain, affinity, and binary provenance first.

- `bench/compare-rib-memory.sh --fail-on-regression` turns the existing
  advisory RIB structural-memory comparison into a fixed fail-closed gate. A
  +5% or +32 MiB increase, or a missing base/head row, exits 1 only after the
  CSV, summary, and metadata record the result; the default invocation remains
  advisory.

- Periodic BMP peer statistics now include RFC 9972 types 35, 36, and 37 for
  exact post-policy Adj-RIB-In RPKI Invalid, Valid, and NotFound path counts per
  negotiated IPv4/IPv6-unicast family. The RIB maintains the gauges across
  insert, replacement, withdrawal, clear, and VRP-driven revalidation, so
  Add-Path identities remain exact. The rows are omitted until an authoritative
  VRP table is installed; negotiated families with an authoritative zero remain
  present.

- Nightly wire campaigns now seed all 12 targets, apply one reviewed BGP byte
  dictionary to the 11 binary targets, and carry a validated corpus forward on
  the `main` lineage. Restore happens in runner-temporary staging and accepts
  only the exact target layout, per-target input bounds, a matching SHA-256
  manifest, at most 20,000 files, and at most 16 MiB; a miss or cache-service
  outage falls back explicitly to tracked seeds, while invalid matched content
  stops before the campaign. Successful bounded runs seal a fresh bundle for
  the next nightly run, and hosted builders ship the same dictionary beside
  each applicable target.

- Route-server clients can configure `discard_path_attributes = [TYPE, ...]`
  on a neighbor or inherited peer group. Surviving decoded attributes are
  removed after RFC 7606 handling and route-safety checks but before import
  policy, explain caching, and RIB admission; pre-policy BMP retains the exact
  wire UPDATE. Effective-list changes purge-reset every static or accepted
  dynamic session generation, bypassing GR retention (RFC 8538 Hard Reset when
  Notification GR is negotiated), and
  `bgp_path_attribute_discarded_total{peer,type_code}` counts removed
  occurrences once per UPDATE.

- Periodic BMP peer statistics now include RFC 9972 post-policy Adj-RIB-In
  gauges: global type 20 and negotiated IPv4/IPv6-unicast family types 21 and
  23. These gauges are omitted when effective unicast Add-Path receive is active,
  because the current prefix counters intentionally deduplicate paths.

- The RIB memory harness now models the opposing costs of interned attribute
  container layouts at live-table-calibrated diversity and route-reflector
  fanout. Its pinned full campaign rejects an `Arc<[PathAttribute]>` migration
  that would add 17.7 MiB at 900k full RIB and 31.4 MiB at fanout, while the
  DHAT receipt sanitizer accepts both historical and provenance-rich bgperf2
  row schemas without admitting unbounded host identity.

- Prepare `rustbgpd-wire 0.19.0` and `rustbgpd-fsm 0.6.0` as the next paired
  standalone-library boundary. Wire adds observation and framing surfaces plus
  revised RFC 7606 handling without removing public items; FSM moves its
  exposed wire-type identity and adds the non-exhaustive
  `Event::AdministrativeReset` variant.

- Prepare `rustbgpd-rpki 0.1.0` for its first registry publish, with its current
  root and module API documented as the complete
  `0.1.x` compatibility boundary. The package includes a compiled origin
  validation example, an explicit Tokio/plain-TCP RTR boundary, and a
  registry-aware CI bootstrap that begins semver checking automatically once
  the first normal crates.io release is visible. Because no prior RPKI crate
  release exists, the initial line starts directly on `rustbgpd-wire 0.19.0`.

- `NeighborService.GetNeighborState` update-group comparisons now report
  `per_client_best` when two shared-staging group keys differ on the RFC 7947
  per-client-best axis; CLI human and JSON output use the same stable label.

- `bench/scale/compare-rrharness.sh --max-regression PCT` turns an unpinned
  rrharness comparison into a gated run: every rung — 1000-client rungs
  included — fails when head regresses by more than PCT percent
  (`parse_rrharness.py compare --max-regression`), and the receipt reports
  `regression-gate-passed` / `max-regression` instead of the advisory or
  pinned statuses it did not run under. (LAN-1316)

### Removed

- Remove the unused EVPN `mass_withdraw` tracker API; receive-side
  mass-withdraw remains the stateless, route-event-driven projection owned by
  the daemon dataplane supervisor.

- BMPv4 Path Marking TLV emission is temporarily removed because its draft
  type 5 assignment conflicts with the current Route Monitoring TLV registry.
  BMPv3 output is unaffected.

### Fixed

- Recognized optional non-transitive attributes now reject an invalid Partial
  flag. MED uses treat-as-withdraw; ORIGINATOR_ID and CLUSTER_LIST use
  attribute-discard on eBGP and treat-as-withdraw on iBGP. MP_REACH and
  MP_UNREACH retain their exact UPDATE `3/4` session-reset behavior. The policy
  is uniform rather than configurable and uses the existing malformed-UPDATE
  log and disposition metric.

- Outbound TCP connect failures now surface once per failed-connect episode
  instead of remaining below the default log level: a cold peer's first socket
  failure is INFO, the first failure after an Established epoch and the first
  internal connect-task failure are WARN, and subsequent retries remain DEBUG.
  Every retry still refreshes `last_error`, and a successful TCP connection
  re-arms visibility without changing the FSM or ConnectRetry cadence.

- The unpublished RIB crate no longer exposes unrestricted mutable Adj-RIB-In
  iteration. Its sole internal all-route mutation callback now maintains exact
  RPKI validation counts, preserving RFC 9972 BMP path-count rows and safe
  withdrawal after ASPA or future validation-state updates.

- `rbgp doctor` now requires every configured RPKI cache to have retained
  accepted complete End-of-Data readiness before reporting a healthy nonzero
  merged VRP table, while distinguishing not-ready caches from missing metric
  rows and keeping CLI-vantage connectivity probes separate.

- SIGHUP settlement fail-stop diagnostics now name the static reload step
  that fenced and whether an earlier effect was accepted. Non-SIGHUP owners
  report an explicit non-applicable step, while
  targets, configuration contents, and raw error text remain excluded.

- The July bgperf2 receipt and its documentation mirrors now preserve the raw
  historical rows without cross-daemon rankings. A fixed target order,
  sampler threads that continued polling across later cells, incomplete
  competitor build provenance, and an instrumented FRR build make the former
  margins and ratios unsupported; rustbgpd's fresh no-cache and release-only
  repeatability receipts remain valid.

- BMP per-collector queue loss now resets only the affected connection
  generation. A full or closed live fan-out queue closes that collector's TCP
  session without BMP Termination; the existing one-second retry reconnects,
  replays cached Peer Up state, and runs a fresh EoR-closed Loc-RIB dump when
  configured. Healthy collectors still receive the triggering event, and
  `bmp_collector_drops_total{phase="fan_out",reason}` records the reset trigger
  exactly once.

- Linux BLACKHOLE and general unicast FIB reconciliation now walks bounded,
  ordered Loc-RIB pages instead of retaining a second full route snapshot.
  Each pass has a 30-second planning ceiling and two-second query slices;
  daemon-owned keys missing from the provisional walk receive an exact current
  prefix check before removal. Route or peer-group churn freezes guarded new
  programming while safe exact cleanup continues, and incomplete planning
  leaves kernel, ownership, status, and replacement terminality unchanged.

- EVPN UPDATE decoding now reports unrecognized or unsupported typed NLRIs
  without dropping supported routes in the same MP attribute. One bounded
  debug record preserves each route type and count, while
  `bgp_evpn_nlri_discarded_total{peer}` exposes the aggregate without adding a
  route-type metric label; malformed framing remains a decode error.

- `/readyz` now checks peer-manager responsiveness with a constant-time actor
  ping instead of building a full peer inventory and querying every session.
  The mutation gate, RIB check, and shared 200 ms deadline are unchanged;
  `GetHealth` continues to return the detailed peer snapshot.

- Full-table blackhole and FIB RIB queries now share one two-second deadline
  across channel admission and reply, and cooperatively abandon Loc-RIB and
  ECMP materialization at bounded strides. An incomplete snapshot is dropped
  instead of reaching kernel reconciliation.

- Neighbor, peer-group, and policy gRPC mutations now mark a failed runtime
  change whose effects were fully compensated, distinguishing it from a
  rejection that made no change while preserving the original status code and
  error details. The response trailer and message warn that retrying can repeat
  transient runtime changes even though the staged persistent candidate was
  discarded.

- Tunnel Encapsulation and ATTR_SET attributes now receive bounded structural
  validation before opaque re-advertisement. Tunnel TLV/sub-TLV boundaries and
  ATTR_SET's Origin AS/embedded-attribute stream must be complete; embedded MP
  reachability attributes are rejected. The change adds no semantic decoding,
  and malformed input remains treat-as-withdraw.

- Plain eBGP export now removes non-transitive Extended Communities after
  export policy by default, while iBGP and transparent route-server-client
  sessions preserve them. A peer-group-inheritable
  `send_non_transitive_extended_communities` opt-in permits deliberate export
  across an AS boundary; normal and Partial attribute forms remain distinct.

- BMPv4 Route Monitoring now follows draft-ietf-grow-bmp-tlv-21's registry:
  Group=1, VRF/Table Name=2, Stateless Parsing=3, BGP Message=4, Sequence
  Number=5, Extended Flags=6, and Timestamp=7. BMPv3 remains byte-identical.

- Validation-cache and generated-dataset refreshes now distinguish a departed
  or non-Established session from a timed-out state query. Ambiguous queries
  fail the refresh and retain the pending import or export work for a later
  policy replay; RFC 8212 preflight and clean-convergence cohort selection use
  the same closed three-way outcome model. Periodic BMP statistics use that
  distinction too: a timed-out snapshot is counted and logged as
  `state_query_timeout`, not silently treated as a departed peer.

- The nightly and hosted wire fuzz campaigns now exercise complete BGP
  messages through the 65,535-byte RFC 8654 limit and UPDATE bodies through
  the corresponding 65,516-byte framing boundary instead of stopping at the
  legacy 4,096-byte ceiling. ROUTE-REFRESH bodies use that same extended
  framing boundary, while pre-negotiation OPEN bodies retain their exact
  4,077-byte legacy boundary.

- Neighbor and peer-group gRPC mutations now accept every address family
  supported by the configuration file, and read responses emit the same
  canonical vocabulary. BGP-LS remains `linkstate` / `linkstate_vpn` on
  configuration and operator surfaces while existing `bgpls` metric labels
  remain unchanged.

- Policy mutation preflight failures now preserve `NOT_FOUND`, `INVALID_ARGUMENT`, and
  `FAILED_PRECONDITION` while retaining the closed `policy_preflight_rejected` diagnostic.

- Canonical and Partial community and Only-to-Customer attributes now receive
  the same value-based treatment in consumers and interoperability fixtures.

- Settlement-owned live policy changes no longer treat one missed 100 ms
  session-state reply as session loss. A timed-out query retries at most once
  inside one shared two-second clean-state window; a confirmed non-Established
  state, a departed session task, or retry exhaustion compensates the change
  instead of committing uncertain state.

- Policy compensation now registers one exact rollback-only RIB batch before
  issuing Route Refresh. The batch rejects duplicate peers before mutation,
  restores in reverse application order, retains its late reply owner after a
  local timeout or caller cancellation, and clears retry debt only from ordered
  positive receipts. Settlement surfaces expose closed, secret-free policy
  failure codes while unprovable repair remains `KnownDivergence`.

- Collision registration failback now retains one survivor-session-scoped
  inbound ROUTE-REFRESH request when its outbound channel is full and retries
  it through the existing bounded RIB resync cadence. Repeated requests
  coalesce, a newer registration or peer teardown reaps stale intent, and a
  closed matching channel is counted as terminal loss instead of spinning.

### Changed

- Eligible homogeneous route-server update groups now share unicast staging,
  encoding, and exact-probe work, including safe own-source exclusion and
  group-uniform OTC handling. In the [fully reusable homogeneous-wire-profile
  700-peer / 400,400-route receipt](docs/perf/artifacts/selection-deferral-release-v0680-2026-08/README.md),
  median release time fell from 53.613 s to 0.811 s (about 66x). Mixed wire
  profiles form separate compatible cohorts; other ineligible cases retain
  the exact per-member fallback for source flips, lanes, withdrawals, export
  rejection, and prefix-limit filtering.

- The IXP comparator refresh now records OpenBGPD 9.2 at 700 clients and
  400,400 routes. Policy delivery improves from the 9.1 refresh's 244–251 s
  to 201–206 s, and 50-member re-announcement fan-out improves from
  21.1–21.6 s to 17.4–17.8 s. Repeated reconnects also expose 9.2's deliberate
  IdleHold pacing: after the fixed 10 s flap hold, rounds two and three wait
  about 20 s and 50 s before OPEN. The harness now retries only transport
  failures before peer OPEN inside its existing 120 s establishment window;
  BGP NOTIFICATION and decode failures remain immediate errors.

- The current cross-stack bgperf2 snapshot now measures rustbgpd v0.67.0,
  BIRD 2.19.2, FRR 10.7.0, and GoBGP 4.8.0 across five fleet shapes and four
  counterbalanced repetitions. Fresh pinned images and cell-scoped samplers
  replace the July campaign's fixed-order and build-provenance limitations;
  all 80 raw rows and the single disclosed incomplete cell are retained.

- `bmp_source_drops_total{peer,reason}` now also counts omitted periodic
  reports as `state_query_timeout`; the existing warning expression, severity,
  and timing are unchanged.
- Debug rendering of address families now uses the canonical public labels;
  unsupported or unconfigured known pairs use the `afi_N_safi_N` fallback.
- `bgp_outbound_route_drops_total` now counts only terminal outbound work loss;
  temporary collision-failback ROUTE-REFRESH saturation is retained and
  retried instead.

- Dependency resolution moves the dev-only MRT oracle from `bgpkit-parser`
  0.19.0 to 0.21.0, the wire crate's test-only direct `syn` requirement from
  major line 2 to 3, and locked `uuid` from 1.24.1 to 1.26.0. Other consumers
  retain their required `syn` lines; the parser and wire-test changes do not
  enter the shipped daemon dependency graph.

### Upgrade notes

- **BMPv4 collector migration:** Route Monitoring TLV type assignments changed
  from Group `4` to `1`, VRF/Table Name `5` to `2`, Stateless Parsing `6` to
  `3`, BGP Message `7` to `4`, Sequence Number `1` to `5`, Extended Flags `2`
  to `6`, and Timestamp `3` to `7`. Upgrade BMPv4 collectors before rustbgpd,
  or temporarily configure the collector with `version = 3`; BMPv3 framing is
  byte-identical. Path Marking is not emitted until its draft receives a
  non-conflicting type, so consumers that require it must remain on the prior
  release or tolerate its absence.
- **BMP source-drop accounting:** `bmp_source_drops_total` adds the bounded
  `state_query_timeout` reason. It means one periodic report was omitted and
  will be retried on the next tick; `channel_full` and `channel_closed` mean a
  source-channel event or report was lost. The shipped warning rule's
  expression, severity, and timing are unchanged, and an increment alone does
  not prove Route Monitoring divergence or a reset; use
  `bmp_stream_diverged` as the authoritative divergence signal.
- **Plain eBGP export default:** non-transitive Extended Communities are now
  filtered after export policy on plain eBGP sessions. iBGP and transparent
  route-server-client sessions are unaffected. Set the peer-group-inheritable
  `send_non_transitive_extended_communities = true` only when deliberate
  propagation across the AS boundary is required.
- **Policy mutation errors:** preflight failures that were formerly collapsed
  to gRPC `INTERNAL` now retain `NOT_FOUND`, `INVALID_ARGUMENT`, or
  `FAILED_PRECONDITION` as applicable. Clients should branch on the status code
  while continuing to use the stable `policy_preflight_rejected` diagnostic.
- **Compensated mutation errors:** a failed runtime mutation whose effects were
  fully repaired now prefixes its message with `runtime effects were fully
  compensated; retry may repeat transient runtime changes:` and adds the
  `rustbgpd-runtime-config-outcome: fully-compensated` response trailer. The
  original gRPC status code remains authoritative; retry may repeat transient
  runtime work even though the staged persistent candidate was discarded.
- **Address-family diagnostics:** old Debug-form family spellings in read-side
  diagnostics are replaced by canonical labels such as `ipv4_unicast`, with a
  `afi_N_safi_N` fallback for unsupported or unconfigured known pairs. This is
  display-only: no persisted configuration or stored value is rewritten during
  upgrade.
- **Opaque attribute validation:** malformed Tunnel Encapsulation (type 23) or
  ATTR_SET (type 128) attributes that were previously re-advertised opaquely
  now make affected NLRI treat-as-withdraw. Monitor
  `bgp_update_malformed_total{disposition="treat_as_withdraw"}` and correct the
  sending peer before retrying the route.
- **BLACKHOLE reconciliation:** bounded full-table planning can report
  `route_churn_deferred` while route churn prevents a stable
  snapshot. No install token is consumed and no new guarded route is installed;
  safe exact cleanup of stale daemon-owned entries may continue. Allow a later
  reconcile to retry after churn settles.
- **Outbound-drop alerting:** collision-failback ROUTE-REFRESH saturation is now
  retried and excluded from `bgp_outbound_route_drops_total`, so the unchanged
  critical alert may fire less often. An increment still means terminal
  outbound work loss; inspect the writer and peer, then refresh outbound if an
  advertised view was missed. The former inbound soft-reset advice no longer
  applies to this counter.
