### Upgrade notes

| If you use | Before upgrading from 0.90.4 | After each restart |
|---|---|---|
| [Route server](#route-servers) | Check `NO_ADVERTISE`, filters and limits | Compare member routes |
| [Route reflector](#route-reflectors-and-other-bgp-peers) | Check IPv6 hops and restart settings | Verify each family at clients |
| [FlowSpec controller](#flowspec-controllers) | Save rules and check both paths | Replay and verify both copies |
| [Every router, including packages](#every-router) | Run preflight and allow CS6 | Check version and peers |
| [RPKI or ASPA](#rpki-and-aspa) | Deny Invalid everywhere on 0.90.4 | Check caches and winners |
| [TCP-AO or MD5](#authentication-and-reloads) | Keep TTL security | Check active keys |
| [Envoy](#tls-proxies) | Set TLS groups and ALPN | Test `rbgp` |
| [MCP](#tls-proxies) | Save the old command and rename credential flags | Check the host can start MCP |
| [Python unicast example](#python-controller) | Preview the full list | Check leases |
| [Generated clients](#grpc-clients) | Update retries and fields | Restart paged reads |
| [JSON or text scripts](#cli-scripts) | Accept both formats | Verify totals and exits |
| [Alerts and dashboards](#alerts-and-dashboards) | Update queries | Check thresholds |
| [Config tools](#generated-configs) | Compare peers and filters | Check rejections |
| [Rust crates](#rust-crates) | Upgrade shared types together | No daemon action |

#### Act before the upgrade

##### Every router

- Before upgrading, save the package, configuration and referenced files.
  Finish pending transactions. Follow the [package instructions](../docs/how-to/deployment.md#package-upgrade-and-rollback)
  to unpack the new binaries and set `candidate_root`.
- While the old daemon runs, check the proposed configuration with the
  **new** binaries. Fix errors before stopping. Read warnings even on exit 0.
  For `rustbgpd@<handle>`, use `--runtime-state-dir /var/lib/rustbgpd/<handle>`
  and that instance's `activation/current/config.toml`. Pass its live endpoint
  before `doctor`, normally `--addr unix:///var/lib/rustbgpd/<handle>/grpc.sock`.
  ```sh
  sudo -u rustbgpd "$candidate_root/usr/bin/rustbgpd" --check --strict --runtime-state-dir /var/lib/rustbgpd /etc/rustbgpd/config.toml
  sudo -u rustbgpd "$candidate_root/usr/bin/rbgp" doctor --pre-upgrade /etc/rustbgpd/config.toml
  ```
- If you filter traffic by DSCP, allow CS6 on both IPv4 and IPv6 paths.
  BGP and BFD now request this marking. You cannot turn it off.
- Before a brief restart, complete your role's steps below. Check that the
  state disk is writable and has space. Stop one router at a time.
  ```sh
  sudo rbgp prepare-restart && sudo systemctl stop rustbgpd
  ```
- Stop within the preparation window. After the stop, sessions must come
  back within the neighbors' retention limits, which may be shorter.
  If preparation reports that the last start is unfinished, wait for
  route recovery before trying again.
- Debian and RPM packages do not restart the daemon. After replacing the
  package, start the service and check the running version and sessions.
  Verify routes at the peers before you stop the next router.
  ```sh
  sudo systemctl start rustbgpd
  sudo -u rustbgpd rbgp health
  sudo -u rustbgpd rbgp summary
  ```
- For gRPC tokens, use one line of printable ASCII. The daemon and clients
  also allow tabs.
- Replace `::` in `[[neighbors]].address` with the peer's IPv6 address.
- If you enable `honor_blackhole`, remove 8 (Communities) from
  `discard_path_attributes`, including in peer groups. The daemon now
  rejects this combination.
- In `.rpol` FlowSpec policies, use positive traffic rates in `0x8006` and
  `0x800c` communities. Zero discards matching traffic. Negative rates
  and NaN now fail validation.
- For offline checks, update the [JSON Schema](../docs/reference/configuration.md#editor-integration-json-schema).
  Strict checks exit 1 on any warning, including new
  [warnings about ineffective settings](../docs/reference/operations.md#config-validation).
- On iBGP peers and route-server clients, remove
  `send_non_transitive_extended_communities = true` and
  `accept_origin_validation_state = true`. Both settings now trigger warnings
  because these sessions ignore them.
- On iBGP peers, remove `interpret_rfc1997 = false` and
  `fast_external_failover = false`. These warnings apply only to iBGP.

##### RPKI and ASPA

- With validation caches, check imports **on every router before upgrading
  the first one**. By default, unicast selection now ignores validation.
  An Invalid route can beat a Valid route with lower `LOCAL_PREF`.
- On each eBGP import chain, put two separate `action = "deny"` rules before
  any permit. Match `match_rpki_validation = "invalid"` in one rule and
  `match_aspa_validation = "invalid"` in the other. Where caches can differ,
  add the origin rule on iBGP imports too.
- After adding the rules, reload every router and wait for imports to update.
  If a session lacks both Route Refresh and
  [complete retained input](../docs/reference/configuration.md#policy-integration),
  ask the peer to reannounce its routes or reconnect.
  ```sh
  rbgp reload
  ```
- On each router, read both policy checks even on exit 0. Omitting the iBGP
  rule still triggers a warning with shared caches. Check `rpki.vrp_table`
  before and after restart. Until caches load, the rules allow `not_found`
  origins and `unknown` ASPA paths.
  ```sh
  rbgp --json doctor
  ```
- If you originate routes, check `validation_state` on **all** local routes.
  Correct or withdraw Invalid routes at their source. They bypass import
  policy, and a list of best routes can hide them.
  ```sh
  rbgp rib received 0.0.0.0 -j
  ```
- Only if you need the [old ranking](../docs/reference/configuration.md#validation-states),
  set `rank_by_validation = true` under `[rpki]` at each upgrade. Restart
  to apply it. Match settings and caches across the AS. **Remove the key
  before rollback.** Version 0.90.4 rejects even `false`.

##### Route servers

- To keep withholding routes that senders mark `NO_ADVERTISE`, set
  `interpret_rfc1997 = true` on receiving clients or their group on 0.90.4.
  Otherwise the new default allows relay. This change resets sessions and
  withholds `NO_EXPORT` too. Use export policy to block routes selectively.
- For blackhole requests, `BLACKHOLE` alone allows relay. Check whether
  policy or `honor_blackhole` adds `NO_ADVERTISE`, which still blocks relay.
- With `next_hop_ownership = "strict_peer"`, check whether `max_prefixes`
  has room for more IPv6 routes. A link-local second next hop now passes
  when the global next hop matches the member's IPv6 session address.
- If you copied the example, update it **on 0.90.4**. Copy `outside-routing-table`
  and `reject-outside-routing-table` from [hygiene.rpol](../examples/route-server/hygiene.rpol).
  Insert `reject-outside-routing-table` after `reject-special-purpose` in `import_chain`.
- A member's `import_policy_chain` replaces the global chain. Remove the
  override or repeat all filters there, including `reject-long-prefixes`.
  Reload on 0.90.4.
  ```sh
  rbgp reload
  ```
- If you use the example filters, check which routes you will lose. They
  reject IPv4 prefixes shorter than /8, IPv6 prefixes shorter than /16 or
  outside `2000::/3`, multicast, 6to4 prefixes longer than /16 and 6bone.
- If export policy prepends an ASN, control communities now repeat the
  member's original leftmost ASN instead of the one the policy added.
  Remove any filter exceptions for the old path. Check `rs_control_prepend`:
  ```sh
  rbgp rib --prefix 198.51.100.0/24 advertised 192.0.2.1 --explain
  ```

##### Route reflectors and other BGP peers

- If you set next-hop self on IPv6 unicast exports to iBGP peers or route-server
  clients over IPv4, set `local_ipv6_nexthop`. Without it, the daemon now
  withdraws those routes. Look for `missing_ipv6_next_hop` in
  `bgp_exact_export_rejections_total`.
- For IPv6 transport, you can omit `local_ipv6_nexthop` with global or
  unique-local addresses. Link-local sessions need negotiated Link-Local
  Next Hop to use their address. Check dynamic peers, selective policies
  and `.rpol` chains by hand.
- If an IPv6 session carries IPv4 routes without Extended Next Hop,
  `set_next_hop = "self"` on import now keeps the peer's next hop even
  in the forwarding table. If other peers cannot reach it, specify an
  IPv4 address or set next-hop self on export to IPv4 sessions.
- Ask peers to replace next hops that point back to this router. All families
  now withdraw such routes unless both session endpoints have the same address.
  Check the local session address, `listen_addresses` and `local_ipv6_nexthop`,
  even for the second address in an IPv6 pair.
- To investigate missing unicast routes, look for `local_next_hop` or
  `multicast_destination` in the rejected routes for the sending peer:
  ```sh
  rbgp rib received 192.0.2.1 --rejected
  ```
- With ORF, an invalid length range in `REMOVE` clears the family's filter.
  Check export policy, which still applies. A `DEFER` without an accepted
  filter type no longer triggers replay.
- In `.rpol`, if a term sets the next hop to `self` or IPv6 and then to
  IPv4, the first setting now applies to IPv6 unicast. Keep both settings
  if you want that result.
- Rerun tests for raw route target or origin removal. They now match any
  encoding. Failures block `--check`, but prevent startup and reload only
  with `require_passing_tests = true`.
  ```sh
  rbgp policy check policy.rpol
  ```
- After changing export policy, wait for `converged`, then verify receipt
  at the peer. At 10,000 or more unicast routes, peers outside update groups
  can receive changes in [pages](../docs/reference/rib-lifecycle.md#policy-or-config-change).
  Newly denied routes can remain while Route Refresh waits.
  ```sh
  rbgp config last-reload
  ```
- If you rely on [GR or LLGR](../docs/reference/rfc-notes.md#all-gr-families-retained),
  check each family's Forwarding State bits. A clear bit on reconnect now
  removes stale routes for that mode. On FRR, use `bgp graceful-restart preserve-fw-state`
  only if forwarding survives the restart.
- For dynamic peers, size `burst` and `rate_per_minute` for reconnects.
  Attempts now count even while a replacement connection waits.
- For alerts and BIRD's `disable after cease`, expect 6/3 for removal and
  6/2 for disabling a peer. Notification GR wraps both in 6/9. Rebuilding
  a static session sends 6/6 without a wrapper.

##### FlowSpec controllers

- Keep desired rules outside the daemon for replay.
- `ListFlowSpecRoutes` now returns the first 100 rows at most when you omit
  `page_size` or send zero, so follow `next_page_token` until it is empty.
  If the walk returns `ABORTED`, discard the partial result and start again.
- Omit rules with incompatible headers when replaying saved FlowSpec intent.
  Plain, leased and guarded adds now return `INVALID_ARGUMENT` for ICMP
  with ports or TCP flags and for conflicting protocol or fragment tests.
  You can still delete an old rule by its saved key. Splitting it into
  separate rules can make previously inactive filters match traffic.
  This check does not apply to routes learned from neighbors.
- In `AddFlowSpecRequest.actions`, set a supported action in each entry.
  Unknown or unset actions return `INVALID_ARGUMENT` with the index.
  Empty lists still work.
- Before [restarting one controller](../docs/reference/operations.md#restart-one-of-two-flowspec-controllers),
  check both paths and actions at the receiver. Keep renewing the other
  controller's leases. Do not rely on `gshut` to move an iBGP rule.
- After upgrade **or rollback**, replay the rules. For leased rules, use
  `AddLeasedFlowSpec` and renew the returned generation. Check
  [outcomes and view acknowledgements](../docs/reference/v1-stable-contract.md#controller-upgrade-and-rollback).
  Verify both copies at the receiver before you stop the other controller.

##### Authentication and reloads

- To add the first TCP-AO key to an unauthenticated dynamic range, restart
  the daemon. A reload applies other edits but still allows unauthenticated
  sessions. Keep TTL security enabled through any later reloads until restart.
- To switch an existing range or its covered peers from MD5 to TCP-AO,
  restart with a group without `md5_password`. A reload rejects this change.
- If you replace MD5 peers with a **new** TCP-AO range, restart too.
  A reload can remove the old configuration without starting the range.
- When changing gRPC listener paths or roles, keep old files until restart.
  An unreadable old file or mismatched TLS key can leave all credentials
  unchanged while other edits apply. Check `grpc_credentials.reload`.
- Before a reload, [preview changes](../docs/reference/reload-matrix.md#how-to-verify-a-reload-before-applying).
  If you change the ASN, check EVPN and new `internal` peers again after
  restart. Previews use the running ASN.
  ```sh
  rustbgpd --diff new.toml /etc/rustbgpd/config.toml
  rbgp config plan new.toml
  ```
- If an edit conflicts with a setting that stays active until restart,
  apply both at restart. This includes disabling `honor_blackhole` to discard code 8.
- To reuse a FIB table for an IP-VRF, free it in one reload and assign it
  in the next. The first IP-VRF needs a restart. You can combine both edits then.
- If the daemon started without an L2VNI, remove one IP-VRF per reload.
  To remove several at once, restart.
- For dynamic peers, use SIGHUP for MD5, GTSM and range `remote_asn`
  changes. Verify the new settings on the next connection.

##### Generated configs

- If you [import configurations](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp),
  compare the generated peers and skipped entries before deployment.
  Previously skipped sessions can now appear.
- In import scripts, exit 2 means the importer wrote a file with warnings
  or skipped entries. Review the report. New warnings can change exit 0
  to 2. Newly supported settings can change 2 to 0 or produce a file
  instead of exit 3.
- On FRR imports, review `remote-as external`. The resulting configuration
  accepts any AS except your own.
- If FRR sets `route-reflector-client` only in inactive families, check the
  imported peer. The importer warns and leaves that setting off.
- For FRR `maximum-prefix` under `router bgp`, check the IPv4 unicast limit.
  A member with `restart` keeps the group's `warning-only` setting but loses
  the restart interval. Unlike FRR with `force`, this limit counts accepted
  routes only.
- For BIRD `graceful restart aware`, set `graceful_restart` by hand.
- If BIRD specifies only a keepalive time, set `hold_time` yourself.
- For BIRD peers without channels or with EVPN alone, set `families`
  or remove the peer. Otherwise the default families can start.
- For GoBGP `hold-time = 0`, verify that the OPEN offers 90 seconds
  as the importer assumes.
- GoBGP prefix limits now include rejected routes. If a replacement family
  inherits an unwanted limit, move the peer to another group to avoid shutdown.
- If you render IXP Manager data, check the v7.4 martian list even without
  registry filtering. It overrides registration and RPKI validity. Check IPv4
  prefixes shorter than /8, `200::/7`, `64:ff9b::/48` and 6to4 with private IPv4.
- With ARouteServer, check for IPv6 prefixes outside `2000::/3`.
  The renderer rejects them, including shorter prefixes that cover it.
- If IXP Manager activation exits 6 after refusing input, the renderer
  still owes IXP Manager a release notification. Keep the journal and
  fence. Use [the resume command](../docs/cookbook/ixp-manager-route-server.md#4-let-ixp-manager-drive-it)
  to retry that notification without activating again.
- Upgrade Birdwatcher with the renderer for reason 3 (`BOGON`) on new rejections.
- In Birdwatcher's `--grpc-addr`, replace HTTPS with a Unix socket or
  token-protected loopback HTTP. HTTPS now prevents startup.
- Without Birdwatcher aliases, `master` now includes both unicast families.
  On HTTP 403, raise `--max-routes` for `Number of routes` errors or
  `--max-scan-routes` for `Route scan` errors.

##### TLS proxies

- If you proxy `rbgp` or MCP, offer TLS 1.3 with X25519MLKEM768 or P-384.
  For Envoy, copy both `tls_params` and `alpn_protocols: [h2]` into the
  listener's `common_tls_context` from the [example](../examples/envoy-mtls/envoy.yaml).
- If you run `rustbgpd-mcp`, update the TLS and token flag names to match
  `rbgp`: `--tls-ca`, `--tls-cert`, `--tls-key`, `--tls-server-name`, and
  `--token-file`. The old `--grpc-tls-ca-file`, `--grpc-tls-cert-file`,
  `--grpc-tls-key-file`, `--grpc-tls-server-name`, and `--grpc-token-file`
  names are removed; using one exits with a usage error that names its
  replacement. `--grpc-addr` and the `RUSTBGPD_GRPC_*` environment variable
  names are unchanged. Save the old host configuration, then update it
  or regenerate it with `--print-config`. On rollback, restore the saved
  configuration. Version 0.90.4 rejects the new flags.

#### Change a script, query or client

##### CLI scripts

- With either daemon, `rbgp` 0.90.4 omits connection options from
  confirmation prompts. Repeat them when you run `config confirm` or
  `config abort` so you reach the same daemon. Before a rollback, preview
  the recorded row with `rbgp config diff --history N`. Row 0 is the
  newest snapshot, not necessarily the running configuration.

- If you check the exit code of `rbgp config diff CANDIDATE`, expect `1` when
  a dataset file differs from the entries in use, even if the TOML and the
  file paths have not changed.
- If you parse JSON, accept `rbgp-json/1.9` for version 1 and `rbgp-json/2.1`
  for version 2. Read `page_version.epoch` as a decimal string on VPN,
  labeled, RTC and `evpn best` listings.
- If you parse communities, expect strings on rejected routes, EVPN events
  and advertised or snapshot diffs. This includes large communities in diffs.
  On VPN, labeled and RTC routes, expect `NO_EXPORT` instead of `65535:65281`.
- If you read JSON events, parse one event per line. Empty listings now
  print nothing instead of `[]`.
- If your JSON parser rejects new fields, allow `enabled` on `gshut`,
  `peer_group` on `peer-group attach` and both `neighbor_tcp_ao_changed`
  and `dynamic_neighbor_tcp_ao_changed` in `reload_applied` for config diffs.
- If you track route counts, `rbgp health` and `GetHealth.total_routes`
  now count best routes in all families. For the old unicast total, use:
  ```promql
  sum by (instance) (bgp_rib_loc_prefixes{family=~"ipv4_unicast|ipv6_unicast"})
  ```
- In neighbor reports, use `prefixes_sent_by_family` for non-unicast
  counts. `prefixes_sent` still counts only unicast.
- In `rbgp neighbor` output, replace `Graceful Restart` with separate fields
  `GR When Peer Restarts` and `GR When We Restart`.
- In neighbor reports, check `stale` to detect a missing session update.
  Message totals can remain nonzero when the session stops responding.
- During restart recovery, `retention only` in `rbgp summary` and `Retained`
  in `rbgp top` mean the peer has no live session.
- If you parse link-local addresses, accept an interface suffix such as
  `fe80::1%eth0` in pre-policy listings, session events and advertised diffs.
- If a pre-policy listing fails, discard its partial output.
- In summaries and received-route listings, allow stderr notes about
  peers with only rejected routes even on success.
- For `config plan`, `apply` and `rollback`, parse `--json`. Text summaries
  list at most ten affected neighbors. Plans and diffs follow file order;
  reload logs can differ.
- If token rotation interrupts `rbgp reload`, check the last result with
  the new token before you send another signal.
  ```sh
  rbgp config last-reload
  ```
- If you parse Debian or RPM output, match both `rustbgpd package replaced`
  and `rustbgpd upgraded`. Rolling back to 0.90.4 prints the latter.
- On `rib add` and `rib delete`, remove any `--prefix` before the action.
- On `flowspec add` and `flowspec delete`, keep `--family` **after** the action.
- On EVPN commands other than listings, remove `--route-type`, `--neighbor`
  and `--rd` before the action. The CLI used to ignore these filters.
- On FlowSpec received or advertised, VPN, labeled and BGP-LS listings,
  pass `--family` only once. Giving it before and after the action exits 1.
- For CLI errors before connection, expect exit 64 for missing neighbor
  addresses or bad policy test directions and 1 for impossible event filters.
- If you automate [doctor](../docs/reference/operations.md#support-bundles-with-rbgp-doctor),
  distinguish failed checks (2), warnings alone (0) and command errors (1).
  Check configuration history, EVPN isolation and holds of at least two
  minutes after crashes or prefix limits.
- For `config_dir.writable`, check the directory even if the file is read-only.
- If you collect bundles, read the path from JSON `bundle`. With stdout
  closed, `doctor` exits 1 but reports the path on stderr. `--output`
  overwrites the named file. In `sections.crashes`, match `collected:`,
  `detected:` or `unavailable:`.
- During pre-upgrade checks, a new transaction can start between observations.
  Check the full time interval in the JSON report.
- For [short soaks](../tests/soak/README.md), allow the full sampling window.
  Exit 1 can mean too few samples to measure memory growth.

##### Python controller

- If you use the Python unicast example, install CPython 3.10 or later,
  reinstall the requirements and regenerate the client code. The example
  now requires gRPC 1.86.1.
- Replace `--prefix`, `--next-hop` and `--watch-seconds` with a dedicated
  owner and its [complete list](../examples/python-client/README.md#keep-routes-equal-to-a-desired-list)
  of `prefix` and `next_hop` pairs. Keep your connection options. Preview
  the changes first, for example over a local socket:
  ```sh
  python controller.py --target unix:///var/lib/rustbgpd/grpc.sock \
    --owner my-controller --desired /etc/controller/routes.json --dry-run
  ```
- Before removing `--dry-run`, check for deletions. The controller now
  runs continuously and deletes owned routes missing from the list.
- With `--once`, the controller exits after one pass. Routes remain until
  the lease expires, by default after 60 seconds without renewal.

##### gRPC clients

- In [retry rules](../docs/reference/api.md#error-taxonomy), expect `UNAVAILABLE`
  for busy sessions, RIB or replay queues, shutdown, incomplete neighbor
  registration and configured caches awaiting data. Look for `CONFIG_RETRY_LATER`
  on plan/apply and `policy_preflight_busy` on policy edits.
- Retry `ReplayOutbound` if it could not start within five seconds.
  The collector's view may be empty.
- If `SetGracefulShutdown` returns `UNAVAILABLE` because a session was
  busy, the daemon kept the setting. Repeat the call to apply it now.
- If `ResetNeighbor` fails, check whether it closed a pending connection.
- On `FAILED_PRECONDITION`, read the reason. Retry advertised-route reads
  after a peer finishes catching up. A policy change blocked by missing
  Route Refresh needs operator action.
- In policy edits, handle `NOT_FOUND` for undefined neighbor sets.
- In `ListInjectionLeases`, handle `INVALID_ARGUMENT` for a malformed
  `owner`. The old daemon returned an empty list.
- On configuration errors, check `ErrorInfo` for a pending transaction.
- On FIB errors, `rustbgpd-runtime-config-outcome: fully-compensated`
  means the daemon reversed the kernel change.
- For a link-local peer known only to the RIB, include the correct interface.
  A route lookup with no match now returns an empty list on that interface
  and `NOT_FOUND` on another.
- If you support older daemons, fall back to unary configuration calls
  only for `UNIMPLEMENTED` with no message or details.
- For `ListRejectedRoutes`, discard tokens saved before upgrading.
  On `ABORTED` with `WALK_INVALIDATED`, discard all pages and restart
  without a token.
- If a peer negotiated Add-Path send for VPN or labeled routes, single-path
  export explanations now fail. List advertised paths instead. Without
  Add-Path send, the CLI omits the `Adv-PathID` column.
  ```sh
  rbgp rib vpn advertised 192.0.2.1
  rbgp rib labeled advertised 192.0.2.1
  ```
- In `ListPathExportDispositions`, wait for `outbound_resync` to clear.
  Read the injected path's `explain_code`, `detail` and `deny_validation`
  instead of `per_client_*` summaries.
- In `ExplainAdvertisedRoute`, a missing `prefix_admission` field does
  not prove the peer's prefix limit allowed the route.
- When regenerating `SighupReloadRecord`, replace `applied_count` and
  `unapplied_count` with `applied_total` and `unapplied_total` (JSON
  `appliedTotal` and `unappliedTotal`). In Java, use `getAppliedTotal()`.
  `getAppliedCount()` counts at most 32 listed entries. CLI keys stay the same.
- When regenerating `rustbgpd_dialout.proto`, drop the Go `M` mapping.
  Import `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1` as
  `gnmidialoutv1`. Java now generates separate classes in `com.rustbgpd.gnmi_dialout.v1`.
- In [MCP](../docs/how-to/mcp-server.md) explanations, accept strings such
  as `65000:1`, `RT:65000:100` and `NO_EXPORT` instead of numbers.
- In MCP peer lists, expect `stale` instead of `idle` for unresponsive peers.
- For MCP `routes_advertised` to count all families, upgrade both server and daemon.
- In MCP rejected routes, check `truncated_by_limit`. The default limit
  is 100 and the maximum is 1,000.

##### Events and logs

- In `SESSION_STATE_CHANGED`, an empty `old_state` means a connection
  became the primary session. Read `new_state` as its current state.
  Match `session_role="primary"` from then on. gNMI ignores candidates.
- Before counting a flap, check the `SESSION_LOST` reason. Removal,
  replacement, release of a disabled dynamic peer, crashes, stop timeouts,
  failed TCP-AO changes and full dampening tables can all end sessions.
- For send-hold expiry, look for code 8, subcode 0 in `SESSION_LOST`
  rather than among sent NOTIFICATIONs.
- For policy changes, do not sum `PolicyEvent.affected_peer_count` across
  edits. A peer can appear more than once. A `generation` reload counts
  former users too. A `sequential` reload counts peers at each step.
- In BFD and FIB watches, `event bridge lagged` means loss before distribution.
  `event stream lagged` means a slow reader. `missed_count` includes filtered events.
- In [audit logs](../docs/reference/operations.md#grpc-audit-and-resource-guardrails),
  parse `request_summary` even for failed changes. Expect separate fields
  like `peer=fe80::1 interface=eth0`. Values can contain quoted spaces.
  Chain names escape commas and backslashes. Do not split on spaces.
- In restart alerts, match `peer did not preserve`. For retention ending
  without an End-of-RIB marker, match `graceful restart retention ended without End-of-RIB`
  or `LLGR retention ended without End-of-RIB` instead of `peer down during`.

##### Rust crates

- If your application shares types across crates, upgrade
  [wire to 0.31.0](../crates/wire/CHANGELOG.md), [fsm to 0.18.0](../crates/fsm/CHANGELOG.md)
  and [rpki to 0.13.0](../crates/rpki/CHANGELOG.md) together. Follow the linked
  API changes, use fallible encoders and enable the Tokio features you need.
- If you use `VrpManager`, replace `with_aspa_tx` with one channel carrying
  `ValidationTableUpdate`. Apply both tables together. Keep the previous
  table for each field that is `None`.

##### Alerts and dashboards

- If you use the shipped [dashboards and alerts](../docs/how-to/grafana.md#alert-rules),
  install the new files.
- If `MrtDumpStale` fires, check clock synchronization.
- Allow `other` in `bgp_notifications_received_total` (`code`, `subcode`),
  `bgp_update_malformed_causes_total` (`type_code`) and
  `bgp_evpn_nlri_discarded_by_type_total` (`route_type`). Replace filters
  for reserved or unassigned numbers with `other`, except for legacy
  Cease `6/0`. An unknown notification code sets both labels to `other`.
- For `bgp_rib_readiness_query_wait_seconds`, replace `seam="selection_release"`
  with `seam="route_selection"`. Leave the fallback cause unchanged.
  Match `RIB route selection stalled` in `/readyz` output.
- For `bgp_rpki_task_restarts_total`, replace `aspa_forwarder` with
  `vrp_forwarder`. It counts restarts for both tables. Remove log matches
  for `task=AspaForwarder`.
- To tell whether a session is up, use `bgp_peer_session_established`.
  [Peer metrics](../docs/reference/operations.md#key-metrics-to-watch) can now
  start at zero before the first session. Accept `peer="interface:NAME"`
  for neighbors discovered by interface.
- In EVPN queries, use `sum(...) or vector(0)` for missing series if you need zero.
- For EVPN duplicate MACs beyond 256 individual labels, include `mac="_other"`.
- If `bgp_blackhole_discard_active` reads zero, check for
  `ownership_state_unavailable`. The daemon may have lost its record of
  installed routes.
- For `BgpPolicyEvalErrors`, include failures shared by several neighbors.
  The daemon now counts each shared export failure once.
- Review thresholds for `bgp_exact_export_rejections_total` and
  `evpn_ip_vrf_observed_routes_filtered_total`. Both can rise faster.
- During paged reloads, more peers can stay pending through restart holds.
  A warning after 60 seconds need not mean progress stopped. If a full
  resync replaces a paged reload, pending time includes the reload.
- If a withdrawal or higher outbound limit frees space, expect slower
  growth in `bgp_outbound_prefix_blocked_total` and
  `bgp_policy_routes_total{direction="export"}`. Review alert thresholds.
- If you monitor sent NOTIFICATIONs, count them as queued. The counters
  and events do not prove delivery.
- If `BmpLocRibSourceDrops` fires with `reason="encode_error"`, check for a
  route too large to encode. The collector received a withdrawal instead.
- In metric queries, drop `evpn_es_auto_esi_state{state="unsupported"}` and
  `kind="policy_context"` on `bgp_rib_stale_session_message_ignored_total`.
  Neither series exists now.
- If you track `bgp_rib_paced_fallback_total{job="reload_build"}`, include
  peers outside update groups when interpreting the count.
- For UPDATEs with an incorrect inner length, look in
  `bgp_update_malformed_causes_total` for `disposition="session_reset"`,
  `reason="attribute_list"` and `type_code="none"`. EVPN and BGP-LS
  discard counters no longer include these routes.
