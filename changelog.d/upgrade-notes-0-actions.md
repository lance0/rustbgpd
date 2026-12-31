### Upgrade notes

| If you use | Before upgrading from 0.90.4 | After each restart |
|---|---|---|
| [Route server](#route-servers) | [Preflight](#every-router), `NO_ADVERTISE`, filters and limits | Compare member routes |
| [Route reflector](#route-reflectors-and-other-bgp-peers) | [Preflight](#every-router), IPv6 hops and restart settings | Verify each family at clients |
| [FlowSpec controller](#flowspec-controllers) | Save rules and check both paths | Replay and verify both copies |
| [Copied examples](#copied-examples) | Check import policy and listeners | Verify accepted routes |
| [Every router, including packages](#every-router) | Run preflight and allow CS6 | Check version and peers |
| [RPKI or ASPA](#rpki-and-aspa) | Deny Invalid everywhere on 0.90.4 | Check caches and winners |
| [TCP-AO or MD5](#authentication-and-reloads) | Keep TTL security | Check active keys |
| [Envoy](#tls-proxies) | Set TLS groups and ALPN | Test `rbgp` |
| [MCP](#mcp-clients) | Save the old command and rename credential flags | Check the host can start MCP |
| [Python unicast example](#python-controller) | Preview the full list | Check leases |
| [gRPC clients](#grpc-clients) | Check EVPN permissions, retries and fields | Restart paged reads |
| [CLI scripts](#cli-scripts) | Check flags and exit codes | Verify [JSON and text output](#output-parsers) |
| [Event and log consumers](#events-and-logs) | Update log filters | Check session reasons |
| [Alerts and dashboards](#alerts-and-dashboards) | Update queries | Check thresholds |
| [Config imports](#generated-configs) | Compare generated peers | Check families and limits |
| [Exchange tools](#exchange-tools) | Compare filters | Check rejections |
| [Rust crates](#rust-crates) | Upgrade shared types together | No daemon action |

#### Act before the upgrade

##### Every router

- Before upgrading, save the package, configuration and referenced files.
  Finish pending transactions. Follow the [package instructions](../docs/how-to/deployment.md#package-upgrade-and-rollback)
  to unpack the new binaries and set `candidate_root`.
- Read all applicable sections before stopping anything. Make the changes
  that need the old release first. Repeat preflight and save a fresh routing
  baseline after those changes.
- While the old daemon runs, check the proposed configuration with the
  **new** binaries. Fix errors before stopping. Read warnings even on exit 0.
  For `rustbgpd@<handle>`, use `--runtime-state-dir /var/lib/rustbgpd/<handle>`
  and that instance's `activation/current/config.toml`. Use the instance unit
  for every `systemctl` command and its endpoint for every live `rbgp` call,
  normally `--addr unix:///var/lib/rustbgpd/<handle>/grpc.sock` before the command.
  ```sh
  sudo -u rustbgpd "$candidate_root/usr/bin/rustbgpd" --check --strict --runtime-state-dir /var/lib/rustbgpd /etc/rustbgpd/config.toml
  sudo -u rustbgpd "$candidate_root/usr/bin/rbgp" doctor --pre-upgrade /etc/rustbgpd/config.toml
  ```
- Remove embedded NULs from link-local neighbor interface names.
- Stop or quiesce the daemon before offline migration, even for a dry run.
  If migration reports a size error, reduce the configuration and retry
  the dry run. Both the file and its normalized form must fit.
- Allow DSCP CS6 for BGP and BFD over IPv4 and IPv6.
- Before a brief restart, move traffic off kernel routes and verify the
  alternate path. Even if a peer keeps your advertisements, local routes
  can disappear at shutdown. Check that the state disk is writable and
  has space. Stop one router at a time.
  ```sh
  sudo -u rustbgpd rbgp prepare-restart
  ```
  If preparation fails, leave the service running. For unfinished recovery,
  wait and retry. Read **Keeps routes** for each peer: `no` means no
  retention. Allow time for dynamic peers to dial back. If you cannot
  reconnect in time, verify an alternate path or cancel preparation with
  `sudo -u rustbgpd rbgp prepare-restart --cancel`.
- Stop within five minutes of preparation. That deadline is separate from
  the peers' retention timers.
  ```sh
  sudo systemctl stop rustbgpd
  ```
  Require `systemctl is-active rustbgpd` to print `inactive` (exit 3).
  Repeat the [offline checks](../docs/how-to/deployment.md#upgrade) before installing.
- Give every `[[evpn_ip_vrfs]]` entry a distinct `rd`. Duplicate route
  distinguishers now fail `--check`, startup, reload planning and
  `ApplyEvpnRuntime`.
- On EVPN Linux dataplane hosts, check that L3 neighbor rows show `proto bgp`
  before restarting. A temporary IPv6 MTU drop on 0.90.4 could leave them
  without the stamp, and a restart then skips them. The new daemon retries the stamp
  once IPv6 recovers. See [known issues](../docs/reference/known-issues.md#resolved).
- Rebuild derived images on the new container for the glibc fix.
- After package replacement, check the unit's effective `ExecStart` and
  start it yourself. Verify the running version, sessions and routes at
  the peers before stopping the next router.
  ```sh
  sudo systemctl start rustbgpd
  sudo -u rustbgpd rbgp health
  sudo -u rustbgpd rbgp summary
  ```
- For tarball or source installs, grant the daemon write access to the
  config directory only if it must persist edits. SIGHUP needs read access.
- Use one line of printable ASCII for gRPC tokens.
- Replace `::` in `[[neighbors]].address` with the peer's IPv6 address.
- With `honor_blackhole`, remove 8 (Communities) from `discard_path_attributes`,
  including in peer groups.
- Limit `gr_eor_grace_time` to 4095 even in unused peer groups. Review
  static neighbors above 240 seconds before running `--check --strict`.
- Update the [JSON Schema](../docs/reference/configuration.md#editor-integration-json-schema).
  If you generate configs, preserve an omitted `ebgp_requires_policy`.
  Inserting `false` overrides the epoch 2 default of `true`.
  Strict checks exit 1 on [warnings](../docs/reference/operations.md#config-validation).
  On iBGP and route-server clients remove ineffective
  `send_non_transitive_extended_communities = true` and
  `accept_origin_validation_state = true`. On iBGP also remove
  `interpret_rfc1997 = false` and `fast_external_failover = false`.

##### RPKI and ASPA

- With validation caches, check imports **on every router before upgrading
  the first one**. By default, unicast selection now ignores validation.
  An Invalid route can beat a Valid route with lower `LOCAL_PREF`.
  On a receive-only collector that must archive Invalid routes, keep those
  observations and keep exports disabled. The denies below remove them.
- On routers that select paths for forwarding or export, put two separate
  `action = "deny"` rules on each eBGP import chain before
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
  rule still triggers a warning with shared caches. On an iBGP-only
  reflector the ASPA check can warn that no scope applies.
  **Before starting**, arrange for peers to hold back routes until
  `rbgp rpki caches` shows the expected data. Keep cache access open.
  Check `rpki.vrp_table` before and after restart. Until caches load,
  the rules allow `not_found` origins and `unknown` ASPA paths.
  ```sh
  rbgp --json doctor
  ```
- If you originate routes, check `validation_state` on **all** local routes.
  Correct or withdraw Invalid routes at their source. They bypass import
  policy, and a list of best routes can hide them.
  ```sh
  rbgp rib received 0.0.0.0 -j
  ```
- Check RTR v2 caches for ASPA records that name the customer as its own
  provider. The daemon rejects the whole transfer, including VRPs, with
  code 9. It keeps the previous data until expiry.
- With multiple ASPA caches, provider AS 0 appears only when no cache
  lists another provider. It means the customer has no providers.
- Only if you need the [old ranking](../docs/reference/configuration.md#validation-states),
  set `rank_by_validation = true` under `[rpki]` at each upgrade. Restart
  to apply it. Match settings and caches across the AS. **Remove the key
  before rollback.** Version 0.90.4 rejects even `false`.

##### Route servers

- If changing filters and `interpret_rfc1997`, reload and verify the
  filters below first, without changing session settings.
- To keep withholding routes that senders mark `NO_ADVERTISE`, set
  `interpret_rfc1997 = true` on receiving clients or their group on 0.90.4.
  The default `false` now allows relay. Enabling the setting withholds
  `NO_EXPORT` too. Use export policy to block routes selectively.
  Reload resets affected static sessions. **Arrange a reconnect for
  existing dynamic members** of a changed group. Until then they keep the
  old setting and any policy you changed with it, even after Route Refresh
  or a `converged` reload. Check `Interpret RFC 1997` in `rbgp neighbor PEER`
  and verify the filters at the members before upgrading.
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

- For `orr_vantage = "peer_address"` (alias `"peer-address"`), check each
  static client's address, including clients that inherit the setting. The
  derived vantage must not be unspecified (`0.0.0.0` or `::`), loopback
  (`127.0.0.0/8` or `::1`), or the reflector's router ID. To keep such a
  client's peering address, set `orr_vantage` on the neighbor or its peer
  group to a literal topology IP address instead of the sentinel.
- For IPv6 unicast next-hop self toward iBGP or route-server clients over
  IPv4, set `local_ipv6_nexthop` to prevent withdrawals. Check dynamic
  peers and `.rpol` too. Over IPv6, link-local sessions need negotiated
  Link-Local Next Hop to use their address.
- On IPv6 sessions carrying IPv4 without Extended Next Hop, import
  `set_next_hop = "self"` now keeps the received hop. If unreachable,
  specify an IPv4 address or set next-hop self on export to IPv4 peers.
- Ask peers to replace next hops pointing back to this router. Check both
  IPv6 hops against the local session address, `listen_addresses` and
  `local_ipv6_nexthop`. For missing routes check `local_next_hop` and
  `multicast_destination` in `rbgp rib received PEER --rejected`.
- Expect withdrawals for IPv4 routes from iBGP peers that omit NEXT_HOP
  and for unicast prefixes inside `224.0.0.0/4` or `ff00::/8`. The session
  stays up. On VPN and labeled withdrawals, nonzero reserved bits no
  longer reset the session. Only the named paths disappear.
- Check export policy if you rely on ORF. An invalid length range in
  `REMOVE` clears the family's filter. A `DEFER` with no accepted filter
  type no longer triggers replay. Request routes with a plain ROUTE-REFRESH
  or a negotiated `IMMEDIATE` ORF.
- Before restarting, check each `.rpol` entry file with the new `rbgp policy check`.
  Shorten import paths longer than eight edges, including paths through a
  shared file. Split expressions deeper than 128 levels, counting operators
  across precedence levels. The old parser could accept both cases.
- Review `.rpol` terms setting next hop to `self` or IPv6 then IPv4.
  The first setting now applies to IPv6 unicast. The extra family test
  counts toward policy size and evaluation limits. Simplify policies
  that exceed either limit. Rerun `rbgp policy check` for raw route
  target or origin removal, which now matches any encoding.
- After export policy or dataset changes, wait for `converged` in
  `rbgp config last-reload`, then verify receipt at the peer. On 0.90.4
  check VPN routes even if the reload already reports `converged`.
- For [GR or LLGR](../docs/reference/rfc-notes.md#all-gr-families-retained),
  check each family's Forwarding State bits. A clear bit on reconnect
  removes stale routes for that mode. Advertise preservation only if
  forwarding survives restart.
- Size dynamic `burst` and `rate_per_minute` for reconnects, including
  attempts while a replacement connection waits.
- For BIRD's `disable after cease` and alerts, expect removal 6/3 and
  disable 6/2 (wrapped in 6/9 with Notification GR), static rebuild 6/6.

##### FlowSpec controllers

- Keep desired rules outside the daemon for replay.
- Check for the older “redirect to next hop” draft before upgrading.
  For global and VPN FlowSpec, rustbgpd ignores the address in
  `MP_REACH_NLRI` and sends an empty next-hop field. Do not rely on
  that field to carry a redirect through the daemon.
- `ListFlowSpecRoutes` now returns the first 100 rows at most when you omit
  `page_size` or send zero, so follow `next_page_token` until it is empty.
  On `ABORTED`, discard the partial result and restart. After a daemon
  restart, also handle [invalid page tokens](#grpc-clients).
- Omit rules with incompatible headers when replaying saved FlowSpec intent.
  Plain, leased and guarded adds now return `INVALID_ARGUMENT` for ICMP
  with ports or TCP flags and for protocol or fragment tests that exclude
  a required transport header. Other contradictions can still pass.
  You can still delete an old rule by its saved key. Splitting it into
  separate rules can make previously inactive filters match traffic.
  This check does not apply to routes learned from neighbors.
- In `AddFlowSpecRequest.actions`, set a supported action in each entry.
  Unknown or unset actions return `INVALID_ARGUMENT` with the index.
  Empty lists still work.
- Replace `0x+1` with `0x01` in masks. Remove negative and NaN traffic
  rates from `.rpol` communities `0x8006` and `0x800c`. Zero discards traffic.
- Before [restarting one controller](../docs/reference/operations.md#restart-one-of-two-flowspec-controllers),
  check both paths and actions at the receiver. Withdraw the restarting
  controller's copy and verify the surviving action. Keep renewing the
  other controller's leases. Do not rely on `gshut` to move an iBGP rule.
- After upgrade **or rollback**, replay the rules. For leased rules, use
  `AddLeasedFlowSpec` and renew the returned generation. For guarded rules,
  obtain a fresh window and replay with `AddGuardedFlowSpec`. Schedule
  renewal from `lease_remaining_ms`, not the requested lease duration. Check
  [outcomes and view acknowledgements](../docs/reference/v1-stable-contract.md#controller-upgrade-and-rollback).
  Verify both copies at the receiver before you stop the other controller.

##### Authentication and reloads

- If a neighbor with a full table drops, wait a few seconds before
  reloading policy. As on 0.90.4, [unrelated updates can wait](../docs/reference/known-issues.md#open-issues)
  behind that reload even when `/readyz` responds.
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
  Read both results. `--diff` exits 1 for differences or a reload refusal
  and 2 if either config is unreadable or invalid.
  `config plan` exits 2 for committable changes and 3 for a rejected
  transaction. A transaction refusal alone does not rule out SIGHUP.
- If an edit conflicts with a setting that stays active until restart,
  apply both at restart. This includes disabling `honor_blackhole` to discard code 8.
- To reuse a FIB table for an IP-VRF, free it in one reload and assign it
  in the next. Restart to add the first L2VNI, `advertise_svi_mac` or
  IP-VRF if absent at startup.
- If the daemon started without an L2VNI, remove one IP-VRF per reload.
  To remove several at once, restart.
- For dynamic peers, use SIGHUP for MD5, GTSM and range `remote_asn`
  changes. Verify the new settings on the next connection.

##### Copied examples

- For send-only [FlowSpec controllers](../examples/flowspec-controller/config.toml),
  apply `reject-edge-routes` to imports from the border routers on 0.90.4
  before recording the baseline. Otherwise a matching rule with higher
  `LOCAL_PREF` can replace yours. On mixed-use
  routers, limit the deny chain to those send-only sessions.

- If you copied [ddos-mitigation](../examples/ddos-mitigation/config.toml),
  replace the permissive import chain and install `unicast-only.rpol`
  beside `config.toml`. Verify that only `BLACKHOLE` host routes pass
  and that FlowSpec rules do not.
- Check `ebgp_requires_policy = true` in copies of `hosting-provider`,
  `rr-evpn-fabric` and `evpn-vtep-leaf`. If changing it, check both eBGP
  policy directions and restart one host at a time on 0.90.4 first.
  Reload cannot change it. Preflight rejects a different live posture.
- Bind `route-collector` metrics to loopback unless you intend to expose
  them. Its observer socket cannot run `config diff` or `prepare-restart`.
  Arrange private operator access before the window. Do not give the
  looking glass operator privileges.

##### Generated configs

- If you [import configurations](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp),
  compare the generated peers and skipped entries before deployment.
  Previously skipped sessions can now appear.
- In import scripts, exit 2 means the importer wrote a file with warnings
  or skipped entries. Review the report. New warnings can change exit 0
  to 2. Newly supported settings can change 2 to 0 or produce a file
  instead of exit 3.
- Replace neighbor addresses `0.0.0.0` and `::` after import. The importer
  writes the file, then warns and exits 2 instead of 0.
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

##### Exchange tools

- Compare the next RFC 8950 render before deploying it. IPv6 blackhole
  rules no longer deny or change marked IPv4 routes.
- Before switching `rs-config-render`, check for a nonzero IPv4 router ID,
  usable peering addresses and member ASNs different from the server's.
  For ARouteServer, clear host bits in prefixes and check length bounds,
  even in unused IRR bundles. On refusal (exit 2), fix the input and render again.

- Check `--min-prefixes` against distinct rendered IRR entries. Duplicate
  lines now count once in the receipt and can put the next render below
  the minimum.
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
- Check for the same IPv6 link-local peer address on two interfaces.
  Birdwatcher returns HTTP 502 for the whole neighbor inventory, including
  requests for unrelated peers that use it. Use distinct addresses.
- In Birdwatcher's `--grpc-addr`, replace HTTPS with a Unix socket or
  token-protected loopback HTTP. HTTPS now prevents startup.
- Without Birdwatcher aliases, `master` now includes both unicast families.
  On HTTP 403, raise `--max-routes` for `Number of routes` errors or
  `--max-scan-routes` for `Route scan` errors.
- Parse space-separated `state_changed` timestamps in Birdwatcher.
  Count all families in `routes.exported`.

##### TLS proxies

- If you proxy `rbgp` or MCP, offer TLS 1.3 with X25519MLKEM768 or P-384.
  For Envoy, copy both `tls_params` and `alpn_protocols: [h2]` into the
  listener's `common_tls_context` from the [example](../examples/envoy-mtls/envoy.yaml).

##### MCP clients

- Save the 0.90.4 launch command for rollback. Replace `--grpc-tls-*-file`,
  `--grpc-tls-server-name` and `--grpc-token-file` with `--tls-ca`,
  `--tls-cert`, `--tls-key`, `--tls-server-name` and `--token-file`,
  or regenerate with `--print-config`. Keep `--grpc-addr`.
- In [MCP](../docs/how-to/mcp-server.md) explanations expect community
  strings such as `RT:65000:100` and `NO_EXPORT`. In peer lists expect
  `stale` instead of `idle` for unresponsive peers. Upgrade both server
  and daemon for `routes_advertised` to count all families.
- In import and export explanations, allow extra lines after the TOML
  decision. On `NOT_FOUND`, check `error.data.reason`
  when present. `NO_PATHS` means the requested view has no candidates.
- Check `truncated_by_limit` on rejected routes. Limit automatic retries
  to `error.data.retryable = true`. Fix TLS failures and wait for a
  shutting-down daemon to restart.

#### Change a script, query or client

##### CLI scripts

- Check shell variables before calling `rbgp`. Empty values now exit 64 for
  `--expected-runtime-snapshot-token` on `config plan` or `config rollback`,
  `--ip` on EVPN `add-mac-ip` or `delete-mac-ip`, the `rib received` peer,
  `--explain-peer`, `rib advertised --explain --rd` and
  `policy compare --replace`. Omit optional flags when you mean the default.
- With `rbgp` 0.90.4 repeat connection options on `config confirm` and
  `config abort`. Preview rollback with `rbgp config diff --history N`.
  If status shows an ID with no state, restart for recovery. Check the
  outcome before retrying a change after an oversized or incomplete reply.
- Handle exit 1 from `rbgp config diff` for dataset content changes even
  with identical TOML. Both it and `rustbgpd --diff` also exit 1 for
  reload refusals. Check for rejection before applying.
- If token rotation interrupts `rbgp reload`, check `rbgp config last-reload`
  with the new token before retrying.
- Remove `--prefix` before `rib add` or `rib delete`. Put `--family` after
  FlowSpec write actions. Pass it once on FlowSpec, VPN, labeled and BGP-LS
  listings. Remove `--route-type`, `--neighbor` and `--rd` before non-list
  EVPN actions.
- Choose either `--json` (`-j`) or `--json-lines`. Passing both now exits
  64 even on opposite sides of a subcommand.
- Expect exit 64 for missing neighbor addresses, `neighbor --wide` with an
  action, invalid policy test directions, EVPN types outside 1–6 and
  BGP-LS NLRI types outside 1–65535. Impossible event filters exit 1.
- With the new daemon, handle nonzero import explain exits with a disabled
  cache even for path ID 0. A new CLI against 0.90.4 can still exit 0.
  After an enhanced refresh ends or times out, treat `withdrawn` for an
  omitted path as a withdrawal, not an import policy denial.
- Validate the entire comparison snapshot. Even with `--neighbor`,
  malformed rows or conflicting peer ASNs elsewhere now make
  `rbgp diff advertised` exit 2 instead of 0 or 1.
- Treat exit 2 from `rbgp diff advertised` for LLGR-stale iBGP routes as
  incomparable. Retry after recovery. Don't expect eBGP `LOCAL_PREF` differences.
- Regenerate `from-bmp` snapshots if a global peer shares its address
  with an instance peer. Later global updates and withdrawals now count.
  A complete capture can now succeed instead of exiting 2. A newly visible
  malformed update can instead cause exit 2.
- On snapshot exit 2 check for incomplete BMP captures or peers without
  unicast. Give `rbgp diff snapshot from-mrt` a unicast-only `TABLE_DUMP_V2`:
  an unsupported RIB subtype now rejects the whole dump (exit 2).
  An unknown AS path segment type or an empty segment also stops
  `from-mrt` with exit 2 instead of producing a snapshot (exit 0).
  During [MRT checks](../docs/how-to/offline-import-check.md), a change in
  ASN width at a refresh marker starts a new session. `unmatched_peers` can
  include configured peers. For `rustbgpd --check-mrt`, handle exit 2 when
  no UPDATE matched a neighbor the checker could evaluate.
- Keep the local config that `rbgp doctor` discovers in a regular file.
  It skips named pipes. An explicit `--pre-upgrade CONFIG` still accepts
  a pipe or process substitution.
- For [doctor](../docs/reference/operations.md#support-bundles-with-rbgp-doctor),
  distinguish failed checks (2), warnings alone (0) and command errors (1).
  Collect bundles as the account that reads them. Regular output files
  and archive entries now use mode `0600`. To replace an existing regular
  `--output` file, the collector needs write access to its directory.
  Reopen the path to read the new bundle. Check format 2 bundles for
  policy, communities and identities before sharing. Review permissions
  on older bundles too.
- Check both default BGP listeners for port conflicts. Over a Unix socket,
  doctor warns instead of probing loopback unless it verifies a shared
  network namespace. On single-stack hosts it skips a missing loopback
  address if the other family works.

##### Output parsers

- Accept `rbgp-json/1.9` with `--json --json-version 1` and
  `rbgp-json/2.1` with `--json --json-version 2` on the respective commands.
  Read `page_version.epoch` as a decimal string on paged VPN, labeled
  and RTC listings (`--limit N`) and on `evpn best`.
- Parse community strings on rejected routes, EVPN events and diffs,
  including large communities in diffs. Accept `NO_EXPORT` instead of
  `65535:65281` on VPN, labeled and RTC routes.
- Parse JSON events one per line. Empty listings print nothing.
- Allow `enabled` on `gshut`, `peer_group` on `peer-group attach` and
  `neighbor_tcp_ao_changed` and `dynamic_neighbor_tcp_ao_changed` in
  `reload_applied`. More config history entries now identify the `principal`.
- In `prepare-restart` JSON, accept `is_dynamic` and `kernel_routes` on
  each neighbor. With an older daemon both are `null`, not `false`.
- In `rbgp rib --prefix PREFIX --explain --explain-peer PEER` text,
  expect `Adv-PathID` only with a positive Add-Path send maximum.
- For the old unicast-only `rbgp health` or `GetHealth.total_routes` count use:
  ```promql
  sum by (job, instance) (bgp_rib_loc_prefixes{family=~"ipv4_unicast|ipv6_unicast"})
  ```
- Read `prefixes_sent_by_family` for non-unicast. Check `stale`, not message
  totals, for missing session updates. Treat `retention only` in `summary`
  and `Retained` in `top` as no live session.
- In `rbgp neighbor` replace `Graceful Restart` with `GR When Peer Restarts`
  and `GR When We Restart`. Accept interface suffixes like `fe80::1%eth0`
  in pre-policy listings, session events and advertised diffs.
- Discard failed pre-policy listings. Allow stderr notes about rejected-only
  peers even on success.
- Parse `--json` for config plans, applies and rollbacks. Text lists at most
  ten affected neighbors. Read pending `config status` commands on stderr.
- Read the doctor bundle path from JSON `bundle` or stderr if stdout closed.
  Accept `collected:`, `detected:`, `skipped:` and `unavailable:` in
  `sections.crashes`. Check the full pre-upgrade observation interval.
- Match `rustbgpd package replaced` on upgrade and `rustbgpd upgraded`
  on rollback to 0.90.4.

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

- Before upgrading, check the [role and listener cap](../docs/reference/configuration.md#securitygrpc)
  for `EvpnService/ApplyEvpnRuntime`, including `validate_only`. Use an
  `operator` principal and a listener that permits `operator_only`.
  An `automation` principal gets `PERMISSION_DENIED` even on that listener.
- Update [retry rules](../docs/reference/api.md#error-taxonomy) for
  `UNAVAILABLE` on busy sessions, queues, registration, cache startup and
  shutdown. Check `CONFIG_RETRY_LATER` and `policy_preflight_busy`.
  Retry scoped peer reads after the startup roster loads if they return
  `UNAVAILABLE`. A missing peer can then return `NOT_FOUND`.
- In `GetNeighborState`, send `compare_interface` only with
  `compare_address`, even for an unbound interface-only neighbor.
  Drain or close each gNMI `ONCE` response stream. An open stream
  counts against the subscription limit.
- Retry `ReplayOutbound` if it could not start within five seconds.
  Repeat `SetGracefulShutdown` after a busy refusal: the daemon kept the setting.
  After failed `ResetNeighbor`, check for a closed pending connection.
- On `FAILED_PRECONDITION`, retry advertised reads after catch-up. Resolve
  missing Route Refresh before retrying policy changes. Handle `NOT_FOUND`
  for undefined neighbor sets.
- On `ExplainBestPath` `NOT_FOUND`, prefer `ErrorInfo.reason` over text
  (`PEER_NOT_REGISTERED` or `NO_PATHS`). Allow absent details on older daemons.
  Handle `CACHE_DISABLED` instead of `NOT_SEEN` in `ExplainImportPolicy`
  even with an explicit path ID, including zero.
- Handle `INVALID_ARGUMENT` for malformed `ListInjectionLeases` owners.
  Include the interface for link-local peer lookups.
- Check `ErrorInfo` for pending config changes. Treat FIB
  `rustbgpd-runtime-config-outcome: fully-compensated` as rolled back.
  Fall back to unary config calls only on empty, detail-free `UNIMPLEMENTED`.
- Discard old `ListRejectedRoutes` tokens. On `ABORTED` with
  `WALK_INVALIDATED`, discard all pages and start over. Do the same on
  `INVALID_ARGUMENT` if you sent the previous page's nonempty token with
  unchanged filters: a restart can invalidate it. On page one, fix the
  request instead.
- If you lost a confirmation reply, `NONE` after restart cannot tell you
  whether the change survived. Check `GetEffectiveConfig` and plan again
  before retrying.
- With VPN or labeled Add-Path send, list advertised paths instead of
  requesting single-path explanations. For `ListPathExportDispositions`
  wait out `outbound_resync` and read `explain_code`, `detail` and
  `deny_validation` instead of `per_client_*`. Never infer admission
  from absent `prefix_admission`.
- In `PrepareRestart` results treat missing per-peer `is_dynamic` and
  `kernel_routes` as unknown, not false.
- Regenerate `SighupReloadRecord` clients. Replace `applied_count` and
  `unapplied_count` with `applied_total` and `unapplied_total` (JSON:
  `appliedCount` and `unappliedCount` become `appliedTotal` and `unappliedTotal`).
  Use Java `getAppliedTotal()` for the total; `getAppliedCount()` counts
  listed entries only. CLI keys stay unchanged.
- For `rustbgpd_dialout.proto`, drop the Go `M` mapping. Import
  `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1` as
  `gnmidialoutv1`. Java now generates separate classes in `com.rustbgpd.gnmi_dialout.v1`.

##### Events and logs

- After each restart, [reconnect `WatchEvents`](../docs/reference/api.md#watch-unified-events)
  and wait for response headers before taking a fresh snapshot. Buffer
  events during the read. Start over on `STREAM_LAGGED` or stream closure.
- If a BMP collector misses a Loc-RIB change, expect a reconnect and a new
  dump. Other views on that connection start empty. Peer Down reason 2
  with FSM code 0 does not prove a BGP flap.
- In `SESSION_STATE_CHANGED`, an empty `old_state` means a connection
  became the primary session. Read `new_state` as its current state.
  Match `session_role="primary"` from then on. gNMI ignores candidates.
- Before counting a flap, check the `SESSION_LOST` reason. Removal,
  replacement, release of a disabled dynamic peer, crashes, stop timeouts,
  failed TCP-AO changes and full dampening tables can all end sessions.
- For send-hold expiry, match `8/0` in the `SESSION_LOST` reason, not
  sent NOTIFICATIONs.
- Include ERROR in panic alerts. Read `suppressed` when counting repeated
  log messages. For RIB refresh and End-of-RIB messages, include DEBUG.
- The new daemon ignores spaces around commas in `RUST_LOG`. On 0.90.4 they
  reject or misread the next directive, and a space before a non-ASCII
  character can stop startup; remove them before rolling back.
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
- For RPKI manager panic alerts matched on log text, also match
  `VRP manager observer panicked; keeping the applied state`.
  `bgp_rpki_task_restarts_total{task="vrp_manager"}` still counts them.

##### Rust crates

- If your application shares types across crates, upgrade
  [wire to 0.31.0](../crates/wire/CHANGELOG.md), [fsm to 0.18.0](../crates/fsm/CHANGELOG.md)
  and [rpki to 0.13.0](../crates/rpki/CHANGELOG.md) together. Follow the linked
  API changes, use fallible encoders and enable the Tokio features you need.
- With `UpdateMessage::try_build`, handle `EncodeError::ValueOutOfRange`
  for a unicast prefix of the wrong family, an IPv4 next hop under an
  IPv6 AFI or a second next hop the selected encoding cannot carry.
  `Capability::Unknown` equality now includes the reserved octet of
  an unrecognized multiprotocol capability.
- When inspecting invalid `NEXT_HOP` errors, read the full attribute in
  `UpdateError::data`, not just the address. Match malformed PMSI Tunnel
  attributes as `DecodeError::UpdateAttributeError`. RTC decoding now
  clears padding bits beyond the prefix length. Keep them zero on send.
- If you use `VrpManager`, replace `with_aspa_tx` with one channel carrying
  `ValidationTableUpdate`. Apply both tables together. Keep the previous
  table for each field that is `None`.

##### Alerts and dashboards

- Install the new [dashboards and alerts](../docs/how-to/grafana.md#alert-rules).
  Label scrape targets `continuous_leases="true"` for continuous leases,
  `flowspec_full_export="true"` for full FlowSpec export and `send_only="true"`
  to skip empty inbound table alerts.
  Wait for a successful scrape after each restart before checking series.
- If an injection lease owner is named `_other`, match
  `bgp_injection_lease_expiries_total{owner="literal:_other"}` for its
  individual series. Keep `owner="_other"` for the aggregate beyond
  the first 64 distinct owners to expire.
- Group `bgp_max_prefix_exceeded_total` by `family` and `stage` or combine
  old and new series for one alert per peer and scrape target:
  ```promql
  sum without (family, stage) (increase(bgp_max_prefix_exceeded_total[10m])) > 0
  ```
- Replace `bgp_sighup_reload_outcomes_total{outcome="coalesced"}` with
  `bgp_sighup_signals_coalesced_total`.
- Accept `other` for reserved and unassigned `code` and `subcode` in
  `bgp_notifications_received_total`, `type_code` in
  `bgp_update_malformed_causes_total` and `route_type` in
  `bgp_evpn_nlri_discarded_by_type_total`. Keep legacy Cease `6/0`.
- For `bgp_rib_readiness_query_wait_seconds`, replace `seam="selection_release"`
  with `seam="route_selection"`. Match `RIB route selection stalled` in `/readyz`.
- Replace `aspa_forwarder` with `vrp_forwarder` in `bgp_rpki_task_restarts_total`.
  Remove log matches for `task=AspaForwarder`.
- Use `bgp_peer_session_established` for session status, not the presence of
  peer metrics. Accept `peer="interface:NAME"`.
- Sum `evpn_duplicate_mac_quarantine_active` or test for `> 0`.
  Beyond 256 MAC labels, `mac="_other"` can count multiple MACs per VNI.
- `evpn_ip_vrf_remote_prefix_drops` and `evpn_l2_remote_route_drops`
  disappear at zero. For an unlabeled total on a healthy target, use
  `sum(...) or vector(0)`.
- If `bgp_blackhole_discard_active` reads zero, check for
  `ownership_state_unavailable` before assuming the kernel has no discards.
- Drop `evpn_es_auto_esi_state{state="unsupported"}` and
  `kind="policy_context"` on `bgp_rib_stale_session_message_ignored_total`.
- Count paused initial replay under `still_dirty` instead of `owing` in
  `bgp_rib_dirty_resync_total`. Include peers outside update groups for
  `bgp_rib_paced_fallback_total{exported_job="reload_build"}` in PromQL
  with the example scrape config. On `/metrics` the label is `job`.
- Review thresholds for shared policy errors, paged reload delays,
  `bgp_exact_export_rejections_total`, `evpn_ip_vrf_observed_routes_filtered_total`,
  `bgp_outbound_prefix_blocked_total` and `bgp_policy_routes_total{direction="export"}`.
- Treat `bgp_messages_sent_total` and `bgp_notifications_sent_total` as
  queued, not delivered. Include `encode_error` in `BmpLocRibSourceDrops` alerts.
- For incorrect UPDATE inner lengths, query `bgp_update_malformed_causes_total`
  with `disposition="session_reset"`, `reason="attribute_list"` and
  `type_code="none"` instead of EVPN or BGP-LS discard counters.
