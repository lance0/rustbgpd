### Upgrade notes

| Role | Before upgrading from 0.90.4 | After each restart |
|---|---|---|
| [Every router](#every-router) | Check the boot file, disk and fallback path | Check version, sessions and routes |
| [RPKI or ASPA](#rpki-and-aspa) | Decide how to handle Invalid routes across the AS | Verify caches and winners |
| [Route server](#route-servers) | Decide whether to relay `NO_ADVERTISE` | Compare member routes |
| [Route reflector and other BGP peers](#route-reflectors-and-other-bgp-peers) | Check next hops, policies and restart settings | Verify each family at clients |
| [FlowSpec controller](#flowspec-controllers) | Save rules, check selectors and page through results | Replay and verify both copies |
| [EVPN reflector or VTEP](#evpn-reflectors-and-vteps) | Check access, addresses and route distinguishers | Verify Ethernet A-D and MAC routes |
| [Authentication and reloads](#authentication-and-reloads) | Plan key changes and restarts | Check active keys |
| [Copied examples](#copied-examples) | Review imports and listeners | Verify accepted routes |
| [Config imports](#generated-configs) and [exchange tools](#exchange-tools) | Compare generated peers and filters | Check limits and rejections |
| [TLS proxies](#tls-proxies) and [MCP](#mcp-clients) | Check TLS groups and rename credential flags | Test client access |
| [CLI scripts](#cli-scripts) | Check arguments and exits | Verify [JSON and text output](#output-parsers) |
| [Python controller](#python-controller) | Preview the full list | Check leases |
| [gRPC clients](#grpc-clients) | Check roles, retries and fields | Restart paged reads |
| [Events and logs](#events-and-logs) and [alerts](#alerts-and-dashboards) | Update filters and queries | Check session reasons and thresholds |
| [Rust crates](#rust-crates) | Upgrade shared types together | No daemon action |

#### Router operators

##### Every router

- Linux forwarding, next-hop tracking, EVPN VTEP and VPN FlowSpec are
  alpha. See [stability](../docs/reference/stability.md) for the scope
  of the v1 contract.

- Run `rbgp config status`. If a change awaits confirmation, verify it
  and run `rbgp config confirm ID` or `rbgp config abort ID`. Recheck
  status before saving the old package, commented config and referenced
  files. A persistent rewrite drops comments and sets mode `0600`.
  Read all applicable sections **before stopping any router**. Make changes
  that need 0.90.4 first, then record the routes at your peers.
- Set `admin_down = true` for static peers that must stay down. Restart clears
  runtime disables, drains, crash and prefix-limit holds and restart countdowns.
  Reapply drains after startup. Allow DSCP CS6 for BGP and BFD on IPv4 and IPv6.
- Replace neighbor address `::` with the peer's IPv6 address. Remove NULs
  from link-local interface names. For interface-only neighbors, Ethernet
  segment interfaces and `[evpn_core_isolation].uplinks`, use Linux names:
  1–15 bytes, not `.` or `..`, no whitespace, `/`, `:` or NUL.
- Use a nonempty line of printable ASCII for gRPC tokens. The daemon, CLI
  and MCP also accept horizontal tabs and trim trailing whitespace.
- Limit `gr_eor_grace_time` to 4095 even in unused groups. Static values
  above 240 seconds can still trigger a warning. Check unused settings:
  `gr_restart_time` with `graceful_restart = false`, max-prefix actions
  and Add-Path limits without matching bounds or directions, unused
  discard or multipath settings, disabled admission controls, record limits
  without caches and certificate warnings without TLS.
- Remove `send_non_transitive_extended_communities = true` and
  `accept_origin_validation_state = true` on iBGP and route-server clients.
  On iBGP also remove `interpret_rfc1997 = false` and `fast_external_failover = false`.
  These settings have no effect and can now fail a strict check.
- While the old daemon runs, unpack the candidate and set `candidate_root`
  per the [package instructions](../docs/how-to/deployment.md#package-upgrade-and-rollback).
  Run both checks as the daemon user. Use the file the new daemon will
  boot in both commands. If it differs from the live file, stage it
  alongside that file so relative paths still work. Keep the live file
  in place until the stop. Require both checks to exit 0. Review warnings:
  `--check --strict` exits 1 on [warnings](../docs/reference/operations.md#config-validation);
  `doctor` can warn on exit 0. After resolving a pending transaction,
  reconcile the staged file and repeat both checks.
  ```sh
  sudo -u rustbgpd "$candidate_root/usr/bin/rustbgpd" --check --strict --runtime-state-dir /var/lib/rustbgpd /etc/rustbgpd/config.toml
  sudo -u rustbgpd "$candidate_root/usr/bin/rbgp" doctor --pre-upgrade /etc/rustbgpd/config.toml
  ```
  For a release tarball (`tar -xzf`), run `$candidate_root/rustbgpd` and
  `$candidate_root/rbgp` instead (no `usr/bin/` prefix).
- For `rustbgpd@<handle>`, use that unit, `/var/lib/rustbgpd/<handle>` as
  the state directory and its `activation/current/config.toml`. Pass the
  instance endpoint before each live `rbgp` command, normally
  `--addr unix:///var/lib/rustbgpd/<handle>/grpc.sock`.
- **Going back to 0.90.4?** Run `rbgp --json config status` and finish
  any transaction. Reconcile the saved config with later edits:
  - Remove `local_address`, `local_asn`, `local_asn_mode`, `allow_own_as`,
    `as_override`, `remote_port`, `passive` and `connect_retry_time` from
    neighbors and peer groups. Coordinate the source address, ASN and
    TCP port with each peer first. The old daemon can dial a peer that
    previously connected to you, reject paths with your AS or send a
    site's own AS back to it.
  - Omit `[global.next_hop_tracking]` from the rollback file. Reload
    alone does not stop tracking. Remove `rank_by_validation` from `[rpki]`
    (even `false`). Replace cache host names with `IPv4:port` or `[IPv6]:port`.
  - Remove `rib_in_post` from each BMP collector's `monitor` list. If it
    was the only view, remove the collector or choose `rib_in_pre`,
    `rib_out_post` or `loc_rib`. None shows the same post-import routes.
  - Omit `protocol` (even 186), `policy`, `resolve_via_table`,
    `allow_default_route` and `preferred_sources` from `[[fib_tables]]`. If the table is unsafe
    without its filter, omit the whole table. The old daemon doesn't install
    routes that need the lookup. It rejects `table_id = 254`: omit that
    table, or use an own table and an `ip rule`.
  - Remove `[[networks]]`. 0.90.4 cannot announce prefixes from the config:
    inject them with `rbgp rib add` after every start, or announce them from
    another router before you stop.
  - Remove `[srv6]`, `[[srv6_locators]]` and `[[vrfs]]`. After moving
    traffic, remove these sections from the **running version's** config
    too. Reload and wait until `rbgp vrf` lists no VRFs. Verify that
    [SIDs and imports are gone](../docs/how-to/srv6-vpn-edge.md#check-readiness-and-recovery)
    before stopping. The old daemon cannot remove them.
  - Before stopping, run the 0.90.4 `rustbgpd --check --strict` on the
    rollback file. It can stop at the first unknown field. Repeat until
    it exits 0. Install the file only after stopping. Check for
    [leftover transaction files](../docs/how-to/deployment.md#rollback)
    before and after stopping. Before restoring history on 0.90.4, run
    `rbgp config diff --history N`. An eligible entry with newer settings
    can give a [missing external source error](../docs/how-to/deployment.md#rollback)
    even when no file is missing.
  - Expect unicast validation ranking to return and route servers to
    withhold `NO_ADVERTISE` again. Verify winners and exports at peers.
- **Rolling back to 0.90.4 with `[[fib_tables]]`? Do not prepare the stop.**
  Follow [Rollback with kernel route tables](../docs/how-to/deployment.md#rollback-with-kernel-route-tables)
  instead of the preparation and stop commands below. Cancel any earlier
  preparation with `rbgp prepare-restart --cancel`. The old daemon ignores
  the delta file and rejects the entire v6 receipt, even for protocol 186.
- Move traffic off kernel routes and verify the alternate path. Even after
  preparation, 0.90.4 tries to remove unicast routes at shutdown. Both
  versions can remove BLACKHOLE discards and EVPN routes. Check
  [both families after each restart](../docs/how-to/deployment.md#upgrade).
  Upgrade the daemon before setting `protocol` or `policy`: 0.90.4 ignores
  both RPC fields and can install unfiltered routes. Repeat `--protocol`
  and `--policy` on [each full table upsert](../docs/reference/configuration.md#changing-the-route-protocol)
  to keep them. Reload the `.rpol` file first, then name its policy on the
  table in a second reload. To retire the policy, first restore an
  equivalent restriction or remove the table in the same table edit.
  Check `rbgp rib fib` and the kernel, then remove the unused `.rpol`
  reference in a separate reload.
- Check free space and write access to the state directory yourself:
  0.90.4 skips the marker test. The new daemon tests `gr-restart-check.toml`
  and refuses preparation on a
  write failure or a delay over five seconds. Check socket directory
  permissions too: the daemon must be able to create its Unix socket.
  ```sh
  sudo -u rustbgpd rbgp prepare-restart
  ```
- If preparation fails, leave the service running. Wait for any previous
  restart to finish. Read **Keeps routes** per peer: `no` means no retention.
  Treat the shortest known retention time shown by the new CLI as an
  upper bound. Allow dynamic peers time to dial back.
  To cancel, run `sudo -u rustbgpd rbgp prepare-restart --cancel`.
- Without kernel tables, [prepare before rollback](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
  Without preparation, a plain Graceful Restart (GR) peer drops routes
  on the shutdown notification. A peer that negotiated Notification GR
  (RFC 8538) can keep them on either stop.
- For a prepared restart, stop one router within five minutes of preparation.
  This is the deadline to stop, not the time peers keep routes.
  ```sh
  sudo systemctl stop rustbgpd
  ```
  Require `systemctl is-active rustbgpd` to print `inactive` (exit 3).
  Repeat the [offline checks](../docs/how-to/deployment.md#upgrade).
  Quiesce the daemon even for a migration dry run. The input, output and
  normalized config must each fit in 64 MiB.
- Keep the same state directory. No state format conversion is needed.
  Install files with new keys only after stopping the old daemon.
  Rebuild derived images on the new container for the glibc fix. For source
  or tarball installs grant write access to the config directory only for
  persistent edits. SIGHUP needs read access.
- For a tarball install on a host with `needrestart`, exempt the daemon
  yourself; the `.deb` now does it. See
  [Package upgrade and rollback](../docs/how-to/deployment.md#package-upgrade-and-rollback).
- After package replacement, check the unit's effective `ExecStart`, start
  it yourself and verify routes at the peers before stopping the next router.
  For a systemd tarball upgrade or rollback, also copy `share/systemd/rustbgpd.service`
  and `share/systemd/rustbgpd@.service` to `/etc/systemd/system/` and run
  `sudo systemctl daemon-reload` before starting; if repeated restarts within
  ten minutes hit `start-limit-hit`, run `sudo systemctl reset-failed rustbgpd`
  first.
  ```sh
  sudo systemctl start rustbgpd
  sudo -u rustbgpd rbgp health
  sudo -u rustbgpd rbgp summary
  ```

##### RPKI and ASPA

- Check imports **on every router before upgrading the first one**.
  IPv4 and IPv6 unicast selection now ignores validation by default.
  An Invalid route can beat a Valid route with lower `LOCAL_PREF`.
  To keep the [old ranking](../docs/reference/configuration.md#validation-states),
  set `rank_by_validation = true` under `[rpki]` in each new boot file. Restart
  to apply it. Match settings and caches across the AS.
- To exclude Invalid routes from forwarding or export, put two separate
  `action = "deny"` rules on each eBGP import chain before
  any permit. Match `match_rpki_validation = "invalid"` in one rule and
  `match_aspa_validation = "invalid"` in the other. Where caches can differ,
  add the origin rule on iBGP imports too.
  On receive-only collectors that must archive Invalid routes, skip these
  denies and keep exports disabled.
- If adding denies, run `rbgp reload` on 0.90.4 without the new key.
  Wait for imports to update. If a session has neither Route Refresh nor
  [complete retained input](../docs/reference/configuration.md#policy-integration),
  request a reannouncement or reconnect.
- Read `rpki.invalid_route_policy` and `aspa.invalid_route_policy` in
  `rbgp --json doctor` even on exit 0. A missing iBGP rule can warn even
  with shared caches. On iBGP-only reflectors ASPA can have no peers to check.
- Arrange for peers to hold back routes until `rbgp rpki caches` shows the
  expected data. Check `rpki.vrp_table` before and after restart. Until
  caches load, the denies allow `not_found` origins and `unknown` ASPA paths.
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
- Budget `max_records_total` for both copies during a full refresh.
  Serial updates release replaced records only after they apply.
  When one transfer changes both VRPs and ASPAs, each policy evaluation
  sees both old tables or both new ones. With `retain_pre_policy`,
  the daemon can recheck accepted routes locally on validation changes
  even with `local_revalidation` off.
  Routes missing at the received-prefix limit still need reannouncement.
- Expect a full retry on a refused incremental update, No Data Available
  or a changed Serial Notify session ID. A corrupt Prefix PDU or a conflicting
  session ID in an unsolicited or duplicate response clears the cache's data.
  Transport Failure (10) keeps it.
  Check [RTR errors and fallback](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
- With caches but no policy or ranking using validation, `--check` can
  print a note before `config OK`. It does not count as a strict warning.
  `rbgp rpki caches` adds `Expire(s)` (`effective_expire_seconds`), the
  capped interval, not remaining life. Inspect VRPs with
  `rbgp rpki list [PREFIX] [--below] [--origin-asn N]`.

##### Route servers

- Check received routes at each member, not just `Established` or the
  server's advertised routes. If an [FRR member](../docs/cookbook/route-server-migration.md#frr)
  receives none, check `no neighbor ADDRESS enforce-first-as` on that member.

- Check that members filter what they send back to the route server.
  A member that reannounces stale routes can briefly replace the original
  next hop and AS path, then withdraw the routes before the source returns.
- With `honor_blackhole`, remove Communities (8) from `discard_path_attributes`,
  including inherited lists. With `next_hop_ownership = "strict_peer"`,
  check `max_prefixes` for IPv6 and IPv4 over IPv6. A matching global
  next hop now passes without its link-local companion. Look for
  `foreign_next_hop` on a mismatch. `unverified_link_local_companion`
  now applies only to link-local sessions.
- If you copied the example, review the new filters **on 0.90.4**.
  They reject IPv4 prefixes shorter than /8, IPv6 prefixes shorter than
  /16 or outside `2000::/3`, multicast, 6to4 more-specifics and 6bone.
  Copy `outside-routing-table` and `reject-outside-routing-table` from
  [hygiene.rpol](../examples/route-server/hygiene.rpol). Insert the latter
  after `reject-special-purpose` in `import_chain`.
- A member's `import_policy_chain` replaces the global chain. Remove the
  override or repeat all filters there, including `reject-long-prefixes`.
  Run `rbgp reload` and verify filters **before** changing session settings.
- By default a receiving route-server client now gets `NO_ADVERTISE`
  routes sent by another client, including ones marked `BLACKHOLE`.
  To keep withholding them, set `interpret_rfc1997 = true` on receiving
  clients or their group on 0.90.4. This also blocks `NO_EXPORT` and
  `NO_EXPORT_SUBCONFED`. Use export policy for selective blocking.
  `NO_ADVERTISE` added by policy or `honor_blackhole` still blocks relay.
- Reload resets affected static sessions. Reconnect existing dynamic
  members of a changed group: they keep the old setting and policy until
  then, even after Route Refresh or a `converged` reload. Check
  `Interpret RFC 1997` in `rbgp neighbor PEER` and verify at the members.
- Control communities now repeat the member's original leftmost ASN,
  not one prepended by export policy. Remove exceptions for the old path.
  Check `rs_control_prepend` with `rbgp rib --prefix PREFIX advertised PEER --explain`.

##### Route reflectors and other BGP peers

- For `orr_vantage = "peer_address"` (alias `"peer-address"`), check
  static clients, including inherited settings. For unspecified, loopback
  or reflector router-ID addresses, use a literal topology address as the
  vantage. The new check catches what could fail later at startup.
  Either `linkstate` or `linkstate_vpn` now counts as a topology feed.
- For IPv6 unicast next-hop self toward iBGP or route-server clients,
  set `local_ipv6_nexthop` if the session lacks a usable local IPv6
  address, including over IPv4 or loopback. Link-local addresses need
  negotiated Link-Local Next Hop. Check dynamic peers and `.rpol` too.
  Ask peers to replace next hops pointing back to this router. Check
  both IPv6 hops against the local session address, `listen_addresses`
  and `local_ipv6_nexthop`.
- Run the new `rbgp policy check` on each `.rpol` entry file. Shorten
  import paths over eight edges, including paths through shared files.
  Split expressions deeper than 128 levels across all operator precedences.
  If a term sets next hop to `self` or IPv6 then IPv4, the first setting
  now applies to IPv6 unicast. Its family test counts toward size and
  evaluation limits. Tests for raw route target and origin removal now
  match across encodings, as the running policy already did.
- On the stop of 0.90.4, a plain GR session with `l2vpn_evpn` shows
  `EVPN neighbor` in `prepare-restart`. Expect to lose **all families on that
  session**, including unicast and VPN routes, even on a pure reflector. The
  new version keeps them unless it forwards for one of the families.
- Check each family after replay. If the peer itself sets Restart State,
  rustbgpd sends [End-of-RIB](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors)
  without waiting for other peers to return. Routes from slower peers can
  disappear after the session reaches `Established`.
- Check [GR and LLGR](../docs/reference/rfc-notes.md#all-gr-families-retained)
  Forwarding State bits per family. A clear bit on reconnect removes stale
  routes for that mode. Advertise preservation only if forwarding survives.
  A repeated LLGR capability now uses the last instance. Recovery of FIB
  withdrawals for a removed table or family keeps that family's bits clear
  until the next start.
- Size dynamic `burst` and `rate_per_minute` for reconnects, including
  attempts while a replacement waits. In an any-AS range a different AS at
  the same address no longer inherits routes or counters. A new inbound
  connection can replace one that died during OPEN without waiting four
  minutes. After an outbound attempt the wait is usually five seconds.
- Check export policy if you use ORF. An invalid length range in `REMOVE`
  clears the family's filter. A `DEFER` without an accepted filter type
  no longer triggers replay. Send plain ROUTE-REFRESH or a negotiated
  `IMMEDIATE` ORF. `refresh-out` now sends Enhanced Route Refresh markers
  after initial End-of-RIB to capable peers, skipping families awaiting ORF.
- **Next hops:** without Extended Next Hop, IPv4 import `set_next_hop = "self"`
  over IPv6 keeps the received hop. Specify an IPv4 address if unreachable.
  For IPv4 in `MP_REACH_NLRI` with an IPv4 hop, an IPv6 export rewrite
  toward iBGP or a route-server client without that capability now keeps
  the IPv4 hop instead of withholding the route.
- **Withdrawals:** classic IPv4 announcements missing `NEXT_HOP` now
  count as withdrawals even on iBGP. Without classic announcements,
  the daemon ignores an invalid address in that attribute. Check
  `local_next_hop` and `multicast_destination` in `rbgp rib received PEER --rejected`
  for local hops and prefixes within `224.0.0.0/4` or `ff00::/8`.
- **Wire changes:** VPN and labeled routes ignore reserved label bits and
  send them as zero. RTC ignores trailing prefix padding. A BGP-LS attribute
  with only a bad Partial bit disappears without losing the route. An empty
  IPv4 UPDATE with an ignored attribute no longer signals End-of-RIB.
  For RFC 8097, iBGP and ordinary eBGP with `accept_origin_validation_state`
  keep only the greatest state in 0–2. Route-server clients keep all states.
- **Session alerts:** for BIRD's `disable after cease`, expect removal 6/3,
  disable 6/2 (wrapped in 6/9 with Notification GR) and static rebuild 6/6.
  Invalid MP next-hop resets include the received attribute. Malformed PMSI
  resets report Attribute Length Error or Optional Attribute Error with data.
  A negotiated zero hold time stays off if OPEN races the initial timer.
- **BFD:** expect state changes between sends and Poll before slowing down.
  After removal, `AdminDown` repeats for at most five minutes, possibly
  less than the peer's detection time.
  A BFD failure now clears GR and LLGR routes even while a rebuilt
  strict-BFD session waits to start. The wait alone keeps those routes.
- **Delivery:** starting at 10,000 unicast routes, eligible single-best
  groups with VPN clients can get initial unicast and export changes in
  pages. Clients that reconnect before feeds can see routes sooner, with
  the same End-of-RIB wait. Other updates can pass refresh traffic.
  After policy or dataset edits wait for `converged` in `rbgp config last-reload`,
  then verify receipt at the peer, especially VPN on 0.90.4.

##### FlowSpec controllers

- Keep desired rules outside the daemon. Update `ListFlowSpecRoutes`
  readers before upgrade: omitted or zero `page_size` now returns at
  most 100 rows, not the whole view. The maximum is 1,000. Follow
  `next_page_token` until empty. Discard partial results on `ABORTED`;
  see [page retries](#grpc-clients). Return `ListLeasedKeys` tokens unchanged.
- Check for the older “redirect to next hop” draft. Global and VPN FlowSpec
  now ignore a nonempty next-hop field that fits in `MP_REACH_NLRI` instead
  of resetting the session. Export still sends an empty field.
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
  Check `rbgp flowspec advertised PEER` on each controller and verify both
  copies and their actions at the receiver before stopping the other
  controller. `Tx Pfx` in `rbgp summary` counts only unicast.
- With `validation = "rfc9117"`, a change to the covering route can now
  qualify a replacement rule without another FlowSpec update. Losing both
  winner and cover no longer sends a backup based on the old cover.

##### EVPN reflectors and VTEPs

- For `ApplyEvpnRuntime`, including `validate_only`, check the
  [operator role and listener cap](#grpc-clients) before upgrading.
- On VTEPs, give each `[[evpn_ip_vrfs]]` a unique `rd`. Replace
  `255.255.255.255` in `[[evpn_instances]].local_vtep_ip` and `0.0.0.0`
  or `::` in `[[ethernet_segments]].originator_ip` with the VTEP address.
- On Linux check L3 neighbors for `proto bgp` before restarting. An IPv6
  MTU drop on 0.90.4 could leave them unmarked, so restart skips them.
  The new daemon retries the mark when IPv6 recovers. See
  [known issues](../docs/reference/known-issues.md#resolved).
- Free a FIB table before assigning it to an IP-VRF in a later reload.
  Restart to add the first L2VNI, `advertise_svi_mac` or IP-VRF if absent
  at startup. Without an initial L2VNI, remove one IP-VRF per reload.
  Split changes that temporarily reuse an RD, assign a VNI to two segments
  or leave a `gateway_ip` overlay without a linked L2VNI.
- On a reflector, check Ethernet A-D per ES routes after restart. A Partial
  bit on the Extended Communities carrying the ESI Label no longer causes
  withdrawal. See also [shared wire changes](#route-reflectors-and-other-bgp-peers).
- Local `sticky_macs` now advertise sequence zero. `rbgp evpn instances`
  drops old status and errors on L2VNI edits. Check MAC/IP and SVI routes
  after bridge or VLAN changes. Type 5 gateway resolution ranks original
  advertisers before single-active failover.

##### Authentication and reloads

- If a neighbor with a full table drops, wait a few seconds before
  reloading policy. As on 0.90.4, [unrelated updates can wait](../docs/reference/known-issues.md#open-issues)
  behind that reload even when `/readyz` responds.
- To add the first TCP-AO key to an unauthenticated dynamic range, restart
  the daemon. A reload applies other edits but still allows unauthenticated
  sessions. Keep TTL security enabled through any later reloads until restart.
- To switch an existing range or peers folded into it from MD5 to TCP-AO,
  restart with a group without `md5_password`. Until then, every reload
  of that file fails, including unrelated edits.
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
- Review [BFD profiles](../docs/reference/reload-matrix.md#bfd_profiles)
  before reloading. SIGHUP now adds profiles and edits or removes unused
  ones. You can attach a new profile in the same reload. Apply profile
  edits first if you also change a range beyond its `bfd` setting, FIB
  or EVPN tables, `honor_graceful_shutdown`, `honor_blackhole`, TCP-AO
  keys or listener MD5/GTSM. A transaction accepts profile edits alone.
- Restart to change a profile still in use, or move its users first.
  Count disabled and interface-only neighbors, groups and ranges.
  If `rbgp config last-reload` says `[[bfd_profiles]] (reload again, no restart)`,
  the last user just left. Reload again to apply the profile edit.
- For dynamic peers use SIGHUP for MD5, GTSM and range `remote_asn`
  changes. Verify the new settings on the next connection. If a reload
  fails at `prefix_limit.activate`, check the live outbound limits:
  a session can keep the failed edit until restart.
- A pending confirmation blocks history rollback before the entry lookup.
  After `abort_failed` or `auto_revert_failed`, read `rbgp config status`.
  The daemon may have restored the old config but failed to record removal
  of the journal locator on disk. If status says recovery is required,
  do not retry abort or confirm. Follow the
  [exit 70 runbook](../docs/how-to/settlement-watchdog.md#runbook-the-daemon-exited-70--what-now).
  When startup restores the old file it can save the candidate beside it
  as `<config>.unconfirmed-<16 hex digits>`. Protect both files.

##### Copied examples

- For send-only [FlowSpec sessions](../examples/flowspec-controller/config.toml),
  apply `reject-edge-routes` to border imports on 0.90.4 before recording
  the baseline. Otherwise a rule with higher `LOCAL_PREF` can replace yours.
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

- Update the [JSON Schema](../docs/reference/configuration.md#editor-integration-json-schema)
  for narrower enums, ranges and explicit defaults. Preserve omitted
  `ebgp_requires_policy`: inserting `false` overrides epoch 2's `true`.
  Keep static `remote_asn` positive when numeric; dynamic ranges allow zero.
- Check imported `local_address` values on neighbors and groups. Set missing
  addresses by hand. Check the outgoing source and required inbound destination.
  Review [session resets](../docs/reference/reload-matrix.md#neighbors).
- Check [local ASN modes](../docs/reference/configuration.md#local-asn-override-local_asn-and-local_asn_mode).
  Route-server clients require `replace` and skip the automatic prepend.
  On ordinary eBGP, `keep-global` and `prepend-both` include the global ASN
  unless private-AS removal excludes it.
- Compare [imported](../docs/cookbook/route-server-migration.md#mechanical-import-bird-frr-and-gobgp)
  peers and skipped entries. New warnings can change exit 0 to 2 (file
  written with warnings or omissions). Newly supported settings can
  change 2 to 0 or produce a file instead of exit 3.
- Replace neighbor addresses `0.0.0.0` and `::` after import. The importer
  writes the file, then warns and exits 2 instead of 0.
- On FRR imports, review `remote-as external`. The resulting configuration
  excludes the global ASN and any configured `local_asn`. Review imported
  source addresses and `local-as`: `prepend-both` changes the AS path seen
  by import policy. FRR imports enable `honor_graceful_shutdown` and take
  both the GR peer restart cap and stale timer from `stalepath-time`.
- If FRR sets `route-reflector-client` only in inactive families, check the
  imported peer. The importer warns and leaves that setting off.
- For FRR `maximum-prefix` under `router bgp`, check the IPv4 unicast limit.
  A member with `restart` keeps the group's `warning-only` setting but loses
  the restart interval. Unlike FRR with `force`, this limit counts accepted
  routes only.
- Set `graceful_restart` for BIRD `graceful restart aware` and `hold_time`
  if only a keepalive time is set. For peers without channels or with EVPN
  alone, set `families` or remove the peer to avoid the default families.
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
- Keep IXP Manager candidate paths outside live state and free of `..`.
- If IXP Manager activation exits 6 after refusing input, the renderer
  still owes IXP Manager a release notification. Keep the journal and
  fence. Use [the resume command](../docs/cookbook/ixp-manager-route-server.md#4-let-ixp-manager-drive-it)
  to retry that notification without activating again.
- Upgrade Birdwatcher with the renderer for reason 3 (`BOGON`) on new rejections.
- Check for the same IPv6 link-local peer address on two interfaces.
  Birdwatcher returns HTTP 502 for every request that loads the neighbor
  inventory, even for unrelated peers. Use distinct addresses.
- In Birdwatcher's `--grpc-addr`, replace HTTPS with a Unix socket or
  token-protected loopback HTTP. HTTPS now prevents startup.
- Without Birdwatcher aliases, `master` now includes both unicast families.
  On HTTP 403, raise `--max-routes` for `Number of routes` errors or
  `--max-scan-routes` for `Route scan` errors.
- Parse space-separated `state_changed` timestamps in Birdwatcher.
  Count all families in `routes.exported`.

##### TLS proxies

- Supply `--tls-cert` and `--tls-key` together. `rbgp` now accepts them
  on opposite sides of a subcommand or split between arguments and environment.
  Check for `TLS error` (exit 1) instead of `outcome unknown`. HTTPS can
  try the other address family after 300 ms. gRPC and gNMI accept `Bearer`
  regardless of case and can check certificates for scoped IPv6 addresses.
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
  `stale` instead of `idle` for unresponsive peers. `rbgp_list_peers`
  adds descriptions, last errors, prefix limits and stale route counts.
  Upgrade both server and daemon for `routes_advertised` to count all
  families.
- In import and export explanations, allow extra lines after the TOML
  decision. On `NOT_FOUND`, check `error.data.reason`
  when present. `NO_PATHS` means the requested view has no candidates.
- `rbgp_list_rejected` returns 100 by default or on zero, at most 1,000.
  Check `truncated_by_limit`. `rbgp_test_policy` reports clamped limits
  and stops at 100 samples. Use `rbgp_list_rpki_caches` for expiry.
  Retry only on `error.data.retryable = true`.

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
- `rbgp diff advertised` now calls `GetGlobal` and skips eBGP `LOCAL_PREF`.
  LLGR-stale iBGP routes give exit 2 unless you ignore both `local_pref`
  and `communities`. Retry after recovery. Remove `+` inside hex values.
- Regenerate `from-bmp` snapshots if a global peer shares its address
  with an instance peer. Later global updates and withdrawals now count.
  A complete capture can now succeed instead of exiting 2. A newly visible
  malformed update can instead cause exit 2.
- `from-bmp` keeps AIGP and community Partial flags. Compare snapshots
  to check them. For [VPN and EVPN reflection](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection),
  `rbgp diff snapshot from-bgp` writes `rbgp-ribsnap/3` with `capture`
  and hex `nlri` instead of `prefix`. Use `rbgp diff snapshots --family`
  with `vpnv4`, `vpnv6` or `evpn`, not `diff advertised`.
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
- A retained panic, failed EVPN core isolation or inaccessible history
  can now fail `doctor`. Check `config_history.writable`, `config_history.disk`
  and `config_history.current` separately from `config_dir.writable`.
  Review `config.transaction`, restart delays, reload timing, `.rpol`
  errors and Linux MD5 and TTL drops. Allow for new commands in messages.
- Check the owner and permissions of every parent of `runtime_state_dir`.
  `state_dir.writable` can now fail on a parent. If `doctor` warns that
  the daemon's group is unknown, verify group write access yourself.
  For `ownership_ambiguous`, check the directory in the stop-hook command
  against the affected instance before using it.
- If `doctor --pre-upgrade` reports `malformed settlement metric` under
  `upgrade.settlement`, check `bgp_runtime_config_settlement_active` and
  rerun the check before stopping the daemon.
- Check both default BGP listeners for port conflicts. Over a Unix socket,
  doctor warns instead of probing loopback unless it verifies a shared
  network namespace. On single-stack hosts it skips a missing loopback
  address if the other family works.
- In `rbgp summary --wide`, read the last column as `PfxRcd` (a count, or `-`
  when not Established) and do not expect the state to repeat there; State is
  the earlier column. Descriptions in the table are cut to 32 columns; JSON
  keeps the full text. New `--state` and `--peer-group` filters narrow the
  list before either output form.
- Without `--neighbor`, `rbgp policy stats` text now omits chains with no route
  evaluations and term rows with no hits, followed by one `Not shown:` line;
  pass `--all` for the previous full listing. JSON stays full. `rbgp config history` marks
  eligible rows `(can roll back)` instead of `(preview)`.
- `rbgp neighbor <addr>` text shows the configured max-prefix action with the
  separate restart time; JSON detail keeps the API effective disposition.
  `rbgp rib received PEER --rejected` with an empty list appends
  `(peer state: ...)` in text; the rejected-route table widens its Detail
  column for long reasons instead of shifting later columns.
- The `next:` hints of `rbgp neighbor add`, `neighbor disable` and `gshut` now
  include `-s` and TLS/token-file paths (file names, never values), and add
  warns on stderr, also with `--json`, when RFC 8212 policy is missing. In
  `rbgp doctor`, `rpki.invalid_route_policy` and `aspa.invalid_route_policy`
  are `ok` instead of `warn` when the effective config has no eBGP neighbor
  and no route-server client.
- `rbgp config import` no longer lists a BIRD `define` of one AS number or IP
  address under `not translated`, in text and in the JSON report. A source
  whose only skipped lines were such defines now exits 0 instead of 2.
- Address-family names and aliases now use one parser on every command, so
  accepted aliases such as `vpnv4`/`vpnv6` work in `neighbor refresh-in` and
  snapshot commands too; an unknown name lists the accepted spellings for
  that command.

##### Output parsers

- Accept `rbgp-json/1.9` with `--json --json-version 1` and
  `rbgp-json/2.1` with `--json --json-version 2` on the respective commands.
  Read `page_version.epoch` as a decimal string on paged VPN, labeled
  and RTC listings (`--limit N`) and on `evpn best`.
- With next-hop tracking, accept `rbgp-rib/1.3` for `rbgp rib --json-lines`
  when the first route includes `next_hop_unreachable`. Empty streams and
  streams without that field still use `1.2`.
- In `rbgp rib vpn`, `rib labeled`, `rib rtc` and `rib bgpls`, allow a
  leading column when any listed route is stale: `S` for GR, `L` for LLGR
  and a blank for fresh routes. Prefer the existing JSON fields `stale`
  and `llgr_stale`. An absent flag means false.
- Parse community strings on rejected routes, EVPN events and diffs,
  including large communities in diffs. Accept `NO_EXPORT` instead of
  `65535:65281` on VPN, labeled and RTC routes.
- Parse JSON events one per line. Empty event listings print nothing.
  In text, withdrawals no longer end in an empty `from`. `policy get`
  adds AS path length, `LOCAL_PREF` and MED bounds. `top` sorts addresses
  numerically, drops columns on narrow screens and honors `TERM=dumb`.
- Accept `enabled` on `gshut` and `peer_group` on `peer-group attach`.
  In `prepare-restart` expect dynamic and kernel-route notes. The JSON
  and RPC add `is_dynamic` and `kernel_routes` per peer. An older daemon
  gives JSON `null` (absent in the RPC), not `false`.
- `rbgp prepare-restart` text now names `systemctl restart rustbgpd` or
  SIGTERM/SIGINT and says that `rbgp shutdown` ends every session without
  the preparation.
- Best-path explanations can show ASPA state and `rank_by_validation`
  (absent on old daemons, which always rank). With `--explain-peer` expect
  `Adv-PathID` only for a positive send maximum. Export explains one path.
  Check `add_path_send_max` and `prefix_admission` before counting others.
- Import and export explanations add TOML `statements`, including
  `unmatched_statements` and `unmatched_statements_omitted`. Allow up to
  32 unmatched statements per policy. Check `term_traces_omitted` on
  `.rpol` exports.
- For the old unicast-only `rbgp health` or `GetHealth.total_routes` count use:
  ```promql
  sum by (job, instance) (bgp_rib_loc_prefixes{family=~"ipv4_unicast|ipv6_unicast"})
  ```
- `Prefixes Sent` (`prefixes_sent`) counts unicast. Read `Sent by Family`
  (`prefixes_sent_by_family`) for other families. Check `stale` for
  missing updates, including in `top`. Treat `retention only` in `summary`
  and `Retained` in `top` as no live session.
- In `rbgp neighbor` replace `Graceful Restart` with `GR When Peer Restarts`
  and `GR When We Restart`. Accept interface suffixes like `fe80::1%eth0`
  in pre-policy listings, session events and advertised diffs.
- Discard failed pre-policy listings. Allow stderr notes about rejected-only
  peers even on success.
- In plan and diff JSON read `summary.dynamic_ranges_with_resets` separately
  from `summary.sessions_will_reset`. A sequential reload can reset a peer
  before its override applies. A transaction uses the final settings.
  `reload_applied` adds `neighbor_tcp_ao_changed` and
  `dynamic_neighbor_tcp_ao_changed` for live rotations. Check `policy_files.datasets`
  and `policy_files.rpol_files` on live diffs. `token_certificate_and_key_files`
  says `not compared`. Check credentials separately.
- In diff JSON, check `reload_applied.bfd_profiles` for profile edits.
  `restart_required.bfd_changed` now means at least one profile still
  needs a restart. Check `reload_again.bfd_profiles` for edits that need
  a second reload instead. For SRv6, check `vrfs_changed`, `srv6_changed`
  and `srv6_locators_changed` under both `reload_applied` and `restart_required`.
- Previews treat explicit defaults, empty `[bmp]`, `[rpki]` or `[gnmi_dialout]`
  and `worker_threads = 0` like omission. Renumbering `.rpol` sets alone
  no longer indicates an import change.
- Parse `--json` for config plans, applies and rollbacks. Text replaces
  `Status:` and section lines with sentences and lists up to ten affected
  neighbors. `config effective` includes inherited `role` and `remove_private_as`.
  Neighbor and group output can include local address, ASN and mode.
- `config history` shows more `principal` values. The newest entry may
  not be running and is not a rollback target. Use `rollback_eligible`.
  Read pending `config status` commands on stderr. After a failed undo,
  read the daemon's advice on stdout (`human_text` in JSON). History
  previews no longer offer another rollback. `config last-reload` now
  gives load errors with file and line information when available.
- Read the doctor bundle path from JSON `bundle` or stderr if stdout closed.
  Accept `collected:`, `detected:`, `skipped:` and `unavailable:` in
  `sections.crashes`. Check the full pre-upgrade observation interval.
- Match `rustbgpd package replaced` on upgrade and `rustbgpd upgraded`
  on rollback to 0.90.4.

##### Python controller

- For the Python unicast example, use CPython 3.10 or later, reinstall
  the requirements (pinned to gRPC 1.86.1) and regenerate the client code.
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
- On lease, injection or event stream `RESOURCE_EXHAUSTED`, check
  `ErrorInfo.reason` and `metadata["limit"]` in the [error table](../docs/reference/api.md#error-taxonomy).
- `RpkiService.ListVrps` needs `sensitive_read`. `page_size = 0` requests 100 rows;
  the maximum is 1,000. Follow nonempty tokens even on empty pages.
  Restart on `WALK_INVALIDATED`. Before the first snapshot, expect
  `UNAVAILABLE` for a configured source and `FAILED_PRECONDITION` without one.
- Preserve `local_address`, `local_asn`, `local_asn_mode`,
  `allow_own_as`, `as_override`, `remote_port`, `passive` and
  `connect_retry_time` in `NeighborConfig` and `PeerGroupDefinition` when editing existing peers.
- Regenerate `SighupReloadRecord` clients. Replace `applied_count` and
  `unapplied_count` with `applied_total` and `unapplied_total` (JSON:
  `appliedCount` and `unappliedCount` become `appliedTotal` and `unappliedTotal`).
  Use Java `getAppliedTotal()` for the total; `getAppliedCount()` counts
  listed entries only. CLI count keys stay unchanged. Read `failure_detail`
  for load errors. See [output changes](#output-parsers) for shared fields.
- For `rustbgpd_dialout.proto`, drop the Go `M` mapping. Import
  `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1` as
  `gnmidialoutv1`. Java now generates separate classes in `com.rustbgpd.gnmi_dialout.v1`.

##### Events and logs

- After upgrading the daemon, add `rib_in_post` to the BMP collector's
  `monitor` list and run `rbgp reload`. No restart is needed. Check
  `rbgp config last-reload` for `bmp.apply`. Wait for `bmp_switch_pending`
  to reach 0, then verify the post-policy feed at the collector.

- After each restart, [reconnect `WatchEvents`](../docs/reference/api.md#watch-unified-events)
  and wait for response headers before taking a fresh snapshot. Buffer
  events during the read. Start over on `STREAM_LAGGED` or stream closure.
- If a BMP collector misses a Loc-RIB change, expect a reconnect and a new
  dump. Other views on that connection lose their state too. Peer Down reason 2
  with FSM code 0 does not prove a BGP flap.
- In `SESSION_STATE_CHANGED`, an empty `old_state` means a connection
  became the primary session. Read `new_state` as its current state.
  Match `session_role="primary"` from then on. gNMI ignores candidates.
- Check `SESSION_LOST` even just after `SESSION_ESTABLISHED`. Look for
  removal, replacement, disabled dynamic peer release, task crash or abort,
  stop timeout, failed TCP-AO change or `dampening capacity block`.
  For send-hold expiry match `8/0` in the loss reason.
- `NOTIFICATION_SENT`, `notifications_sent`, `bgp_notifications_sent_total`
  and the notification part of `bgp_messages_sent_total` count only frames
  the writer accepted, not failed attempts or confirmed deliveries.
- Include ERROR in panic alerts. Read `suppressed` on repeated messages
  and `routes` on FIB plan failures. After ten connections in ten seconds
  from one peer, look at DEBUG for further attempts. Include DEBUG for RIB
  refresh and End-of-RIB. `malformed UPDATE captured in full` can now
  report `nlri_involved=none`. See [log levels](../docs/reference/operations.md#key-log-messages).
- After a transaction edits `log_level` or deletes a static peer, reload
  or restart. Until then a dynamic member at the same address can inherit
  the deleted peer's log level.
- The new daemon ignores spaces around commas in `RUST_LOG`. On 0.90.4 they
  reject or misread the next directive, and a space before a non-ASCII
  character can stop startup; remove them before rolling back.
- For policy changes, do not sum `PolicyEvent.affected_peer_count` across
  edits. A peer can appear more than once. A `generation` reload counts
  former users too. A `sequential` reload counts peers at each step.
- In BFD and FIB watches, `event bridge lagged` means loss before distribution.
  `event stream lagged` means a slow reader. Live watchers get the bridge
  warning before the next surviving event, regardless of filters.
  `missed_count` includes filtered events.
- In [audit logs](../docs/reference/operations.md#grpc-audit-and-resource-guardrails),
  parse `request_summary` even for failed changes. Expect separate fields
  like `peer=fe80::1 interface=eth0`. Values can contain quoted spaces.
  Chain names escape commas and backslashes. Do not split on spaces.
- In restart alerts, match `peer did not preserve`. For retention ending
  without an End-of-RIB marker, match `graceful restart retention ended without End-of-RIB`
  or `LLGR retention ended without End-of-RIB` instead of `peer down during`.
- Match `graceful restart withheld` for families waiting for an import
  check and `in this many seconds at most` on prepared stop. Drop
  `, skipping` from `failed to synthesize Loc-RIB BMP UPDATE`. Use
  `RTR v2 negotiation failed` for fallback and `RTR incremental update refused`
  for a full retry. Group RTR logs by `cache` (the configured endpoint),
  not `server` (which can change on reconnect).
- For RPKI manager panic alerts matched on log text, also match
  `VRP manager observer panicked; keeping the applied state`.
  `bgp_rpki_task_restarts_total{task="vrp_manager"}` still counts them.

##### Alerts and dashboards

- Install the new [dashboards and alerts](../docs/how-to/grafana.md#alert-rules).
  Label scrape targets `continuous_leases="true"` for continuous leases,
  `flowspec_full_export="true"` for full FlowSpec export and `send_only="true"`
  to skip empty inbound table alerts.
  Check the `version` label of `bgp_build_info` after the first scrape. If the daemon
  cannot start a metrics thread, `/metrics` returns 500 and `GetMetrics`
  returns `INTERNAL` instead of hanging.
- If an injection lease owner is named `_other`, match
  `bgp_injection_lease_expiries_total{owner="literal:_other"}` for its
  individual series. Keep `owner="_other"` for the aggregate beyond
  the first 64 distinct owners to expire.
- `bgp_max_prefix_exceeded_total` starts at zero for each configured bound.
  Changing the value keeps the count. Removing the bound drops the series.
  Combine old and new series for one alert per peer and target:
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
  Replace `AspaForwarder` with `VrpForwarder` in log filters too.
- Before discovery, `peer="interface:NAME"` can appear on `bgp_peer_info`,
  RFC 8212, max-prefix and retained-route metrics, not on session or admin
  gauges. Check `bgp_peer_session_established`, not the presence of counters.
  Flap, establishment, GR expiry and BMP drop counters can start at zero.
- Across `evpn_duplicate_mac_*`, at most 256 VNI/MAC pairs have separate
  labels. Others share `mac="_other"` per VNI, including the first-move
  timestamp. Sum `evpn_duplicate_mac_quarantine_active` or test for `> 0`.
  Series can disappear on eviction or L2VNI removal. `evpn_es_ac_gate`,
  `evpn_df_role` and `evpn_ip_vrf_originated_routes` also disappear when
  their gate, segment membership or IP-VRF goes away.
- `evpn_ip_vrf_remote_prefix_drops` and `evpn_l2_remote_route_drops`
  disappear at zero. For an unlabeled total on a healthy target, use
  `sum(...) or vector(0)`.
- If `bgp_blackhole_discard_active` reads zero, check for
  `ownership_state_unavailable` before assuming the kernel has no discards.
- Drop `evpn_es_auto_esi_state{state="unsupported"}` and
  `kind="policy_context"` on `bgp_rib_stale_session_message_ignored_total`.
- Count paused replay under `still_dirty`, not `owing`, in `bgp_rib_dirty_resync_total`.
  `bgp_rib_paced_fallback_total{job="reload_build"}` now includes clients
  outside groups. The example scrape config renames `job` to `exported_job`.
- Paged retries, reloads and changes held during selection can increase
  `bgp_rib_outbound_dirty_peers` and `bgp_rib_outbound_dirty_oldest_seconds`.
  Check pending clients in `config last-reload` and `neighbor` before
  changing `BgpOutboundResyncStalled`. `bgp_rib_outbound_prefix_limit_actor_duration_seconds`
  includes recovery batches that ran out of room.
- `bgp_policy_eval_errors_total{direction="export"}` counts shared failures
  once per evaluation. `bgp_exact_export_rejections_total` and
  `evpn_ip_vrf_observed_routes_filtered_total` can rise faster. At outbound
  limits `bgp_outbound_prefix_blocked_total` and `bgp_policy_routes_total{direction="export"}`
  can rise more slowly.
- Include `bmp_loc_rib_source_drops_total{reason="encode_error"}` in alerts.
  Incorrect UPDATE inner lengths now count in `bgp_update_malformed_total`.
  Query `bgp_update_malformed_causes_total` with `disposition="session_reset"`,
  `reason="attribute_list"` and `type_code="none"` instead of EVPN or
  BGP-LS discard counters.

##### Rust crates

- Upgrade [wire to 0.31.0](../crates/wire/CHANGELOG.md),
  [fsm to 0.18.0](../crates/fsm/CHANGELOG.md) and
  [rpki to 0.13.0](../crates/rpki/CHANGELOG.md) together when sharing types.
  Follow the linked API changes. Drop the `is_ebgp` argument from
  `validate_update_attributes*`. Handle `TreatAsWithdraw` for iBGP IPv4
  body NLRI without `NEXT_HOP`. Use fallible encoders, enable the required
  Tokio features and add `..` to patterns for newly non-exhaustive structs.
  `AspaTableUpdate::changed_customer_asns` now uses `std::collections::HashSet<u32>`.
  Replace `with_aspa_tx` with one `ValidationTableUpdate`
  channel. Apply both tables together and retain each omitted table.
