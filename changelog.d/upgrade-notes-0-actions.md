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

- Check [v1 scope](../docs/reference/stability.md). Linux forwarding, next-hop
  tracking, EVPN VTEP, SRv6 VPN edge and VPN FlowSpec are alpha.

- Check `rbgp config status`. Verify pending changes, run `rbgp config confirm
  ID` or `rbgp config abort ID` and recheck. Save the old package, commented
  config and referenced files. Persistent rewrites drop comments and set
  `0600`. Read applicable sections **before stopping any router**. Make
  changes needing 0.90.4 first, then record routes at peers.
- Set `admin_down = true` for static peers that must stay down. Restart clears
  runtime disables, drains, crash and prefix-limit holds and restart
  countdowns. Reapply drains after startup. Allow DSCP CS6 for BGP and BFD on
  IPv4 and IPv6.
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
- With the old daemon running, [unpack and set
  `candidate_root`](../docs/how-to/deployment.md#package-upgrade-and-rollback).
  Check the new boot file as the daemon user. Stage changes beside the live
  file for relative paths; keep the latter until stop. Require two zero exits
  and review [warnings](../docs/reference/operations.md#config-validation):
  `--check --strict` exits 1 on warnings, `doctor` can warn on 0. Reconcile
  and recheck after resolving pending transactions.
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
    Stop controllers from sending these fields before downgrading.
    Unlike the TOML reader, 0.90.4 `AddNeighbor` and `SetPeerGroup` can
    return success and discard all eight fields, including `passive = true`.
  - Omit `[global.next_hop_tracking]` from the rollback file. Reload
    alone does not stop tracking. Remove `rank_by_validation` from `[rpki]`
    (even `false`). Replace cache host names with `IPv4:port` or `[IPv6]:port`.
  - Remove `rib_in_post` from `monitor`. If alone, remove the collector or
    choose `rib_in_pre`, `rib_out_post` or `loc_rib`. None gives the same
    post-import view.
  - Drop `protocol` (even 186), `policy`, `resolve_via_table`,
    `allow_default_route` and `preferred_sources` from `[[fib_tables]]`. Omit
    tables unsafe without filters. Routes needing lookup won't install.
    Replace unsupported `table_id = 254` with a separate table and `ip rule`
    or omit it.
  - Remove `[[networks]]`. Inject with `rbgp rib add` after each start or
    announce elsewhere before stopping.
  - Stop clients sending `vrf`: 0.90.4 can act on the global peer instead.
    Move traffic off VRF neighbors and `[[fib_tables]]` entries and remove
    them from the rollback file. Without SRv6, an **unprepared** stop drains
    the routes without a reload. Verify both families in each VRF table.
  - Remove `[srv6]`, `[[srv6_locators]]` and `[[vrfs]]`. After moving traffic
    remove them from the **running config** too. Reload, wait for empty `rbgp
    vrf` and [verify SID and import
    removal](../docs/how-to/srv6-vpn-edge.md#check-readiness-and-recovery)
    before stopping. The old daemon cannot clean up.
  - Check that peers no longer hold stale routes through forwarding paths
    you removed. If you cannot check, wait out their GR and LLGR retention
    before reconnecting. Keep `gr-loss-*.toml` in the state directory.
    0.90.4 ignores these records and can signal preserved forwarding, even
    for both VPN families after you removed the last VRF.
  - Run 0.90.4 `rustbgpd --check --strict` on the rollback file before
    stopping. Repeat to exit 0: each unknown field can stop it. Install only
    after stopping. Check [transaction
    files](../docs/how-to/deployment.md#rollback) before and after stop. Run
    `rbgp config diff --history N` before restoring history. Newer settings in
    eligible entries can cause false missing external source errors.
  - Verify winners and exports at peers: unicast validation ranking returns
    and route servers withhold `NO_ADVERTISE` again.
- **Rolling back to 0.90.4 with `[[fib_tables]]`? Do not prepare the stop.**
  Follow [Rollback with kernel route tables](../docs/how-to/deployment.md#rollback-with-kernel-route-tables)
  instead of the preparation and stop commands below. Cancel any earlier
  preparation with `rbgp prepare-restart --cancel`. The old daemon ignores
  the delta file and rejects the entire v6 receipt, even for protocol 186.
- Move traffic off kernel routes and verify the alternate path. Even after
  preparation, 0.90.4 tries to remove unicast routes at shutdown. Both
  versions can remove BLACKHOLE discards and EVPN routes. Check
  [both families after each restart](../docs/how-to/deployment.md#upgrade).
- Upgrade the daemon before `rbgp fib-table set`. Repeat `--protocol`,
  `--policy`, `--allow-default-route`, `--resolve-via-table` and each
  `--preferred-source` you need on [every
  upsert](../docs/reference/configuration.md#changing-the-route-protocol).
  0.90.4 ignores all five RPC fields and can install unfiltered routes. Load
  `.rpol` first, then name its policy on the table in a second reload. To
  retire it, restore equivalent restrictions or remove the table in the same
  edit. Check `rbgp rib fib` and the kernel before removing the `.rpol`
  reference in a separate reload.
- Check state directory space and write access. Verify the daemon can create
  its Unix socket. 0.90.4 skips the `gr-restart-check.toml` probe. The new
  daemon refuses preparation if the probe fails or takes over five seconds.
  ```sh
  sudo -u rustbgpd rbgp prepare-restart
  ```
- On failure leave the service running. Wait for prior restarts. Check **Keeps
  routes** per peer (`no`: no retention). Treat the new CLI's shortest
  retention as an upper bound. Allow time for dynamic peers to dial back.
  Cancel with `sudo -u rustbgpd rbgp prepare-restart --cancel`.
- Without kernel tables [prepare before
  rollback](../docs/reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
  Otherwise plain GR peers drop routes on shutdown notification. Notification
  GR (RFC 8538) can retain on either stop.
- Stop one router within five minutes of preparation (stop deadline, not
  retention time).
  ```sh
  sudo systemctl stop rustbgpd
  ```
  Require `systemctl is-active rustbgpd` to print `inactive` (exit 3). Repeat
  [offline checks](../docs/how-to/deployment.md#upgrade). Keep the daemon
  stopped even for migration dry runs. Input, output and normalized config
  must each fit in 64 MiB.
- Keep the state directory without conversion. Install new keys only after
  stop. Rebuild derived images on the new container for the glibc fix. For
  source or tarball installs grant config directory write access only for
  persistent edits; SIGHUP needs read access.
- Exempt tarball installs from `needrestart` (`.deb` does this). See [package
  steps](../docs/how-to/deployment.md#package-upgrade-and-rollback).
- After replacement check `ExecStart`, start manually and verify routes at
  peers before stopping another router. For systemd tarball upgrades or
  rollbacks, first copy `share/systemd/rustbgpd.service` and
  `share/systemd/rustbgpd@.service` to `/etc/systemd/system/`. Run `sudo
  systemctl daemon-reload` and, on `start-limit-hit` within ten minutes, `sudo
  systemctl reset-failed rustbgpd`.
  ```sh
  sudo systemctl start rustbgpd
  sudo -u rustbgpd rbgp health
  sudo -u rustbgpd rbgp summary
  ```

##### RPKI and ASPA

- Check imports **everywhere before the first upgrade**. IPv4/IPv6 unicast now
  ignores validation by default: Invalid can beat Valid with lower
  `LOCAL_PREF`. For [old
  ranking](../docs/reference/configuration.md#validation-states), set
  `rank_by_validation = true` in `[rpki]` in each boot file and restart. Match
  caches and settings across the AS.
- To block Invalid routes from forwarding and export, put two `action =
  "deny"` rules before all permits on each eBGP import: `match_rpki_validation
  = "invalid"` and, separately, `match_aspa_validation = "invalid"`. If caches
  can differ, add the origin rule on iBGP imports too. To archive Invalid
  routes on receive-only collectors, skip both denies and disable exports.
- Apply denies on 0.90.4 with `rbgp reload` without the new key. Wait for
  imports. Without Route Refresh or [complete retained
  input](../docs/reference/configuration.md#policy-integration), request
  reannouncement or reconnect.
- Read `rpki.invalid_route_policy` and `aspa.invalid_route_policy` in `rbgp
  --json doctor` even on exit 0. Missing iBGP rules can warn with shared
  caches. On iBGP-only reflectors ASPA may have no peers to check.
- Check `rpki.vrp_table` before and after restart. Ask peers to wait for
  expected data in `rbgp rpki caches`. Until then the denies allow `not_found`
  origins and `unknown` ASPA paths.
- Check `validation_state` on **all** local routes. Correct or withdraw
  Invalid ones at source: they bypass import policy and best-route lists can
  hide them.
  ```sh
  rbgp rib received 0.0.0.0 -j
  ```
- Check RTR v2 caches for ASPAs listing the customer as its own provider. Code
  9 rejects the transfer including VRPs, keeping old data until expiry.
  Provider AS 0 means no providers and appears only if no cache lists another.
- Budget `max_records_total` for two copies during full refresh. Serial
  updates free replaced rows after applying. Each evaluation sees both old
  tables or both new ones when one transfer changes VRPs and ASPAs.
  `retain_pre_policy` permits local rechecks even with `local_revalidation`
  off. Request reannouncement for routes lost to received-prefix limits.
- Check [RTR
  errors](../docs/reference/aspa-conformance.md#changes-in-8210bis-32).
  Refused increments, No Data Available and changed Serial Notify session IDs
  force full retries. Corrupt Prefix PDUs and conflicting session IDs in
  unsolicited or duplicate replies clear data; Transport Failure (10) keeps
  it.
- With caches but no validation policy or ranking, `--check` can print a note
  before `config OK`, not a strict warning. Read `Expire(s)`
  (`effective_expire_seconds`) in `rbgp rpki caches` as a capped interval, not
  time left. Inspect VRPs with `rbgp rpki list [PREFIX] [--below]
  [--origin-asn N]`.

##### Route servers

- Check receipt at each member, not just `Established` or server exports. For
  [FRR](../docs/cookbook/route-server-migration.md#frr) receiving nothing
  check `no neighbor ADDRESS enforce-first-as`. Check member filters on routes
  sent back: reannounced stale routes can replace the next hop and AS path,
  then disappear before the source returns.
- With `honor_blackhole` remove Communities (8) from
  `discard_path_attributes`, even inherited lists. With `next_hop_ownership =
  "strict_peer"` check `max_prefixes` for IPv6 and IPv4 over IPv6. Matching
  global hops pass without link-local companions. Look for `foreign_next_hop`
  on mismatch and `unverified_link_local_companion` only on link-local
  sessions.
- Review copied filters **on 0.90.4**. From
  [hygiene.rpol](../examples/route-server/hygiene.rpol) copy
  `outside-routing-table` and `reject-outside-routing-table`. Insert the
  latter after `reject-special-purpose` in `import_chain`. They reject IPv4
  shorter than /8, IPv6 shorter than /16 or outside `2000::/3`, multicast,
  6to4 more-specifics and 6bone.
- Remove member `import_policy_chain` overrides or repeat all global filters
  there, including `reject-long-prefixes`. Run `rbgp reload` and verify
  **before** changing session settings.
- To keep blocking other clients' `NO_ADVERTISE` routes (including
  `BLACKHOLE`), set `interpret_rfc1997 = true` on receivers or their group on
  0.90.4. This also blocks `NO_EXPORT` and `NO_EXPORT_SUBCONFED`. Use export
  policy for selective blocking. By default only `NO_ADVERTISE` added by
  policy or `honor_blackhole` still blocks relay.
- Reconnect dynamic members of changed groups: settings and policy persist
  even after Route Refresh or a `converged` reload. Reload resets affected
  static sessions. Check `Interpret RFC 1997` in `rbgp neighbor PEER` and
  verify at members.
- Remove exceptions for control prepends: they repeat the member's original
  leftmost ASN, not an export prepend. Check `rs_control_prepend` with `rbgp
  rib --prefix PREFIX advertised PEER --explain`.

##### Route reflectors and other BGP peers

- Check static clients using `orr_vantage = "peer_address"` (alias
  `"peer-address"`), including inherited settings. For unspecified, loopback
  or reflector router-ID addresses use a literal topology address. Validation
  now catches these before startup. Either `linkstate` or `linkstate_vpn`
  counts as a topology feed.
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
- Expect to lose **all families**, including unicast and VPN, when stopping
  0.90.4 with plain GR and `l2vpn_evpn` (`EVPN neighbor` in
  `prepare-restart`), even on reflectors. The new daemon retains them unless
  forwarding for any family.
- Check each family after replay. Peers setting Restart State get
  [End-of-RIB](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors)
  without waiting for others. Slower peers' routes can disappear after
  `Established`.
- Check [GR and LLGR](../docs/reference/rfc-notes.md#all-gr-families-retained)
  Forwarding State bits per family. Advertise preservation only if forwarding
  survives. A clear bit drops stale routes for that mode on reconnect. After
  crash recovery withdraws routes for a removed FIB table or family, bits stay
  clear across reloads and restarts while peers may retain old routes,
  including LLGR beyond the restart window. For repeated LLGR capabilities the
  last wins.
- Size dynamic `burst` and `rate_per_minute` for reconnects even while
  replacements wait. In any-AS ranges a changed AS inherits neither routes nor
  counters. Inbound retries after loss during OPEN skip the four-minute wait.
  After outbound attempts expect five seconds.
- Check ORF export policy. Invalid `REMOVE` lengths clear the family filter.
  `DEFER` without an accepted filter type no longer replays. Send plain
  ROUTE-REFRESH or negotiated `IMMEDIATE` ORF. After initial End-of-RIB
  `refresh-out` sends enhanced markers to capable peers except families
  awaiting ORF.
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

- Save desired rules outside the daemon. Update `ListFlowSpecRoutes` readers
  before upgrade: absent or zero `page_size` gives 100 rows at most, not all
  (maximum 1,000). Follow `next_page_token` until empty. On `ABORTED` discard
  partial results and [retry](#grpc-clients). Return `ListLeasedKeys` tokens
  unchanged.
- Check for draft “redirect to next hop”. Global and VPN FlowSpec ignore
  nonempty hops fitting in `MP_REACH_NLRI` instead of resetting. Export sends
  an empty field.
- Skip incompatible headers on replay. Plain, leased and guarded adds reject
  ICMP with ports or TCP flags and protocol or fragment tests excluding
  required transport headers (`INVALID_ARGUMENT`). Other contradictions can
  pass. Delete old rules by saved key. Split rules can activate old filters.
  These checks exclude learned routes.
- Leave `value` empty for FlowSpec types 1 and 2, `prefix` empty otherwise, or
  expect `INVALID_ARGUMENT`. To delete a pre-0.91 rule, clear only that unused
  field in its saved key.
- In `AddFlowSpecRequest.actions`, set a supported action in each entry.
  Unknown or unset actions return `INVALID_ARGUMENT` with the index.
  Empty lists still work.
- Replace `0x+1` with `0x01` in masks. Remove negative and NaN traffic
  rates from `.rpol` communities `0x8006` and `0x800c`. Zero discards traffic.
- Before [restarting a
  controller](../docs/reference/operations.md#restart-one-of-two-flowspec-controllers),
  verify both paths and actions at the receiver. Withdraw the restarting
  controller's copy, verify the surviving action and keep renewing the other
  controller's leases. Don't rely on `gshut` to move iBGP rules.
- Replay after upgrade **or rollback**. Replay leased rules with
  `AddLeasedFlowSpec` and renew the returned generation. Get a fresh window
  before replaying guarded rules with `AddGuardedFlowSpec`. Schedule from
  `lease_remaining_ms`, not requested duration. Check [outcomes and
  acknowledgements](../docs/reference/v1-stable-contract.md#controller-upgrade-and-rollback),
  `rbgp flowspec advertised PEER` on both controllers and both copies and
  actions at the receiver before stopping the other controller. `Tx Pfx` in
  `rbgp summary` counts unicast only.
- With `validation = "rfc9117"` a covering route change alone can qualify a
  replacement rule. Losing winner and cover stops backups based on the old
  cover.

##### EVPN reflectors and VTEPs

- For `ApplyEvpnRuntime`, including `validate_only`, check the
  [operator role and listener cap](#grpc-clients) before upgrading.
- On VTEPs, give each `[[evpn_ip_vrfs]]` a unique `rd`. Replace
  `255.255.255.255` in `[[evpn_instances]].local_vtep_ip` and `0.0.0.0`
  or `::` in `[[ethernet_segments]].originator_ip` with the VTEP address.
- Check Linux L3 neighbors for `proto bgp` before restart. After IPv6 MTU
  drops 0.90.4 could skip [unmarked
  neighbors](../docs/reference/known-issues.md#resolved). The new daemon
  retries on recovery.
- Free FIB tables before later IP-VRF assignment. Restart for the first L2VNI,
  `advertise_svi_mac` or IP-VRF absent at startup. Without an initial L2VNI
  remove one IP-VRF per reload. Split edits that briefly reuse RDs, share VNIs
  between segments or unlink a `gateway_ip` overlay from its L2VNI.
- Check reflected Ethernet A-D per ES routes after restart. Partial on ESI
  Label Extended Communities no longer withdraws them. Review [wire
  changes](#route-reflectors-and-other-bgp-peers).
- Check MAC/IP and SVI routes after bridge or VLAN edits. Local `sticky_macs`
  use sequence zero. L2VNI edits clear stale `rbgp evpn instances` status and
  errors. Type 5 gateways prefer original advertisers before single-active
  failover.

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
- Review [BFD profiles](../docs/reference/reload-matrix.md#bfd_profiles).
  SIGHUP can add and attach profiles and edit or remove unused ones. Apply
  profiles first if also editing ranges beyond `bfd`, FIB or EVPN tables,
  `honor_graceful_shutdown`, `honor_blackhole`, TCP-AO keys or listener
  MD5/GTSM. Transactions accept profile edits alone.
- Restart for in-use profiles or move all users first, including disabled and
  interface-only peers, groups and ranges. Reload again after the last leaves
  if `rbgp config last-reload` says `[[bfd_profiles]] (reload again, no
  restart)`.
- Change dynamic MD5, GTSM and range `remote_asn` by SIGHUP. Verify on the
  next connection.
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
- Remove imported FRR `network` prefixes that require a matching route. Plain
  `network` now becomes `[[networks]]`, which rustbgpd always announces.
- Check FRR `route-reflector-client` set only in inactive families. Import
  warns and leaves it off.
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

- Compare RFC 8950 output before deploying. IPv6 blackhole rules no longer
  deny or change marked IPv4 routes.
- Before switching `rs-config-render` verify a nonzero IPv4 router ID, usable
  peering addresses and member ASNs distinct from the server's. For
  ARouteServer clear prefix host bits and check lengths even in unused IRR
  bundles. On exit 2 fix input and rerender.
- Check `--min-prefixes` against distinct rendered IRR entries. Duplicates
  count once and can put receipts below minimum.
- Check IXP Manager v7.4 martians even without registry filters. They override
  registration and RPKI validity. Check IPv4 shorter than /8, `200::/7`,
  `64:ff9b::/48` and 6to4 with private IPv4.
- Check ARouteServer IPv6 against `2000::/3`. Prefixes outside it, even
  covering routes, fail.
- Keep IXP Manager candidates outside live state and free of `..`. On
  activation exit 6 after refusal, keep journal and fence. [Retry the release
  notification](../docs/cookbook/ixp-manager-route-server.md#4-let-ixp-manager-drive-it)
  without reactivating.
- Upgrade Birdwatcher with the renderer for reason 3 (`BOGON`) on new
  rejections. Use distinct IPv6 link-local peer addresses across interfaces:
  duplicates give HTTP 502 on any inventory read, even for unrelated peers.
- Replace HTTPS in Birdwatcher `--grpc-addr` with a Unix socket or
  token-protected loopback HTTP. HTTPS prevents startup.
- Without aliases expect both unicast families in `master`. On HTTP 403 raise
  `--max-routes` for `Number of routes` or `--max-scan-routes` for `Route
  scan`.
- Parse space-separated Birdwatcher `state_changed` timestamps. Count all
  families in `routes.exported`.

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

- Check `rbgp` variables; omit optional flags for defaults. Empty values exit
  64 for `--expected-runtime-snapshot-token` on `config plan` or `config
  rollback`, EVPN `add-mac-ip` or `delete-mac-ip` `--ip`, the `rib received`
  peer, `--explain-peer`, `rib advertised --explain --rd` and `policy compare
  --replace`.
- On 0.90.4 repeat connection options for `config confirm` and `config abort`.
  Preview rollback with `rbgp config diff --history N`. Restart on an ID
  without state. After oversized or incomplete replies check the outcome
  before retrying.
- Check for reload refusal on exit 1 from `rustbgpd --diff` or `rbgp config
  diff` before applying. Dataset changes alone also give `config diff` exit 1.
- If rotation interrupts `rbgp reload`, check `rbgp config last-reload` with
  the new token before retrying.
- Drop `--prefix` before `rib add` or `rib delete`. Put `--family` after
  FlowSpec write actions; pass it once on FlowSpec, VPN, labeled and BGP-LS
  listings. Drop `--route-type`, `--neighbor` and `--rd` before non-list EVPN
  actions.
- Choose `--json` (`-j`) or `--json-lines`. Both together exit 64 even across
  a subcommand. Also expect 64 for missing neighbor addresses, `neighbor
  --wide` with actions, invalid policy test directions, EVPN types outside 1–6
  or BGP-LS NLRI types outside 1–65535. Impossible event filters exit 1.
- Handle nonzero import explain exits for disabled caches even on path ID 0
  (0.90.4 can return 0 to a new CLI). After enhanced refresh completion or
  timeout, `withdrawn` on omitted paths means withdrawal, not policy denial.
- Validate whole snapshots for `rbgp diff advertised`. Even with `--neighbor`,
  bad rows or conflicting peer ASNs elsewhere give exit 2 instead of 0 or 1.
  Allow `GetGlobal`; expect no eBGP `LOCAL_PREF`. LLGR-stale iBGP gives exit 2
  unless you ignore both `local_pref` and `communities`. Retry after recovery.
  Remove `+` inside hex values.
- Regenerate `from-bmp` snapshots for global and instance peers sharing an
  address. Later global updates and withdrawals count: complete captures can
  now pass, newly visible malformed updates can fail (exit 2). Compare
  preserved AIGP and community Partial flags.
- For [reflection](../docs/how-to/ribdiff.md#compare-vpn-and-evpn-reflection),
  parse `rbgp diff snapshot from-bgp` as `rbgp-ribsnap/3` (`capture` and hex
  `nlri` instead of `prefix`). Use `rbgp diff snapshots --family` with
  `vpnv4`, `vpnv6` or `evpn`, not `diff advertised`. Keep the newer CLI
  to compare these files after rollback. The 0.90.4 CLI rejects `capture`
  and exits 2.
- On snapshot exit 2 check for incomplete BMP captures or peers without
  unicast. Give `rbgp diff snapshot from-mrt` unicast-only `TABLE_DUMP_V2`.
  Unsupported RIB subtypes and unknown or empty AS segments reject the dump
  (2, formerly 0 for bad segments).
- In [MRT checks](../docs/how-to/offline-import-check.md) count ASN width
  changes at refresh markers as new sessions. `unmatched_peers` can include
  configured peers. Handle `rustbgpd --check-mrt` exit 2 if no UPDATE matched
  an evaluable peer.
- Keep auto-discovered doctor config in a regular file. Only explicit
  `--pre-upgrade CONFIG` accepts pipes or process substitution.
- Distinguish
  [doctor](../docs/reference/operations.md#support-bundles-with-rbgp-doctor)
  failures (2), warnings alone (0) and command errors (1). Collect bundles as
  the reader: files and archive entries use `0600`. To replace a regular
  `--output` file, get write access to its directory. Reopen the path. Review
  format 2 policy, communities and identities before sharing. Check older
  bundle permissions too.
- Check `config_history.writable`, `config_history.disk` and
  `config_history.current` separately from `config_dir.writable`. Inaccessible
  history, retained panics and failed EVPN core isolation can fail doctor.
  Review `config.transaction`, restart delays, reload timing, `.rpol` errors
  and Linux MD5 and TTL drops. Allow new commands in messages.
- Check ownership and permissions up through all parents of
  `runtime_state_dir` for `state_dir.writable`. Verify group write access if
  doctor cannot identify the daemon group. On `ownership_ambiguous`, match the
  stop-hook directory to the instance before use.
- For `malformed settlement metric` under `upgrade.settlement`, check
  `bgp_runtime_config_settlement_active` and rerun `doctor --pre-upgrade`
  before stopping.
- Check both default BGP listeners for port conflicts. Over Unix sockets
  doctor warns instead of probing loopback without a verified shared network
  namespace. Single-stack hosts can lack one loopback address if the other
  works.
- Read `rbgp summary --wide` state earlier, not last. `PfxRcd` ends the row
  (`-` unless Established). Text cuts descriptions to 32 columns, JSON keeps
  them. `--state` and `--peer-group` filter both.
- Without `--neighbor`, `rbgp policy stats` text now omits chains with no
  route evaluations and term rows with no hits, then one `Not shown:` line.
  `--all` restores full text. JSON stays full. Match `(can roll back)` on
  eligible `rbgp config history` rows and `(newest, not necessarily running)`
  instead of `(latest)`.
- `rbgp neighbor <addr>` text shows the configured max-prefix action with the
  separate restart time; JSON detail keeps the API effective disposition.
  `rbgp rib received PEER --rejected` with an empty list appends
  `(peer state: ...)` in text; the rejected-route table widens its Detail
  column for long reasons instead of shifting later columns.
- Expect `-s` and TLS/token-file paths (never values) in `next:` hints for
  `rbgp neighbor add`, `neighbor disable` and `gshut`. Missing RFC 8212 policy
  triggers an add warning on stderr even with `--json`.
- Expect `ok` instead of `warn` for `rbgp doctor` checks
  `rpki.invalid_route_policy` and `aspa.invalid_route_policy` if no eBGP peer
  or route-server client is configured or connected. Departed `retention_only`
  peers don't count.
- Drop BIRD `define` of a single ASN or IP address from expected `not
  translated` entries (text and JSON). If these were the only omissions, `rbgp
  config import` exits 0 instead of 2.
- Address-family names and aliases now use one parser on every command, so
  accepted aliases such as `vpnv4`/`vpnv6` work in `neighbor refresh-in` and
  snapshot commands too; an unknown name lists the accepted spellings for
  that command.

##### Output parsers

- Accept `rbgp-json/1.9` for `--json --json-version 1` and `rbgp-json/2.1` for
  `--json --json-version 2`. Parse `page_version.epoch` as a decimal string on
  paged VPN, labeled and RTC lists (`--limit N`) and `evpn best`.
- Accept `rbgp-rib/1.3` on every `rbgp rib --json-lines` stream. Routes can
  have `next_hop_unreachable` (with next-hop tracking) and `configured` (from
  `[[networks]]`).
- Allow a leading column in `rbgp rib vpn`, `rib labeled`, `rib rtc` and `rib
  bgpls` with stale routes (`S` GR, `L` LLGR, blank fresh). Prefer JSON
  `stale` and `llgr_stale` (absent means false).
- Parse community strings on rejected routes, EVPN events and diffs, including
  large communities in diffs. Accept `NO_EXPORT` for `65535:65281` on VPN,
  labeled and RTC routes.
- Parse one JSON event per line, no output for empty lists. Text withdrawals
  omit empty `from`. Allow AS path length, `LOCAL_PREF` and MED bounds in
  `policy get`. `top` sorts IPs numerically, drops columns on narrow screens
  and honors `TERM=dumb`.
- Accept `enabled` on `gshut` and `peer_group` on `peer-group attach`. In
  `prepare-restart` allow dynamic and kernel-route notes, per-peer
  `is_dynamic` and `kernel_routes` (older daemon: JSON `null`, RPC absent).
  Expect `systemctl restart rustbgpd` or SIGTERM/SIGINT guidance: `rbgp
  shutdown` closes all sessions without preparation.
- Allow ASPA and `rank_by_validation` in best-path explanations (old daemons
  omit the flag and always rank). With `--explain-peer`, expect `Adv-PathID`
  only for positive send maxima. Export explains one path; check
  `add_path_send_max` and `prefix_admission` before counting others.
- Parse import/export TOML `statements` with `unmatched_statements` (up to 32
  per policy) and `unmatched_statements_omitted`. Check `.rpol` export
  `term_traces_omitted`.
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
- Separate `summary.dynamic_ranges_with_resets` from
  `summary.sessions_will_reset` in plan and diff JSON. Sequential reloads can
  reset peers before overrides apply; transactions use final settings. For
  rotations read `neighbor_tcp_ao_changed` and
  `dynamic_neighbor_tcp_ao_changed` under `reload_applied`. Check live
  `policy_files.datasets` and `policy_files.rpol_files`. Check credentials
  separately (`token_certificate_and_key_files`: `not compared`).
- Check diff JSON `reload_applied.bfd_profiles` for edits,
  `restart_required.bfd_changed` for profiles requiring restart and
  `reload_again.bfd_profiles` for second reloads. Check `vrfs_changed`,
  `srv6_changed` and `srv6_locators_changed` under both `reload_applied` and
  `restart_required` for SRv6.
- Treat explicit defaults, empty `[bmp]`, `[rpki]` or `[gnmi_dialout]` and
  `worker_threads = 0` as omitted in previews. Renumbering `.rpol` sets alone
  no longer signals an import change.
- Parse `--json` for plans, applies and rollbacks. Text replaces `Status:` and
  section lines with sentences and names up to ten affected peers. Allow
  inherited `role` and `remove_private_as` in `config effective`, local
  address, ASN and mode on peers and groups.
- Use `rollback_eligible` in `config history`. The newest row may not be
  running and cannot roll back. Expect more `principal` values. Read pending
  `config status` commands on stderr. After failed undo check stdout
  (`human_text` in JSON), not another rollback hint in history previews. Allow
  file and line on `config last-reload` load errors.
- Read JSON `bundle` or, if stdout closed, stderr for the doctor bundle path.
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
- [Retry](../docs/reference/api.md#error-taxonomy) `UNAVAILABLE` on busy
  sessions, queues, registration, cache startup and shutdown. Check
  `CONFIG_RETRY_LATER` and `policy_preflight_busy`. Retry scoped peer reads
  after startup roster load; missing peers can then return `NOT_FOUND`.
- Send `GetNeighborState.compare_interface` only with `compare_address`, even
  for unbound interface-only neighbors. Drain or close gNMI `ONCE` streams to
  free subscription slots.
- Retry `ReplayOutbound` after a five-second start timeout. Repeat
  `SetGracefulShutdown` after busy refusal (the setting persists). After
  failed `ResetNeighbor` check for a closed pending connection.
- On `FAILED_PRECONDITION` retry advertised reads after catch-up. Resolve
  missing Route Refresh before retrying policy changes. Handle `NOT_FOUND` for
  undefined neighbor sets.
- On `ExplainBestPath` `NOT_FOUND` prefer `ErrorInfo.reason`
  (`PEER_NOT_REGISTERED` or `NO_PATHS`) over text. Allow missing details on
  older daemons. Expect `CACHE_DISABLED`, not `NOT_SEEN`, from
  `ExplainImportPolicy` even with an explicit path ID, including zero.
- Avoid `path_id = 4294967295` (`u32::MAX`), reserved for `[[networks]]`.
  `AddPath`, `AddLeasedPath` and `DeletePath` reject it with
  `INVALID_ARGUMENT`.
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
- Once you configure [neighbors in a VRF](../docs/reference/configuration.md#bgp-neighbors-in-a-vrf),
  key API lists by address and `vrf`, not address alone.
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

- [Reconnect `WatchEvents`](../docs/reference/api.md#watch-unified-events)
  after restart. Wait for response headers, then buffer events while taking a
  snapshot. Start over on `STREAM_LAGGED` or closure. With `rbgp events
  watch`, wait for `watching` on stderr even with `--json`.
- Process BMP `loc_rib` dumps in arrival order, not prefix order. Changes and
  withdrawals, even for unseen routes, can precede End-of-RIB. A missed change
  forces reconnect and a new dump, resetting all views. Peer Down reason 2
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
- Alert on ERROR for panics. Read `suppressed` on repeats and `routes` on FIB
  plan failures. Include DEBUG for RIB refresh, End-of-RIB and connections
  beyond ten per peer in ten seconds. Allow `nlri_involved=none` on `malformed
  UPDATE captured in full`.
- For per-route logs, set `RUST_LOG=info,rustbgpd::blackhole=debug`,
  `RUST_LOG=info,rustbgpd_evpn_linux::reconcile=debug` or
  `RUST_LOG=info,rustbgpd::fib_runtime=debug`. See [log
  levels](../docs/reference/operations.md#key-log-messages).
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
