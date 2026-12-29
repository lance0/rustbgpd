### Upgrade notes

- **`rs-config-render`: check which routes the new filters reject before you
  activate a new result.** The other members lose those routes after the reload.
  - For IXP Manager data they now reject the whole v7.4 martian list, also for
    members without registry filtering: for example IPv4 shorter than /8,
    `200::/7`, `64:ff9b::/48` and 6to4 with private IPv4. For members with
    registry filtering this includes such prefixes that are registered or
    RPKI-valid.
  - For ARouteServer data they now reject all IPv6 outside `2000::/3`, including
    shorter prefixes that cover it.
  - It now exits 2 for a member that uses the route server's own AS or a session
    address such as `0.0.0.0` or IPv6 link-local. For ARouteServer data it also
    does so for invalid prefixes or length bounds, duplicate member addresses
    and passwords over 80 bytes.
  - It warns if an ARouteServer client can send blackhole requests but has no
    registered prefix in its address family. Those requests are all rejected.
- **Copied route-server example.** Your copy does not change by itself. Copy the
  prefix set `outside-routing-table` and the policy
  `reject-outside-routing-table` from the new `hygiene.rpol` of the
  [example](../examples/route-server/README.md), add the policy to
  `import_chain` after `reject-special-purpose`, and reload. It rejects IPv4
  shorter than /8, IPv6 shorter than /16 or outside `2000::/3`, multicast, 6to4
  longer than /16 and 6bone.
  - A member's own `import_policy_chain` replaces `import_chain`. Member
    examples in the earlier migration guide left out `reject-special-purpose`
    and `reject-long-prefixes`. Remove such a chain or list every filter in it.
- **Birdwatcher adapter.**
  - Upgrade it together with `rs-config-render`. An older adapter shows no
    reason for the newly rejected routes; the new one shows reason 3 (`BOGON`).
  - It now exits at startup if `--grpc-addr` or `BIRDWATCHER_ADAPTER_GRPC_ADDR`
    starts with `https://`, which never worked. Use `unix:///absolute/path`, or
    an `http://` listener on loopback that requires a token.
  - Without protocol aliases, the `master` tables now hold IPv4 and IPv6 unicast
    routes even if all sessions use IPv6. If a table returns HTTP 403, raise
    `--max-routes` for a `Number of routes` error or `--max-scan-routes` for a
    `Route scan` error.
- **Copied Envoy mTLS example.** Add `alpn_protocols: [h2]` under the listener's
  `common_tls_context`. Without it, gRPC clients that require ALPN cannot
  connect.
- **`rbgp config import`: write to a new file and compare the neighbors** if you
  repeat an earlier import. It can contain sessions that were skipped before.
  - The exit code for the same source can change: 0 to 2 (written, review
    needed) for new warnings, 2 to 0 for settings now translated, and 3
    (refused) to a written file.
  - FRR `remote-as external` becomes `remote_asn = "external"`, which accepts
    any AS except your own. FRR `bgp bestpath as-path multipath-relax` becomes
    `multipath_relax = true`, which does not turn on ECMP by itself.
  - FRR `neighbor PEER maximum-prefix` directly under `router bgp` is now an
    IPv4 unicast limit. A member with `restart` keeps its group's
    `warning-only`; the restart interval is not imported. With `force`, FRR also
    counts filtered routes, but the imported limit counts accepted routes only.
  - BIRD numbers and addresses from an earlier `define` are resolved, and
    `graceful restart on` or `off` is kept. Set `graceful_restart` by hand for
    `graceful restart aware`, and `hold_time` where the report says that BIRD
    has only a keepalive time.
  - A BIRD neighbor with no channel, or only an EVPN one, now gets a warning. It
    can come up with the default families: set `families` or remove it.
  - GoBGP `hold-time = 0` becomes 90 seconds, which GoBGP 4.12.0 offers; 0 would
    turn timers off. Check the OPEN that your GoBGP sends.
  - A GoBGP neighbor that replaces a family of its peer group without a prefix
    limit now gets a warning: in rustbgpd it inherits the group's limit and can
    shut down. Move it to a group without the limit.
  - For more settings to review, see the report and the
    [migration guide](../docs/cookbook/route-server-migration.md).
