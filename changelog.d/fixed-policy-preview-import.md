### Fixed

- [`rbgp policy test --direction import`](../docs/reference/rpol-language.md#live-rib-policy-dry-runs)
  no longer counts `set next-hop self` as a change on a route that already
  has the address import installs. Its samples now stop at about 3 MiB, so
  the response stays within a client's default message limit; the output and
  the new `samples_truncated` field say so, and the counts stay complete.
  `rbgp policy compare` now names the interface of a link-local source
  neighbor (`ComparePolicyRoute.peer_interface`), so two neighbors with the
  same address can be told apart. The MCP tools `rbgp_test_policy`,
  `rbgp_get_policy_stats`, `rbgp_list_route_events` and
  `rbgp_list_session_events` name it too.
- `rbgp policy test` now resolves `prepend as self` to the daemon's ASN. It
  reported every route such a term matched as rejected. `rbgp policy test`
  and `rbgp policy compare` now refuse an export candidate that uses
  `prepend as peer`, as configuration does.
