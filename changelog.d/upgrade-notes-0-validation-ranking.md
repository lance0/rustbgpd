### Upgrade notes

- **RPKI and ASPA: check for Invalid routes before the first upgrade.**
  With a cache configured, 0.90.4 compares origin state, then path state,
  before `LOCAL_PREF`. Ranking alone never rejects a route. Under the new
  default an accepted Invalid route can win on `LOCAL_PREF` or `AS_PATH`
  length even when a Valid alternative exists.

  If you use validation caches, do this everywhere **while still on 0.90.4**:

  1. Before any permit on each eBGP import chain, put two separate rules
     with `action = "deny"`: one with `match_rpki_validation = "invalid"`
     and one with `match_aspa_validation = "invalid"`.
  2. Where caches can differ, add the origin rule on iBGP imports too.
     A route accepted by one router can be Invalid on another.
  3. Run `rbgp reload` and wait for the rules to take effect everywhere.
     Run `rbgp doctor` and read the RPKI and ASPA policy checks. Warnings
     alone give exit 0. The RPKI warning stays if you omit the iBGP rule
     because the routers share caches. Check `rpki.vrp_table` separately
     in `rbgp --json doctor` for cache readiness.
  4. Run `rbgp rib received 0.0.0.0 -j`. Check `validation_state` on local
     routes and correct or withdraw Invalid announcements at their source.
     They bypass import policy. `rbgp rib -j` shows only winners and can
     hide a route that will win after the upgrade.

  After a restart, routes start as `not_found` (ASPA: `unknown`) until
  cache data arrives, as in 0.90.4. Denying Invalid does not block them
  during that interval. By default, changes to validation data trigger
  Route Refresh on affected sessions. `[rpki] local_revalidation = true`
  rechecks stored unicast routes instead. It needs a restart and used
  [137–183 extra bytes per retained route](../docs/perf/rpki-local-revalidation-2026-10-13.md)
  in a route-server test. Without Route Refresh or complete input kept by
  `local_revalidation` or `retain_pre_policy`, import policy waits for
  reannouncement or reconnect.

  Only if you need the [old order](../docs/reference/configuration.md#validation-states),
  set `[rpki] rank_by_validation = true` as you upgrade each router.
  Use the same setting and caches throughout the AS. A reload cannot
  change it. Remove the key before rollback: 0.90.4 refuses even `false`.
