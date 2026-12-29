### Upgrade notes

- **RPKI and ASPA results no longer change which route wins by themselves.** This
  affects you if you have an RPKI cache and your import policy accepts Invalid
  routes. Until now such a route ranked below every other route for its prefix.
  Now it can win, for example with a higher `LOCAL_PREF` or a shorter `AS_PATH`.

  Before you upgrade the first router:

  1. On every eBGP session, add two import rules with `action = "deny"` before
     any rule that permits: one with `match_rpki_validation = "invalid"`, one
     with `match_aspa_validation = "invalid"`.
  2. If your routers use different caches, add the `match_rpki_validation` rule
     on iBGP sessions too. A route that one router accepted can be Invalid on
     another.
  3. Run `rbgp doctor`. It warns while a session lacks these rules. If you left
     iBGP sessions without the rule because all routers use the same caches, the
     RPKI warning stays.
  4. Check routes that you add on the router itself with `rbgp rib -j`. They do
     not pass import policy.

  After a restart, routes are `not_found` (ASPA: `unknown`) until the cache has
  delivered its data, and are then checked again. This is the same as in 0.90.4.
  `rpki.vrp_table` in `rbgp --json doctor` shows when the data is there.

  With these rules, each change of the validation data asks the affected
  neighbors to send their routes again. `[rpki] local_revalidation = true`
  checks stored routes instead. It needs a restart and used
  [137–183 more bytes per route](../docs/perf/rpki-local-revalidation-2026-10-13.md)
  in a route-server test. A neighbor without Route Refresh is only checked again
  with this setting or with `retain_pre_policy`.

  Only if you depend on the old order, set `[rpki] rank_by_validation = true` on
  every router of the AS, with the same caches on all of them. A reload cannot
  change it. Remove the key before you go back to 0.90.4, which refuses it even
  when it is `false`.
