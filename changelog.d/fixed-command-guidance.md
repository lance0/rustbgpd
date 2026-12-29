### Fixed

- gRPC and gNMI clients can send the `Bearer` scheme in any capitalization.
  Before, `bearer TOKEN` failed with `invalid bearer token`. The token still
  has to match exactly.
- When `rbgp policy compare --direction import` needs `retain_pre_policy`,
  the error now tells you to turn it on first.
- A plan refused as `mixed transaction families` now lists up to ten affected
  neighbors with their changed fields and says what to do instead.
- After a graceful restart, a neighbor with `retain_pre_policy` but no Route
  Refresh can block a new import policy until its End-of-RIB arrives. The error
  now tells you to wait and try again. Before, it told you to disable the
  neighbor, which withdraws its routes.
- If you try to change a neighbor with `rbgp neighbor ADDRESS add` or `set`, the
  error now says to edit the config file and run `rbgp reload`.
  `rbgp config apply` without its token points to `rbgp config plan`.
- The `rbgp policy get`, `peer-group get` and `neighbor-set get` commands that
  `rbgp` suggests, its confirm-id and doctor path hints, and the policy-get
  hint of route explain now quote names and paths that contain spaces or start
  with `-`.
- `rbgp policy get` now prints AS path length, LOCAL_PREF and MED bounds.
  Before, it left them out. When a TOML export policy denies a route,
  `rbgp rib --prefix PREFIX advertised PEER --explain` names the
  `rbgp policy get` command that lists its statements.
- `rbgp policy check` now suggests a fix for common mistakes with community
  sets, prefix lengths, `<` and `>` comparisons, and AS numbers missing from
  `prepend` tests. It also explains that `remove community *` keeps well-known
  communities.
