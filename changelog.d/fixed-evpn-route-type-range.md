### Fixed

- An explicit `match_evpn_route_type` outside the supported range
  1-6 (including 0) is now rejected at load: `SetPolicy` returns
  `INVALID_ARGUMENT` naming the field and value, and TOML config
  returns `InvalidPolicyEntry`. Previously such a term compiled to a
  condition that could never match, silently disabling the policy
  term. Unset still means no route-type condition.
  **Operator-visible:** a config or RPC that previously loaded with a
  dead `match_evpn_route_type = 0` or `7` term now fails validation
  with a named error.
