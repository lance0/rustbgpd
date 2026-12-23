### Fixed

- `rbgp doctor` no longer warns under `rpki.invalid_route_policy` and
  `aspa.invalid_route_policy` when the import policy rejects invalid routes
  after a computed comparison. A term such as
  `if route.communities.len >= 100 { reject }`, or one with
  `route.origin-as >= 64512` or arithmetic, ahead of
  `if route.rpki == invalid { reject }` made `GetValidationPolicyPosture`
  answer `UNKNOWN`. It now answers `ENFORCED`. Route handling was correct and
  has not changed. **Operator-visible:** `GetValidationPolicyPosture` returns
  `ENFORCED` instead of `UNKNOWN` for these policies, and `rbgp doctor` stops
  warning.
