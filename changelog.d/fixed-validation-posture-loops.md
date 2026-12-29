### Fixed

- `rbgp doctor` no longer warns under `rpki.invalid_route_policy` and
  `aspa.invalid_route_policy` when the import policy rejects invalid routes
  after a `for` loop, a `let`, a computed `set` or `prepend`, or a removal
  such as `remove large-community 65000:*:*` or `remove community in SET`.
  The policy that `rs-config-render` writes from an arouteserver context
  loops over the AS path first, so every such route server showed the
  warning. `GetValidationPolicyPosture` answered `UNKNOWN` and now answers
  `ENFORCED`. It still answers `UNKNOWN` when something ahead of the check
  can accept an invalid route. The analysis also covers route servers with
  several thousand such peers; it used to stop part way. Route handling was
  correct and has not changed.
