### Fixed

- A config plan, `rbgp config diff` and `rustbgpd --diff` now count added,
  changed and removed interface-only neighbors, in the `Plan:` line and in the
  `neighbors_added`, `neighbors_changed` and `neighbors_removed` fields of the
  JSON summary. Before, such an edit read as no neighbor change next to a
  session reset. The result of a transaction counts the interface-only
  neighbors it reconfigures too.
- `rbgp config apply` with the tokens of a plan now says to plan again when the
  file or the running config changed since, as it already did for an expired
  plan token.
- `rbgp doctor` no longer takes a malformed pre-release such as `1.0.0-rc..1`
  for a daemon version that reports outbound registration.
