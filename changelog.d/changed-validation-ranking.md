### Changed

- Best-path selection ignores RPKI and ASPA validation state by default.
  Previously, IPv4 and IPv6 unicast selection ranked Invalid origins and
  then Invalid paths last, before comparing `LOCAL_PREF`. RFC 8481 section 5
  requires explicit policy to act on origin validation. The new
  `[rpki] rank_by_validation = true` keeps the
  previous order; it is off by default and takes effect at a restart. See
  [validation states](../docs/reference/configuration.md#validation-states) and
  [ADR-0149](../docs/adr/0149-opt-in-validation-ranking.md).
  **Operator-visible:** `rbgp rib --prefix P --explain` says when paths differ
  in validation state and selection ignores it, and best-path explain responses
  and JSON carry `rank_by_validation`. The daemon warns at startup, and
  `rustbgpd --check` prints a note, when a cache is configured and routes can
  be exported but neither a policy nor the ranking uses validation state.
