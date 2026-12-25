### Changed

- Export-policy reloads that build a group's destination table in pages (at
  10,000 or more Loc-RIB routes) now accept any groupable export policy chain,
  not only a single policy of up to two scalar terms without sets. Larger
  policies with prefix, community, or AS sets, multi-policy chains, datasets,
  and attribute rewrites now build in 1,024-row pages instead of falling back
  to a single-turn rebuild (`reload_build/ineligible_shape`). If a dataset
  referenced by either the old or the new policy changes during the build, the
  build retires its partial table and falls back cleanly
  (`reload_build/policy_evaluation`).
