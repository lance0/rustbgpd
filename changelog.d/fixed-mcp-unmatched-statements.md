### Fixed

- `rbgp_explain_import` and `rbgp_explain_export` through `rustbgpd-mcp` now
  include the TOML statements that were tried and did not match, plus the
  omitted count, in each match's `statements` lines. Before, the deciding
  statement was shown without the earlier non-matching statements that `rbgp`
  prints.
