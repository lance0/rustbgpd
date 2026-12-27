### Fixed

- A policy reload is no longer slow for a large group of clients whose export
  policy reads a
  [dataset](../docs/reference/rpol-language.md#datasets--external-set-content).
  When one reload changed the export policies of two groups, the smaller one
  shared its new table only with its first 100 clients. Each client after them
  got a whole-table step of its own, which could hold up the router for
  minutes with many routes. The same could happen to a group of more than 100
  clients when a failed reload was taken back. Now they all share the table.
  Releases up to v0.90.3 are affected. Prefix, ASN and community sets that are
  written in the policy itself are not.
