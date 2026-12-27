### Fixed

- A policy reload stays quick after a
  [dataset](../docs/reference/rpol-language.md#datasets--external-set-content)
  was refreshed while route selection waited for End-of-RIB after a restart.
  Until the next refresh of that dataset, each later reload that changed the
  policies of two large groups gave most clients of one group a whole-table
  step of their own. This also happened if only the other address family
  waited. During the wait itself, such a reload now always takes those steps if
  a policy reads a dataset.
