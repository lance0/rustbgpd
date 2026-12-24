### Fixed

- Prefixes that export policy denies to a neighbor are no longer remembered
  across that neighbor's graceful restart. Before, a denied prefix that was
  withdrawn during the restart gave no `policy_filtered` event when it came
  back, and later export policy reloads for neighbors with the same export
  settings took the slower path. No wrong routes were sent.
