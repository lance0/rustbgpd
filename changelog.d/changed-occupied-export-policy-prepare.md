### Changed

- When an export-policy reload prepares a group that already serves peers,
  the RIB can build the policy-transition inventory before the commit instead
  of walking the whole table during the commit. Canceling preparation leaves
  those peers on their existing table.
