### Fixed

- After a reload, a neighbor reset or reconnect now picks up changes to
  `[policy.explain]` and `[policy.reject_retention]`. Established sessions keep
  their current settings until they reconnect. No daemon restart is needed.
