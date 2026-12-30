### Fixed

- After many policy reloads, a neighbor disconnecting during a reload could
  delay unrelated updates while the daemon checked retired update groups for
  every page of withdrawals. It now checks only groups with live tables,
  including tables prepared for a policy change.
