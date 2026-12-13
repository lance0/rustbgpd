### Fixed

- Readiness checks no longer wait for a slow peer to drain after a reset
  when an import-policy explanation, rejected-route listing, live neighbor
  edit or TCP-AO rotation follows. They also continue while a reconnect
  waits for the old session to retire. Session deadlines are unchanged.
