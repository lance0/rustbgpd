### Fixed

- Graceful shutdown toggles and `rbgp neighbor PEER refresh-out` now
  resend large tables in pages for eligible unicast group members. Other
  peers' updates can run between pages. Recording what the member holds
  can still take one pass over the table.
