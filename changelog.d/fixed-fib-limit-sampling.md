### Fixed

- FIB status and withdrawals track the winning gateway through ECMP swaps.
  Table renames persist even over limit without kernel changes. Limit reports
  count and sample only rejected routes, including after incomplete walks.
- Crash recovery withdrawals from removed FIB tables or families keep their GR
  and LLGR forwarding bits clear until restart, even after reload.
