### Fixed

- Config transactions, gNMI Set, policy edits and local withdrawals now
  report the refusal status that occurred and leave read and metric state
  untouched when nothing changed. A policy preflight refusal keeps
  `FAILED_PRECONDITION` instead of `INTERNAL`, a failed or rolled-back
  transaction does not advance the policy-generation timestamp, a
  conditional advertisement that was installed and restored reports the
  fully compensated outcome, and an absent local withdrawal no longer fences
  paged reads or creates empty local RIB or metric rows.
  **Operator-visible:** automation can rely on the status code, and the
  generation timestamp advances only for accepted transactions.
