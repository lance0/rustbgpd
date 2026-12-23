### Fixed

- Config transactions, gNMI Set, policy edits and local withdrawals now
  report the refusal status that occurred and leave read and metric state
  untouched when nothing changed. A policy preflight refusal keeps
  `FAILED_PRECONDITION` instead of `INTERNAL`, a failed or rolled-back
  transaction does not advance the policy-generation timestamp, a
  conditional advertisement that was installed and restored reports the
  fully compensated outcome, an absent local withdrawal no longer fences
  paged reads or creates empty local RIB or metric rows, and disabling a peer
  whose session already exited still publishes `PeerDisabled` and releases an
  unadmitted dynamic peer even though the stop cannot be delivered.
  **Operator-visible:** automation can rely on the status code, the
  generation timestamp advances only for accepted transactions, and disabling
  a peer no longer drops the `PeerDisabled` event when its session has already
  ended.
