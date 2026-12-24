### Fixed

- The reply and the metrics now match what happened when a config transaction,
  gNMI `Set`, policy edit or local withdrawal is refused or undone:
  - A policy check that refuses a change returns `FAILED_PRECONDITION` instead
    of `INTERNAL`.
  - A transaction that fails to apply no longer advances
    `bgp_policy_generation_loaded_timestamp_seconds`.
  - A conditional advertisement that was installed and then restored is
    reported as fully undone.
  - Withdrawing a local route that does not exist no longer interrupts paged
    reads or creates empty RIB or metric rows.
- Disabling a peer whose session has already ended still returns an error, but
  now publishes the `PeerDisabled` event and releases a dynamic peer that was
  not admitted yet. **Operator-visible:** the peer is disabled despite the
  error.
