### Fixed

- EVPN Linux dataplane reconciliation now skips drift checks and leftover stale-FDB deletes for the rest of a reconcile pass that already stopped on an unanswered pre-write check or an unconfirmed managed-device/port write, deferring them until the next pass with an answering kernel instead of issuing additional timed-out kernel calls in the same pass.
