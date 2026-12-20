### Fixed

- EVPN BUM flood-flag and single-active AC-gate port operations that failed
  permanently are forgotten when a complete link dump no longer contains the
  bridge port. A new port reusing the same ifindex is programmed instead of
  inheriting the old suppression.
