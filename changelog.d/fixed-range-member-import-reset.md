### Fixed

- A config transaction that changes a peer group's import policy together with
  its session settings now withdraws the routes of the live dynamic members it
  resets, also if a member disconnects just before its reset.
  Before, graceful restart could keep routes that the new import policy
  rejects until the member reconnected or its restart timers expired. See
  [which dynamic members are reset](../docs/reference/reload-matrix.md#which-dynamic-members-are-reset).
