### Fixed

- After a planned restart, rustbgpd waits for End-of-RIB from Graceful
  Restart helpers before selecting routes and sending its own End-of-RIB,
  even when the helper lists only some families or none. Previously, a
  downstream helper could drop routes before rustbgpd learned them again.
  The [existing deadlines](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors)
  still apply. Neighbors to which rustbgpd did not advertise Graceful
  Restart no longer wait for missing sources.
