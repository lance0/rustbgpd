### Fixed

- `rbgp neighbor` reports the graceful-shutdown request of an interface-only
  neighbor that has no learned address. It showed `GShut Advertise Intent:
  false` although `rbgp gshut` still applied to its next session.
