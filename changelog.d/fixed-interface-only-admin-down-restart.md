### Fixed

- Setting `admin_down` on an interface-only neighbor that a prefix limit has
  shut down now cancels its `max_prefix_restart_seconds` countdown, as on a
  static neighbor, even while its interface is down. Before, the countdown
  still started the session. Setting it again also ends an operator's enable of
  an earlier `admin_down`, even while the interface is down.
