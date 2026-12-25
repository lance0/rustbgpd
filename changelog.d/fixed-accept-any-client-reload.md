### Fixed

- A connected client of an accept-any dynamic range (`remote_asn = 0`) that is
  in our own AS no longer makes unrelated reloads fail when it lacks Route
  Refresh, and no longer loses its `honor_graceful_shutdown` and
  `honor_blackhole` rules in a reload when it supports Route Refresh. It
  keeps the rules it was accepted with for its whole session, and a change of
  either setting now reaches it. For iBGP treatment, set `remote_asn` of the
  range to the local AS; the client's next session then follows it, also after
  a graceful restart. See
  [known issues](../docs/reference/known-issues.md).
