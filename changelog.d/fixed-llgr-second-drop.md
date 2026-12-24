### Fixed

- With long-lived graceful restart (LLGR), a neighbor that dropped a second
  time before End-of-RIB lost the routes it had not sent again. They now stay,
  as RFC 9494 section 4.2 requires, in every family with a positive long-lived
  stale time on both sides. Repeated drops extend neither the first
  End-of-RIB deadline nor a running long-lived timer. That first deadline
  covers the whole neighbor: if IPv4 keeps old routes and IPv6 has no
  long-lived time, a second drop shortly before it gives IPv6 only the rest
  of that time, not a new restart time. Without LLGR nothing changes: the
  second drop removes those routes unless both sides support Notification GR
  (RFC 8538).
