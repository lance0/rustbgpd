### Fixed

- Neighbors that advertise long-lived graceful restart with a zero stale
  time now receive `LLGR_STALE` routes from other neighbors for the listed
  families. On reconnect, a zero time no longer causes early withdrawal of
  routes already in long-lived restart. It still starts no new retention
  period for the neighbor's own routes.
