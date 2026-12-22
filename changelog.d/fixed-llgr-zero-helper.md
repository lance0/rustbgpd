### Fixed

- Neighbors that advertise graceful restart and long-lived graceful restart
  now receive `LLGR_STALE` routes from other neighbors even with an empty
  family list. On reconnect, a zero time no longer causes early withdrawal of
  routes already in long-lived restart. It still starts no new retention
  period for the neighbor's own routes.
