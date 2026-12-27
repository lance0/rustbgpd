### Fixed

- Prometheus can now see the first graceful restart timer expiration in
  `rate(bgp_gr_timer_expired_total[5m])` if it scraped the peer before the
  expiration. Previously the counter first appeared at one.
