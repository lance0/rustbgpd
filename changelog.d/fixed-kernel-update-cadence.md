### Fixed

- Continuous route changes no longer postpone FIB, BLACKHOLE and EVPN
  updates until the periodic check. The first event starts a 200 ms window.
  Allow about three passes plus 200 ms for a change during a scan, including
  the gap before the next pass. This includes drift and link-up events.
  At 1M IPv4 routes and 20 changes/s, that estimate was about 14 s; the last
  updates took 6.3 s after churn stopped. CPU rose from 38% to 62% of one
  core in this test. Small tables cost much less.
