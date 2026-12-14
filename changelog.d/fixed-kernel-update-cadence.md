### Fixed

- Continuous route changes no longer postpone FIB, BLACKHOLE and EVPN
  updates until the periodic check. The first event starts a 200 ms window.
  For a change during a scan, allow for the rest of that pass, a gap of
  one pass duration (overlapping the 200 ms), then the next pass. The gap
  also applies to drift and link-up events. Failed passes and slow kernel
  writes can delay installation further.
