### Fixed

- The Linux EVPN dataplane now retries failed topology, IP-VRF readiness
  and kernel snapshot reads with backoff, even before the first successful
  pass. A transient startup failure no longer has to wait for another event
  or the next one-minute scan.
