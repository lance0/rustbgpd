### Fixed

- The Linux EVPN dataplane now retries failed topology, IP-VRF readiness,
  route observation, kernel snapshot and startup L2/L3 nexthop adoption
  reads with backoff. Each failed read logs its cause once and reports
  recovery, without waiting for another event or the one-minute scan.
