### Fixed

- IPv4 and IPv6 unicast selection release now discards at most eight partial
  best-path selections per walk. After that, one prefix per call may finish
  beyond the usual 1,024-step budget. The
  `bgp_rib_paced_fallback_total{job="release_selection",cause="lag"}` counter
  records each such finish.
