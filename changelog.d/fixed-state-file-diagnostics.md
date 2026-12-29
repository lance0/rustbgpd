### Fixed

- Failures involving the config history directory or the BLACKHOLE ownership
  receipt now name the affected path. For a damaged EVPN core-isolation
  receipt, the daemon log and `rustbgpd --release-core-isolation` now give
  the recovery step: raise any links held by the receipt by hand, then repair
  or move the receipt aside. The deployment and EVPN troubleshooting pages
  document that recovery.
