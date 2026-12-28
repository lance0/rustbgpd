### Fixed

- State-file failures for the config history directory, the BLACKHOLE
  ownership receipt and the EVPN core-isolation receipt now name the affected
  file, and the EVPN daemon log and `rustbgpd --release-core-isolation` name
  the recovery step: raise any links held by the receipt by hand, then repair
  or move the receipt aside. The deployment and EVPN troubleshooting pages
  document that recovery.
