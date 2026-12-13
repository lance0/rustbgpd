### Changed

- **Faster EVPN local-host learning at scale**: local MAC and MAC+IP host
  events (learn, move, age, and IP updates) now look up only the affected
  MAC's routes and cached IPs instead of scanning every host in the VNI,
  reducing 20,000-host initial learning in release builds from ~7.0 s to
  ~0.17 s with unchanged advertised and withdrawn routes.
