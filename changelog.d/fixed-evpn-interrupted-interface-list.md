### Fixed

- While one interface is being removed, kernels before 6.9 can leave another,
  live one out of the interface list they send. The daemon took such an
  interface for a removed one. An EVPN Ethernet Segment could stop forwarding
  on a working link for up to 10 seconds, core isolation could see a working
  uplink as down, and fast external failover could close an eBGP session
  because the interface address seemed to be gone. Failover reads the whole
  list only at startup and after it lost interface events, so only then. The
  daemon now reads an interrupted list again at once, and after three
  interrupted lists it uses every interface that any of them shows.
- EVPN core isolation no longer forgets an interface that it took down. At
  startup, and in `rustbgpd --release-core-isolation`, an interface that was
  missing from the interface list counted as removed. Its record was deleted,
  and the interface stayed down until someone raised it by hand. The daemon now
  asks the kernel for that one interface first. It keeps the record if the
  interface is still down, or if the kernel can't answer. It also no longer
  waits forever when many interface events make the kernel drop that answer,
  but gives up after 5 seconds and tries again.
