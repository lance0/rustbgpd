### Fixed

- A grouped BGP peer that is up to date for IPv6 unicast can receive IPv6 changes during an IPv4 graceful-restart selection hold, even when the RIB cannot reserve the peer's admission proof. The same applies with the address families reversed. A peer that missed an update still waits for recovery.
