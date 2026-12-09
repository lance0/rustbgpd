### Fixed

- A grouped BGP peer that is up to date for IPv6 unicast can receive IPv6 changes during an IPv4 graceful-restart selection hold, even when the RIB cannot reserve its admission proof. The same applies with the families reversed. This applies only to unicast-only updates. A batch carrying VPN, labeled, FlowSpec, EVPN or another route family still marks the peer dirty; further unicast changes then wait for release.
