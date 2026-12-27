### Fixed

- `rbgp summary`, `rbgp neighbor`, and `rbgp rib received PEER` say how many
  routes were rejected when a neighbor has no accepted route, and name
  `rbgp rib received PEER --rejected`.
- The daemon no longer suggests adding `127.0.0.1` as a neighbor after
  `rbgp doctor` probes its BGP port. A connection from the host's own address
  gets a throttled info line instead: a local probe, or a local BGP speaker that
  is not configured. It still counts in `bgp_inbound_connections_dropped_total`.
- The missing-config error inside a container shows the `docker run` command
  that prints a starting config.
