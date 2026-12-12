### Fixed

- `bgp_rib_adj_out_prefixes` is published when a planned-restart hold ends, so
  it no longer keeps the pre-release count until the next route change. The
  VPN count of a client that sends route-target filters (RT-Constrain) could
  also stay wrong without a restart, after the daemon refused its record of
  what the client was sent, for example at the record's memory limit. It is
  now published after the client's full resync.
