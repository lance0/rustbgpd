### Fixed

- In an IP-VRF with `overlay_index_mode = "gateway_ip"`, a prefix with several
  kernel routes is now advertised with the gateway of the route that the kernel
  uses, the one with the lowest metric. Before, the EVPN Type 5 route carried
  the gateway of the highest metric, such as a backup static route.
