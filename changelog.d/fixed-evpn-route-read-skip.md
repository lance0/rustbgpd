### Fixed

- Live Type 5 routes are no longer withdrawn and advertised again while other
  routes in the same IP-VRF are being deleted. Linux can then leave live IPv6
  routes out of a full route read without saying so. The daemon now asks the
  kernel about each missing route before it withdraws the Type 5 route. If the
  answer does not settle it, for example because a policy rule or a default
  route outside the VRF answers instead, the route is withdrawn after three
  complete reads in a row without it, usually within half a second.
