### Fixed

- VPNv6 routes from a link-local peer can now use the 48-octet next hop
  with `::` in place of a global address and a link-local second address.
  rustbgpd reflects that pair only to link-local peers on the same interface.
  Other receivers are sent a withdrawal if they had the previous route.
