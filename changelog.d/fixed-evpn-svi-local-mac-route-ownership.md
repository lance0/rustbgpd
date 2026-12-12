### Fixed

- An EVPN gateway MAC route or host route could disappear from peers when the
  same MAC moved between an access port and the bridge with
  `advertise_svi_mac = true`. It now stays advertised for as long as the MAC
  is in use in either place. `originated_local_macs_count` no longer stays too
  high after a withdraw finds no route.
