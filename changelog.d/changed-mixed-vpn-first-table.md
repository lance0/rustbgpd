### Changed

- A single-best route-reflector client in an update group that receives both
  unicast and VPN routes gets its first unicast table in pages from 10,000
  unicast routes, so other neighbors are served in between. Its VPN routes go
  first, in one step. With RT-Constrain, the reflector's own RT-Constrain table
  goes before them, and so does its End-of-RIB unless something else holds it.
  Only the VPN routes that the client asked for are sent. The whole table still
  goes out in one step if a family of the client may have to wait after a daemon
  restart. The rest goes out in one step once the client was sent more than
  1,024 routes that came after the group's shared list for first tables was
  built.
