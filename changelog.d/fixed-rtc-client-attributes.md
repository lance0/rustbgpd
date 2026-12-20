### Fixed

- **RT-Constrain client reflection attributes**: Local-AS RT memberships reflected to iBGP route-reflector clients now carry the reflector's router ID in `ORIGINATOR_ID` (retaining `CLUSTER_LIST`) and use the local session address as next hop, so a client does not drop a reflected membership whose winning path from another peer carried its router ID.
- **RT-Constrain next hop on IPv6 link-local sessions**: Local-AS client memberships and the self-originated default membership no longer emit a bare link-local IPv6 next hop (which receivers reject, causing unnumbered peers to ignore our default and withhold VPN routes); they now fall back to a valid configured `local_ipv6_nexthop` or the IPv4 router ID.
