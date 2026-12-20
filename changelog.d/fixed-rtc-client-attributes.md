### Fixed

- **RT-Constrain client reflection attributes (RFC 4684 §3.2(i))**: When reflecting a non-default local-AS RT membership NLRI to an iBGP route-reflector client, rustbgpd now sets or replaces `ORIGINATOR_ID` with its own router ID (preserving `CLUSTER_LIST`) and advertises the local session address as the `MP_REACH_NLRI` next hop (4-octet IPv4 or 16-octet IPv6 per RFC 4684 §4), so originating clients accept their reflected memberships instead of dropping them on `ORIGINATOR_ID` loop detection.
