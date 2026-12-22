### Fixed
- EVPN now waits at most two seconds for each L3 route, neighbor or Router
  MAC write reply. This excludes nexthop object operations. An unknown result
  pauses all EVPN L3 programming, not L2. After two dump intervals the
  optional `/dp-readyz` probe reports the held write with HTTP 503.
