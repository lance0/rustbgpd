### Fixed

- BMP Stats Reports no longer emit the RFC 9972 global post-policy
  Adj-RIB-In total (type 20) for sessions that negotiate families outside
  IPv4/IPv6 unicast. Type 20 was the sum of only the IPv4/IPv6-unicast family
  gauges (types 21/23), undercounting VPN, labeled-unicast, FlowSpec, EVPN,
  BGP-LS and RTC routes. It is now included only when every negotiated family
  is IPv4/IPv6 unicast and effective unicast Add-Path receive is inactive;
  otherwise it is omitted. Types 21/23 remain per negotiated
  IPv4/IPv6-unicast family and are omitted under effective unicast Add-Path
  receive.
