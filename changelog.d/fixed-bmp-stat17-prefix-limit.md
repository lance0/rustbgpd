### Fixed

- The BMP Adj-RIB-Out post-policy route count (RFC 8671 statistic 17) could
  report more IPv4 or IPv6 unicast routes for a client than that client was
  sent, when the client shares an update group and its outbound prefix limit
  was withholding routes. The per-family count now matches the routes the
  client received, like the advertised count and list already did.
