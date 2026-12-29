### Changed

- BGP sockets now request DSCP CS6 (network control) over IPv4 and IPv6,
  including for the first outgoing SYN, as RFC 4271 Appendix E recommends.
  They previously used the system default.
