### Changed

- BGP packets now carry DSCP CS6 (network control) over IPv4 and IPv6, from
  the first SYN on, as RFC 4271 Appendix E recommends. Before, they had the
  system default class and competed with user traffic on a congested link.
