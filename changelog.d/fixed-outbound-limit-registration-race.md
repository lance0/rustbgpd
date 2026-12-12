### Fixed

- A session that established while an outbound prefix-limit change
  (`max_prefixes_out_ipv4_unicast`, `max_prefixes_out_ipv6_unicast`) was being
  applied kept its old limit, or none, until it reconnected, while the reload
  or config transaction reported success. The change now covers every session
  that is up when it takes effect. If such a session was already sent more
  than its new limit, the change still succeeds: the session keeps those
  prefixes, net-new prefixes are withheld until usage drops below the limit,
  the family reports blocking, and one warning per family names the peer,
  family, usage and limit.
