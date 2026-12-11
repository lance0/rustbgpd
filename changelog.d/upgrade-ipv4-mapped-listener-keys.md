### Upgrade notes

- Configurations that loaded before now refuse some listener-key shapes that
  could never take effect. An IPv4-mapped IPv6 neighbor address, or a mapped
  `[[dynamic_neighbors]]` prefix, fails validation with `IPv4-mapped IPv6
  address ::ffff:192.0.2.1 is not usable as a neighbor; use the IPv4 form
  192.0.2.1` (or the equivalent prefix message); write the IPv4 form instead.
  A `/32` or `/128` `[[dynamic_neighbors]]` range whose address equals a
  static neighbor's is refused because the range can never accept it and its
  key would shadow the neighbor's; widen the range or remove it. An MD5 or
  TCP-AO range that intersects `fe80::/10` is refused while an interface-only
  neighbor is configured; move the range off link-local. There is no
  deprecation period: the daemon refuses these at load and `rbgp --check`
  names the entry.
