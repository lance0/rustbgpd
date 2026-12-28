### Changed

- A unicast search with `--longer` for an IPv4 `/32` or IPv6 `/128` is now an
  exact lookup and no longer scans other prefixes. This includes received and
  advertised routes.
- If a client disconnects during a filtered unicast listing, the daemon stops
  the scan instead of finishing the page.
- Explaining one advertised VPN route to a neighbor in an update group no
  longer copies the group's other VPN routes.
- `rbgp -j evpn` uses less memory on large tables. It still reads the whole
  table before it prints.
