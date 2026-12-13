### Upgrade notes

- Config validation now rejects unmanaged EVPN device names that Linux cannot
  hold, gNMI dial-out addresses that cannot parse as `host:port` (such as
  unbracketed IPv6, whitespace, paths, or port `0`), and RPKI/BMP addresses
  with port `0`. Any configuration rejected by these checks never worked for
  that object; run `rustbgpd --check` before restarting and fix or remove any
  invalid entry.
