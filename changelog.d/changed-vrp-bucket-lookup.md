### Changed

- RPKI origin validation in `rustbgpd-rpki` is faster on large tables. With
  800,000 IPv4 VRPs, looking up a random route takes about 50 ns instead of
  138 ns. Results and public API signatures are unchanged. A table of one
  million VRPs takes about 1.6% more memory.
