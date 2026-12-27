### Fixed

- A SIGHUP reload that gave the kernel table of a running `[[fib_tables]]`
  entry to a new `[[evpn_ip_vrfs]]` entry let both write to it for a while, and
  permanently if a later step failed. The daemon now refuses such a reload
  before any change. Move or remove the FIB table in one reload and add the
  IP-VRF in the next one, or change both with a restart if the daemon started
  without an IP-VRF. `rustbgpd --diff` and `rbgp config plan` show the
  conflict.
- `rustbgpd --diff` and `rbgp config plan` classify an EVPN edit with the
  running ASN, like a reload, when the file also changes `[global] asn`.
