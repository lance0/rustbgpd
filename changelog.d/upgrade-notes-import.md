### Upgrade notes

- If you repeat an earlier `rbgp config import`, write to a new file and compare
  the neighbors. It can contain sessions that the earlier import skipped.
- The exit code for the same source can change. New warnings can turn 0 into 2
  (file written, review required). Settings that are now translated can turn 2
  into 0. A source refused before (3, nothing written) can now produce a file.
- FRR `remote-as external` on a static neighbor now becomes
  `remote_asn = "external"`. Such a neighbor accepts any AS except your own.
  Set a number to accept only one AS.
- FRR `bgp bestpath as-path multipath-relax` becomes `multipath_relax = true`.
  This does not turn on ECMP by itself.
- FRR `neighbor PEER maximum-prefix` directly under `router bgp` is now an
  IPv4 unicast limit. A member with `restart` keeps the `warning-only` action of its
  peer group, where earlier imports wrote `shutdown`. The restart interval is
  not imported. With `force`, FRR also counts filtered routes, but the imported
  limit counts accepted routes only.
- For BIRD, simple literal AS numbers and IP addresses set by an earlier
  `define` are now resolved, and `graceful restart on` or `off` is kept. Set `graceful_restart`
  by hand for `graceful restart aware`. Set `hold_time` where the report says
  that BIRD configures only a keepalive time.
- A BIRD neighbor with no channel at all, or with only an EVPN channel, now gets
  a warning. The imported neighbor can come up with the default families. Set
  `families` or remove the neighbor.
- GoBGP `hold-time = 0` is imported as 90 seconds, the value that GoBGP 4.12.0
  offers, not as 0, which turns BGP timers off. Check the OPEN that your GoBGP
  sends.
- The report now warns if a GoBGP neighbor replaces an address family of its
  peer group without a prefix limit. In rustbgpd it inherits the group's limit
  and can shut down. Move that neighbor to a group without the limit.
- The report now names the settings to review for route-server clients, peer
  roles, dynamic ranges, Add-Path receive and stored received routes. It lists
  every skipped FRR route-map entry, even without `!` between entries. See the
  [migration guide](../docs/cookbook/route-server-migration.md).
