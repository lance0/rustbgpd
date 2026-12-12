### Documentation

- Corrected how `bgp_update_group_residue_entries` is described. The
  count is not bounded by the resync timer. Entries are freed only when
  the last member that is behind catches up or its session ends. No
  withdrawal is lost; the cost is memory. The
  `BgpUpdateGroupResidueGrowing` alert text now points operators at
  `bgp_peer_slow` and `bgp_peer_outbound_writer_bytes` to find the member.
