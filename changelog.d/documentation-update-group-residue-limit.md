### Documentation

- Corrected how `bgp_update_group_residue_entries` is described. While
  any member of a group is behind, each newly withdrawn prefix adds an
  entry to the group's shared list, with no size limit. That list is
  freed only when every member has caught up or its session has ended.
  A member's own pending withdrawals are freed when that member catches
  up or its session ends. The resync timer alone frees neither. No
  withdrawal is lost; the cost is memory. The
  `BgpUpdateGroupResidueGrowing` alert text now points operators at
  `bgp_peer_slow` and `bgp_peer_outbound_writer_bytes` to find the
  member.
