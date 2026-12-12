### Fixed

- **EVPN Linux dataplane:** When the kernel doesn't answer a check or an EVPN
  forwarding write, the daemon now waits once (up to 30 seconds) and retries
  the rest in the next round. VNIs without a failure go first. Before, it waited
  again for every MAC. The cleanup of rows left by an earlier run follows the
  same order. Shutdown also stops its forwarding table cleanup after
  the first unanswered call.
- **EVPN Linux dataplane:** A nexthop group is now released when the VXLAN
  device goes away before the MAC's row could be withdrawn. Before, the
  withdrawal failed for good and the group could stay until a restart.
