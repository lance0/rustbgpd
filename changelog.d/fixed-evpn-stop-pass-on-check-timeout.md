### Fixed

- **EVPN Linux dataplane:** When the kernel doesn't answer a check or an EVPN
  forwarding write, the daemon now waits once (up to 30 seconds) and retries
  the rest in the next round. VNIs without a failure go first. Before, it waited
  again for every MAC. Shutdown also stops its forwarding table cleanup after
  the first unanswered call.
