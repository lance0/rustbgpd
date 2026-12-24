### Fixed

- A peer that negotiated only long-lived graceful restart and restarts without
  closing its old connection is taken back at once. Before, rustbgpd refused
  its new connection until the hold timer of the old session ended. This needs
  `graceful_restart` and a nonzero `llgr_stale_time` for the neighbor. The
  routes it announced are kept meanwhile as long-lived stale routes: least
  preferred, and withdrawn from eBGP peers without that capability.
