### Fixed

- Peer manager interface-only GTSM listener updates (`set_learned_gtsm`, `raise_gtsm_outbound_v6`, and stale-selector cleanup): dispatched async updates off-actor and settled their completions on the peer-manager run loop, so a slow or not-yet-started BGP listener no longer blocks the actor for up to 5 s, starves `/readyz`, or deadlocks startup `AddConfiguredPeers` when an RA arrives before the listener starts.
