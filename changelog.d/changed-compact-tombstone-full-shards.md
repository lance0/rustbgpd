### Changed

- Sharded RIB hash maps (`ShardedMap` and `EvpnIndex`) now rebuild a shard at
  the same bucket count when deletion tombstones exhaust growth room while at
  least 1/8 of the shard's full capacity is still free (between 50% and 87.5%
  of full capacity), instead of doubling the shard.
  **Operator-visible:** Long-running EVPN route reflectors and other steady-size
  churned RIB tables avoid gradual memory growth from tombstone-triggered shard
  doublings without affecting normal update latency.
