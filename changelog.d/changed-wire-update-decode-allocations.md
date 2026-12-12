### Changed

- UPDATE decoding allocates 18.7% fewer heap allocations on the RIS rrc03
  replay used for the measurement (9.583 to 7.796 per UPDATE over 114,609):
  IPv4 NLRI becomes entries directly, short large-community lists
  deduplicate without a set, and the attribute vector is presized to eight.
  An empty attribute block still allocates nothing. No public API change.
