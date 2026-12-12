### Changed

- UPDATE decoding makes two fewer heap allocations per typical UPDATE: IPv4
  NLRI becomes entries directly, short large-community lists deduplicate
  without a set, and the attribute vector is presized. No public API change.
