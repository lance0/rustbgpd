### Fixed

- After a planned restart, other neighbors' updates can now run while
  rustbgpd rechecks or frees large sets of blackhole routes and FlowSpec
  rules that returning neighbors may still hold.
