### Fixed

- `AddFlowSpec`, `AddLeasedFlowSpec` and `AddGuardedFlowSpec` now refuse a
  `FlowSpecAction` entry with no action set, including an action variant newer
  than the daemon, with `INVALID_ARGUMENT` naming the entry's index. Previously
  the rule was installed without that action. An empty `actions` list remains
  accepted.
