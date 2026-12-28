### Upgrade notes

- Each `AddFlowSpecRequest.actions` entry must set a supported `FlowSpecAction`.
  A request carrying an unset action entry, including one serialized by a newer
  client with an action this daemon does not know, previously added or replaced
  the rule without that action and now returns `INVALID_ARGUMENT` naming the
  entry's index. Re-send only actions the daemon supports; an empty action list
  still creates a rule with no action community.
