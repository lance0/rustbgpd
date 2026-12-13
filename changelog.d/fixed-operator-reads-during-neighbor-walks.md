### Fixed

- **Operator reads are no longer blocked across multi-neighbor session
  replacements, hot-knob edits, and policy rollbacks**: rustbgpd now answers a
  waiting operator read (such as listing neighbors) between finished neighbors
  during session replacements, peer-group and SIGHUP hot-knob walks, and
  combined import/export policy rollbacks instead of holding reads until the
  entire walk completes. Undo paths keep reads fenced whenever the triggering
  failure or an earlier restore may have left session settings and daemon
  metadata out of sync.
