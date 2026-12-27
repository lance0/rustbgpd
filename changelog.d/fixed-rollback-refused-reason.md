### Fixed

- `rbgp config rollback N` and `rbgp config diff --history N` now say why this
  release refuses a history entry: the setting and the reason, for example a
  value outside its limits, without config lines or secrets. Before, they
  blamed a missing or changed policy or dataset file, even when the entry names
  none. A file that is really missing, unreadable or changed gives the same
  message as before.
