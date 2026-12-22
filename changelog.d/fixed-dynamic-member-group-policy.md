### Fixed

- Live dynamic neighbors no longer keep an old policy after these edits
  report success:
  - a peer-group edit that takes back a session change, after a policy edit
    that skipped them while that change was waiting for a reconnect;
  - a peer-group edit with both a new policy and a session setting that does
    not change theirs, such as writing out the default `hold_time`;
  - a config transaction that changes their group's policy after their
    `[[dynamic_neighbors]]` range was narrowed or replaced.
