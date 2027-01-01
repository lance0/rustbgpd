### Fixed

- `rbgp config diff --json` no longer recommends a second reload for a
  refused BFD profile change. A rejected transaction tells you to move
  the profile's users first. The log and `rbgp config last-reload` give
  that advice only after the reload removes the profile's last user.
