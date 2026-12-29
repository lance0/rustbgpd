### Fixed

- `rbgp config last-reload` and reload errors no longer hide the names of valid
  settings, such as `block` in a `max_prefix_action` error. These messages now
  put them in backticks, and values of the file stay hidden.
- `rbgp doctor` suggests `rbgp reload`, which also works in a container, instead
  of `systemctl reload rustbgpd` when the config file changed.
