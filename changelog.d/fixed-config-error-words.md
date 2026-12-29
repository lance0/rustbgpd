### Fixed

- `rbgp config last-reload` and `rbgp reload` now show valid choices such
  as `block` in a `max_prefix_action` error. The reload report puts these
  choices in backticks and hides quoted values from the file. The daemon log
  can still show a rejected value.
- `rbgp doctor` suggests `rbgp reload`, which also works in a container, instead
  of `systemctl reload rustbgpd` when the config file changed.
