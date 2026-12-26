### Changed

- Common first-use errors now say what to do next. A missing config file is
  reported as such, also when its directory does not exist, with the command
  that prints a starter config. `rbgp` without permission on the daemon's
  socket names `sudo`. A reload that could not read the config names
  `rustbgpd --check`. `rbgp rib --explain` for a prefix without a path names
  `rbgp rib received PEER --rejected`. `rustbgpd --check` run by another user
  says that the gRPC socket directory was not checked, not that it is unsafe.
  **Operator-visible:** a plan that can be applied ends with a `next:` line
  that holds the complete `rbgp config apply` command, with the connection
  options of the plan and its plan token, so it applies the file only as it was
  planned. The separate `plan_token:` line is gone. Exit codes and JSON output
  are unchanged.
