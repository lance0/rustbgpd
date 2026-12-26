### Fixed

- `rbgp config apply` and `rbgp config rollback` now take an edit that waits for
  a restart out of the config file when the document is otherwise the running
  config. They answered `No changes.` and left the edit there, so the next
  restart activated it.
  **Operator-visible:** the plan of such a document is now committable (exit
  code 2 from `rbgp config plan`) and lists each edit that goes as
  `config file only: drop <section>`. The running config and the sessions stay as
  they are, and `rbgp config last-reload` no longer lists the edit. If the apply
  needs a confirmation, abort, timeout and a restart in the confirm window put
  the edit back in the file. See
  [operations](../docs/reference/operations.md).
