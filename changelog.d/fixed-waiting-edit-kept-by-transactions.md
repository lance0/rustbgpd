### Fixed

- A gNMI `Set` and the abort, timeout or startup revert of a confirmed config
  transaction no longer remove a restart-required edit from the config file. If
  you edited such a field, for example `[global] worker_threads`, and sent
  SIGHUP, the daemon accepted the edit and listed it as pending a restart. These
  operations then rewrote the file from the running config, so the edit
  disappeared without a warning and the next restart did not apply it. They now
  keep the edit in the file, and the running value still changes only at the
  restart. An abort or timeout still drops such an edit, with a warning, if it
  names a file that is missing by then. **Operator-visible:** `rbgp config
  apply` and `rbgp config rollback` still write exactly the document that you
  supply or select, so restart first if `rbgp config last-reload` lists pending
  fields. After a `Set` that kept such an edit, `rbgp config rollback 1` is
  refused as restart-required until the restart; it used to work and lose the
  edit. A gNMI `Set` that affects only settings in the file that are not running
  yet, such as the deletion of a neighbor that waits for a restart, is now
  refused with `FAILED_PRECONDITION`; it used to report success and leave the
  file as it was. See
  [Runtime changes rewrite the config file](../docs/reference/operations.md#runtime-changes-rewrite-the-config-file).
