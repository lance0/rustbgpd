### Fixed

- The abort and the timeout of a confirmed config transaction no longer fail if
  a gRPC or gNMI dial-out credential file that the config names is missing or
  invalid by then. The rollback failed before, and the unconfirmed change stayed
  live until the file was back and you repeated the abort. The previous config
  is now restored as it was. **Operator-visible:** a warning names the file,
  because the daemon refuses to start with that config until the file is back.
  See
  [Runtime changes rewrite the config file](../docs/reference/operations.md#runtime-changes-rewrite-the-config-file).
- A peer-group change, `rbgp config diff`, `plan` and `apply`, a gNMI `Set`, and
  the revert of a confirmed transaction no longer read credential files in the
  peer manager. If the file system that holds them, for example an NFS mount,
  stopped answering, new sessions were not accepted, `rbgp neighbor` timed out,
  `/readyz` failed, and the systemd watchdog restarted the daemon after five
  minutes. A new config is still checked with its files before anything changes.
  A revert waits at most ten seconds for such a file system.
- The neighbor, dynamic-neighbor, policy and peer-group commands no longer wait
  for a file system that holds a credential file and does not answer. The commit
  looked up the credential paths, and one waiting commit held up every later
  config change.
