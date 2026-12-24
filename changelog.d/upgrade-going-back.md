### Upgrade notes

- To go back to v0.89.1, take these steps in order:
  1. If `rbgp config status` shows a pending transaction, confirm or abort it
     (`rbgp config confirm ID` or `rbgp config abort ID`). The config cannot
     change while one is pending.
  2. Remove `retain_pre_policy` from every neighbor and peer group. v0.89.1
     does not start with a config file that contains it. If you remove it with a
     confirmed transaction, confirm that one too: an abort puts the key back. A
     config saved by this release has the key only if you set it, but
     `rbgp config effective` always prints it.
  3. Stop the daemon. If `<config file>.commit-confirm-locator.json` still
     exists, do not delete it. Start this release again so that it finishes the
     undo, then repeat these steps. If it refuses to start because a policy or
     dataset file changed or is gone, put the earlier file back first.
  4. Delete `commit-confirm-v3-prior.toml` and `commit-confirm-v3-metadata.json`
     from `runtime_state_dir` if they are there. Otherwise v0.89.1 can refuse
     every confirmed apply. Files that end in `.cleanup` can stay.
- Known limits after you go back to v0.89.1: with `[policy] rpol_files` set, an
  abort or timeout of most confirmed transactions fails, and only a restart
  restores the earlier config. That restart needs the earlier policy and
  dataset files. A `rbgp config rollback` to an entry that contains
  `retain_pre_policy` is refused.
