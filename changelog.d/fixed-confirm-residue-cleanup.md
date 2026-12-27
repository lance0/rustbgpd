### Fixed

- If the daemon was killed while it started or finished a confirmed apply, the
  prior config could stay alone in the runtime state directory as
  `commit-confirm-v3-prior.toml`. If a policy or dataset file that it lists was
  then renamed or removed, or no longer loaded, every later confirmed apply was
  refused until that file was deleted by hand. The daemon now removes such a
  leftover without loading it.
