### Changed

- `rbgp config history` distinguishes the newest snapshot from the running
  config and marks rows to preview. History, rollback previews, status, and
  confirmation prompts repeat connection options. The prompt labels how to
  keep or undo the change. `rbgp prepare-restart` distinguishes the time to
  stop from the time neighbors keep routes. JSON output and exit codes are
  unchanged.
