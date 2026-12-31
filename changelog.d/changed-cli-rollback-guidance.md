### Changed

- `rbgp config history` distinguishes the newest snapshot from the running
  config and marks rows to preview. History, rollback previews, status, and
  confirmation prompts repeat connection options. The prompt labels how to
  keep or undo the change. Once the local clock reaches the deadline,
  check rollback status with `rbgp config status`. `rbgp prepare-restart`
  distinguishes the time to stop from the time neighbors keep routes.
