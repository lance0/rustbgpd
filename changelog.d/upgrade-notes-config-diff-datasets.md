### Upgrade notes

- `rbgp config diff CANDIDATE` now exits `1` when a dataset differs from the
  entries in use, even if the TOML and file paths have not changed.
