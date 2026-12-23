### Upgrade notes

- `rbgp -j --json-version 1` documents now report `format_version` 1.8.
  `rbgp policy test` and `rbgp policy compare` gained `samples_truncated`, and
  the compare document also gained `direction`, `path_id` and
  `families_without_end_of_rib`. Check the major version, not an exact `1.7`.
  Documents at `--json-version 2` stay at 2.0.
