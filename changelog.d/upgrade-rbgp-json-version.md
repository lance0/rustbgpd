### Upgrade notes

- `rbgp -j --json-version 1` documents now report `format_version` 1.8. `rbgp
  policy test` and `rbgp policy compare` gained `samples_truncated`, and the
  compare document also gained `direction`, `families_without_end_of_rib` and a
  `path_id` in each sample route. Check the major version, not an exact `1.7`.
  Documents at `--json-version 2` stay at 2.0.
