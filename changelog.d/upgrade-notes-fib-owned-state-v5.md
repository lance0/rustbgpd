### Upgrade notes

- If `fib-owned.json` is still v1–v4, first start v0.87.0 with the existing
  FIB configuration and state directory. It is the last release that reads
  those versions. Check `jq -e '.version == 5' fib-owned.json` and resolve
  any write or verification errors before continuing. Skipping this step
  leaves the old kernel routes classified as foreign.
