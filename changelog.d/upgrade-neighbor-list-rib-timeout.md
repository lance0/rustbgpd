### Upgrade notes

- Switch `neighbor` and `summary` scripts to `--json-version 2`. In version 2 and
  plain JSON, skip samples with `prefixes_sent: null` instead of recording zero.
  Upgrade RPC clients too: older clients can read an absent sent count as zero.
  See [Partial neighbor listing](../docs/reference/api.md#partial-neighbor-listing).
