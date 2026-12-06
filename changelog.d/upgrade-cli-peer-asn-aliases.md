### Upgrade notes

- Scripts that call `rbgp` with a removed flag alias now fail with exit 64.
  Rename the flag; the value is unchanged:

  | Removed | Use |
  | --- | --- |
  | `--peer ADDR` | `--neighbor ADDR` |
  | `--asn ASN` | `--remote-asn ASN` |
  | `--peer-asn ASN` | `--neighbor-asn ASN` |

  The `--peer` and `--peer-asn` flags of the `scripts/ribsnap/` converters
  are not `rbgp` flags and do not change.
