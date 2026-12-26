### Changed

- `rustbgpd-rpki` origin validation now skips empty prefix-length buckets and
  searches each populated bucket through a small top-bit start index. Verdicts,
  covering-VRP rows, and public API signatures are unchanged; table memory at
  one million VRPs rises by about 1.6%.
