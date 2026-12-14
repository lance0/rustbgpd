### Changed

- Large attribute-intern tables are reclaimed one shard per actor turn instead
  of in one whole-table sweep, so other clients' updates no longer wait for the
  entire sweep after a feed departs. Small or unsplit tables keep the immediate
  sweep.
