### Fixed

- Clean export-policy reloads reuse the prepared destination's largest encoded
  message length when checking receiver ceilings. Replacing or withdrawing
  the longest route updates that maximum without rescanning all encoded lengths.
