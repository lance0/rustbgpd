### Fixed

- With `[rpki] local_revalidation`, a large RPKI or ASPA change no longer
  keeps a session busy until it has found every route the change covers. The
  session now looks the routes up in batches, between its other work, as it
  already re-evaluated them. Many overlapping VRPs in one change made the
  lookup far longer. Only `local_revalidation`, which is off by default, was
  affected.
