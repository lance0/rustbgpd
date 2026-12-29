### Fixed

- `rbgp config import` chooses the BIRD route-server guide from the
  effective client settings, not an overridden template. The report names
  the corresponding settings for first-AS enforcement, FRR peer roles and
  GoBGP secondary routes without enabling those options.
