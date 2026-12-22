### Fixed

- `rbgp config plan` no longer rejects the config file that rustbgpd itself
  saved. The first runtime change writes an omitted `config_epoch` and
  `[global].ebgp_requires_policy` into the file with their effective values.
  A plan of that file, or an apply without another change, then reported both
  settings as restart-required; it is now a `noop`. `rbgp config diff` and
  `rustbgpd --diff` (which now exits 0 for this case) show the two values as
  information instead of a required restart. A partial edit, a removed value
  or a changed effective value is still restart-required.
