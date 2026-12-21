### Fixed

- `rbgp doctor` and `GetValidationPolicyPosture` no longer count iBGP sessions
  as missing an ASPA-invalid import-policy deny. ASPA validation does not
  apply to iBGP routes, so those scopes report `NOT_APPLICABLE` while RPKI
  posture still includes them. A fleet with only iBGP scopes reports ASPA as
  not applicable and stays yellow instead of claiming every scope enforces.
