### Security

- `DiffRuntimeConfig`, `PlanConfigTransaction` and
  `StreamPlanConfigTransaction` (`rbgp config diff` and `rbgp config plan`)
  are now `operator_only`. They compare caller-supplied candidate TOML with
  the live config, which holds raw `md5_password` and `tcp_ao.key` values,
  and report whether each field changed. An observer or automation caller
  could replace a `<redacted>` value from `GetEffectiveConfig` with a guess
  and learn from one call whether the guess matched. Weak session passwords
  could be confirmed this way; the comparison also drives restart flags and
  plan tokens, so masking secrets for lower tiers was not an option. The
  authorization layer refuses every caller below `operator_only`; on a
  read-only listener (`sensitive_read` or lower) the handler also refuses
  these methods. `GetEffectiveConfig` and `PreviewConfigRollback`
  (`rbgp config diff --history N`) stay `sensitive_read`. See the
  [gRPC method inventory](../docs/reference/grpc-method-inventory.md).
