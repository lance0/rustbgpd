### Documentation

- Clarify the [CLI exit-code reference](../crates/cli/README.md#exit-codes): the
  `policy check`, `policy test`, `policy compare` and `policy fmt` codes include
  the general error, `--json` result documents are distinct from plain-text
  errors on stderr and partial streams, and there is no common JSON error
  envelope.
