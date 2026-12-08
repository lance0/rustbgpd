### Security

- A config type error on `md5_password`, such as `md5_password = 12345678`,
  no longer prints the value in the diagnostic. The source line was already
  masked, but the caret label repeated the parser's message, which quotes the
  value, in `--check` output, startup and SIGHUP reload errors, and gRPC
  candidate-config validation errors. On a redacted line the label now keeps
  only the error kind and the expected type, for example
  `invalid type: expected a string`.
