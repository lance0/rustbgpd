### Security

- Config diagnostics no longer print secret values in more cases. A type
  error on `md5_password`, such as `md5_password = 12345678`, kept the source
  line masked but repeated the value in the caret label; the label now keeps
  only the error kind and the expected type, for example
  `invalid type: expected a string`. The masked-line check now also covers a
  secret key that is not the first key on its line (a TCP-AO keyring entry
  with a missing comma), misspelled keys such as `md5_passwd` or `md5sig`, a
  `password "..."` line pasted from another daemon's config, and an error
  inside an open multi-line secret string even when the value contains the
  other string delimiter. A one-line `"""` secret that is already closed no
  longer masks unrelated errors on later lines. These diagnostics appear in
  `--check` output, startup and SIGHUP reload errors, and gRPC
  candidate-config validation errors. `rbgp config import` of a GoBGP file
  with a TOML syntax error now reports the line number and message without
  echoing the source line.
