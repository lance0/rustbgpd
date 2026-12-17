### Changed

- With `tls_client_crl_file` set, the native gRPC listener warns at startup,
  successful credential reload and `--check` about each client CA whose subject
  differs from its issuer. `--check --strict` fails on this warning. A CRL
  cannot revoke a trust anchor. To check an intermediate CA, keep it out of
  `tls_client_ca_file` and have clients send it in their chain.
