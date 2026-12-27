### Documentation

- Clarified how to install replacement gRPC credentials, which reload
  failures to alert on, and how `--check` counts TLS expiry warnings.
  The configuration schema now distinguishes live BGP key changes from
  restart-only RTR keys and explains why a peer group's MD5 password
  rules out TCP-AO on a dynamic range.
