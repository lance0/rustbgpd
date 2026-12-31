### Fixed

- `rbgp doctor` now redacts PEM private key blocks (header, body and footer),
  including a log tail that starts mid-block, and header or field lines for
  `authorization`, `private key`, `private_key`, `passphrase`, `api_key`,
  `apikey`, or `key_hex` in support-bundle text such as `--log-file` tails and
  crash reports.
