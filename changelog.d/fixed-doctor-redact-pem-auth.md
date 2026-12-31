### Fixed

- `rbgp doctor` redacts PEM private keys in support bundles. If a log tail
  starts mid-key, the closing marker lets it hide the preceding lines.
  It also hides `authorization`, `private key`, `private-key` and
  `private_key` headers and fields, and lines containing `passphrase`,
  `api_key`, `apikey` or `key_hex`.
