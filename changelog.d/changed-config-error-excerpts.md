### Changed

- Config errors show `key = <redacted>` instead of hiding the whole line when a
  value can be a secret, as with a misspelled `md5_password`. The value of an
  unknown key is now always hidden. An unknown key with no similar setting no
  longer lists every setting of its table. [Config
  errors](../docs/reference/configuration.md#editor-integration-json-schema).
