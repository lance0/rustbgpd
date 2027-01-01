### Fixed

- Either BGP-LS family satisfies `--check --strict` for ORR. Checks reject
  invalid static `peer_address` vantage points, including the reflector ID and
  inherited values.
