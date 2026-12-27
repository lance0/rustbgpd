### Fixed

- `rs-config-render` now refuses malformed prefix entries and route-server or
  member identities in an `arouteserver template-context` document instead of
  writing a candidate that `rustbgpd --check` rejects, and escapes control
  characters in rendered TOML strings. For both supported exchange inputs it
  also refuses a member with the route server's own AS number and addresses
  that cannot carry a session, such as `0.0.0.0` or a link-local address.
