### Fixed

- Prefix filters received from a neighbor (`prefix_orf_receive = true`) now use
  the RFC 5291 action codes. Before, a neighbor that follows the RFC and removed
  one entry made rustbgpd clear the whole filter and send every route, and its
  "remove all" was read as "remove one". FRR releases up to 10.7.1 use older
  codes and keep working as before. See
  [Receive-side Prefix ORF](../docs/reference/configuration.md#receive-side-prefix-orf-rfc-52915292).
