### Fixed

- Injected routes with origin AS 0 now validate as `Invalid` under a covering
  AS0 ROA instead of `Valid`, matching the covering-VRP diagnostics
  ([RFC notes](../docs/reference/rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr)).
- An RPKI cache that sends prefix or ASPA records before its Cache Response now
  has its session restarted while the last good validation table stays in use;
  previously, those records were dropped silently and the daemon could commit
  an incomplete table
  ([RFC notes](../docs/reference/rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr)).
- RTR Error Reports sent to a cache now include at least 8 buffered octets of a
  corrupt frame instead of truncating below 4 octets on short length fields,
  and no longer emit the protocol-v2-only transport-stall error code on
  protocol version 1 sessions
  ([RFC notes](../docs/reference/rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr)).
