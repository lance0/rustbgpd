### Fixed

- RPKI origin validation now treats routes with origin AS 0 as `Invalid` when
  covered by an AS0 VRP (matching `covering_vrps` diagnostics per RFC 6811 §2)
  instead of returning `Valid`; RTR sessions now tear down and retain the
  previously held table rather than committing a partial update if a cache
  sends Prefix or ASPA PDUs before `CacheResponse`; and outgoing RTR Error
  Reports now include at least 8 buffered octets when a corrupt PDU length is
  under 4 (8210bis §5.8) and omit Error Code 10 on transaction timeouts below
  RTR version 2 (8210bis §12)
  ([RFC notes](../docs/reference/rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr)).
