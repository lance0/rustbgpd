### Upgrade notes

- iBGP-learned and locally injected routes with an absent or empty `AS_PATH`
  (locally injected prefixes, iBGP-originated routes, and route-reflector
  client originations) now undergo RFC 6811 §2 RPKI origin validation against
  the daemon's local ASN instead of always receiving `NotFound`; empty-path
  routes received over eBGP validate with origin `NONE` (`Invalid` when covered
  by any VRP, `NotFound` otherwise) rather than mapping to the local ASN. When
  a covering VRP exists, those routes can now evaluate to `Valid` (affecting
  best-path selection and RFC 8097 `OV_*` tagging) or `Invalid` (triggering
  `route.rpki == invalid` / `match_rpki_validation = "invalid"` policy rules).
  Verify ROA coverage for locally originated and iBGP-originated prefixes
  before upgrading if policies reject `Invalid` routes.
