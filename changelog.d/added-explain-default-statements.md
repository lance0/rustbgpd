### Added

- `rbgp policy explain` and `rbgp rib --prefix <cidr> advertised <peer>
  --explain` now list tried TOML statements and the first condition that did
  not match when a policy falls through to its default action, showing the
  configured value and the route's value. Listing is capped at 32 statements
  per policy with the remainder counted, and long values are cut with `…`.
  JSON adds `unmatched_statements` and `unmatched_statements_omitted` on
  statement steps and `statements` on advertised-route explain responses.
- Exported `.rpol` statement traces keep at most 32 non-deciding tried terms
  plus the deciding term and count the rest in `term_traces_omitted`; import
  traces keep every term.
