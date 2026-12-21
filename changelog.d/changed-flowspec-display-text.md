### Changed

- `rustbgpd-wire` FlowSpec rule text now separates OR terms with `, ` and AND
  terms with ` & `, and writes bitmask terms as four-digit lowercase hex with
  an explicit `/match` or `/any` suffix, matching API and CLI listings. This
  text appears in RIB FlowSpec debug logs, missing-rule errors and malformed
  UPDATE diagnostics.
