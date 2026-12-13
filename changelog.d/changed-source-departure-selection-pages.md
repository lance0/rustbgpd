### Changed

- A departing unicast source now reselects and withdraws its prefixes in pages
  when an outbound prefix limit is configured, a conditional advertisement is
  defined, or RFC 9117 FlowSpec validation is enabled. **Operator-visible:** a
  large source departure no longer holds the RIB actor for one whole-table
  selection turn; the same routes and markers are delivered by page. A
  selection hold and a source with non-unicast routes keep the synchronous
  teardown.
