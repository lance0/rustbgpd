### Changed

- A departing unicast source now reselects its prefixes in pages when an
  outbound prefix limit is configured. **Operator-visible:** a large source
  departure no longer holds the RIB actor for one whole-table selection turn
  in that configuration, and such a departure no longer counts a
  `source_departure` / `prefix_limit` fallback. Delivery to receivers already
  ran in pages. A client that was at its limit can hold fewer routes while
  the departure runs. Recovery fills the free slots, normally within about
  one second after the departure. A backlog or a slow reader can delay
  recovery. A configured conditional advertisement, RFC 9117 FlowSpec
  validation, a selection hold and a source with non-unicast routes keep
  the one-turn selection.
