### Fixed

- The daemon now ends a BMP connection two to three minutes after the collector
  host lost power or its network. Before, this took about 15 minutes by Linux
  defaults, or had no limit when there was nothing to send. A collector whose
  receive window stays full for two minutes is now disconnected too, and the
  daemon then connects again.
