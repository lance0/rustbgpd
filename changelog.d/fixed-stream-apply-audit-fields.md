### Fixed

- Streamed config apply audit summaries now log the client request ID and
  whether a comment was present, under the same redaction and length rules as
  unary apply; line breaks and control characters cannot forge a log line.
