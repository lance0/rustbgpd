### Fixed

- When a configured RTR cache is replaced by a v1-only cache that answers
  the held v2 session with an Unsupported Protocol Version (code 4) error,
  the client now falls back to v1 and resumes with a Reset Query while
  retaining held data until the v1 End of Data or expiry.
