### Fixed

- RT-Constrain NLRI decoding now ignores trailing padding bits after the prefix
  length, as RFC 2858 §4 specifies. A conforming peer sending a partial Route
  Target prefix with arbitrary padding no longer resets the session.
