### Fixed

- Policy tests now compare raw route targets and route origins by
  logical identity for `removes`, `only removes` and `not removed`.
  Addition checks still compare the exact bytes.
