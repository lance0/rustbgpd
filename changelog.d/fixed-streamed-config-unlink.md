### Fixed

- Streamed config plan and apply now sync the spool directory after
  removing the temporary name and before writing any candidate bytes.
  If the sync fails, the request stops before accepting the candidate.
