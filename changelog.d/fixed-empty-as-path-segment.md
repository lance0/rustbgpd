### Fixed

- A route whose AS_PATH contains an empty segment is now always treated as
  withdrawn. Before, a neighbor without the 4-octet AS capability could have
  such a route accepted by also sending an AS4_PATH, even with an AS_SET or a
  wrong first AS in the path. The session stays up. `rbgp diff snapshot from-mrt`
  and `from-bmp` now refuse a capture that contains such a path.
