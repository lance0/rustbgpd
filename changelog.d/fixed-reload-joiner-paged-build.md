### Fixed

- During an export-policy reload or rollback, one peer still receiving its
  initial routes, or a paced resend of its table, no longer makes the RIB
  build the whole new table in the actor turn that moves the other peers.
  When those peers are eligible for the paged build and at least one of
  them without an outbound prefix limit is ready, it runs as it does
  without that peer, and the peer is handed back to its own command, as
  before, even if its routes finish during the build. If none of those
  peers is still ready at the commit, the RIB abandons the paged build and
  moves the batch in one turn.
  Until the commit, neighbor listings and detail reads keep that peer's
  route count from when the build started. This covers only the policies
  and update groups that the paged build already accepts. The turn that
  moves the other peers still scans the old and new tables, a reload that
  tries the clean transition first still builds the table twice, and the
  handed-back peer's move can still release the old table in one turn.
  With no such peer ready, the build is not paged.
