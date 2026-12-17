### Fixed

- A grouped client catching up after falling behind can now process withdrawals
  from the front of a large sorted route record without shifting all remaining
  entries. If the recovery budget cannot cover a page of edits and its tracking
  space, the RIB keeps the old representation and its existing limits.
