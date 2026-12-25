### Changed

- A policy reload that changes clients in more than one update group now sends
  one paged RIB batch per group instead of moving the whole mixed batch in one
  step. Groups commit in first-member order, ungrouped members last; a failure
  still rolls every reached group back.
