### Fixed

- An Ethernet Segment that was drained by its link when a change deleted it no
  longer stays withdrawn after it is added again without an `interface`. This
  happened when the same change also added a segment with an `interface` and
  failed after the deletion was committed.
