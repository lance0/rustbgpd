### Fixed

- Deleting a peer no longer takes longer as the number of peers grows: with
  2,000 fully populated peers its metric cleanup took about 96 ms and now
  takes under 0.3 ms.
