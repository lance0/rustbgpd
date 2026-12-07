### Fixed

- The `rbgp top` route explorer now pages the live table (`live_paging`), so
  `n` and `p` keep working when the Best, Received or Advertised table changes
  between keypresses. Previously each continuation was fenced on the table
  version, so on a busy route server or reflector the next page returned
  `ABORTED`, the explorer restarted at page 1 once and then showed an error.
  The status line now labels the count `table now` (the table's size when the
  page was served) and the version `version`. Against an older daemon the
  explorer keeps the fenced behavior. See the
  [route explorer](../docs/reference/operations.md#live-dashboard) notes.
