### Fixed

- The looking glass now serves `/routes/table/{table}` after a peer repeats
  an unchanged route. The table shows the latest receipt time and still marks
  the selected path as primary instead of returning HTTP 502.
