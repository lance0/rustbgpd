### Fixed

- An Add-Path export explanation for a specific source now uses the same
  policy data to decide eligibility and compute the outbound path ID. A
  dataset refresh between those steps could change the rank or stop the RIB
  task when the selected route no longer qualified.
