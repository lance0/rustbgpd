### Fixed

- Previously, withdrawing an unexportable route via Enhanced Route Refresh
  (`EoRR` or refresh timeout) could leave its refusal record behind so a later
  re-arrival did not increment `bgp_exact_export_rejections_total`, and in a
  proofless dirty update-group recovery a withdrawal could emit a spurious
  `WITHDRAW` for a prefix the neighbor never received. All Enhanced Route
  Refresh endings now retire only the swept refusal records, and proofless
  dirty grouped peers keep a refusal record until their resync suppresses and
  clears the owed withdrawal.
