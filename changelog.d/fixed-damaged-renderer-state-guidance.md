### Fixed

- State-file refusals from `rs-config-render` now name the damaged file
  (`render-receipt.json`, `activation.lock`, `ixp-manager-host.lock`,
  `ixp-manager-host-fence.json`, `ixp-manager-lifecycle.lock`,
  `ixp-manager-lifecycle.json`, `activation-receipt.json`, `current`, or
  `generations/`) and the repair to make. First-activation refusal now
  distinguishes an existing `current` generation from a missing one, and a
  damaged published generation refusal keeps the underlying verification
  reason in both the error and `status`. All three advisory state locks use
  one create-new-then-validate helper, so a dangling symlink is refused
  without creating its target. The
  [manual-recovery runbook](../docs/cookbook/activation-manual-recovery.md)
  documents repairing damaged state files, checking and releasing any owed
  IXP Manager lock before removing an unreadable lifecycle journal, and the
  recovery to run afterwards.
