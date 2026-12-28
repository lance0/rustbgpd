### Fixed

- State-file refusals from `rs-config-render` now name the damaged file and the
  repair to make for the render receipt, activation receipt, advisory locks,
  lifecycle journal, `current` and `generations/` (for example
  `render-receipt.json`, `activation.lock`, `ixp-manager-host.lock`,
  `ixp-manager-lifecycle.lock`, `ixp-manager-lifecycle.json`,
  `activation-receipt.json`, `current` or `generations/`). `recover` and
  `prune` name `ixp-manager-host-fence.json` when it is present or damaged;
  activation and lifecycle still report a generic recovery-required refusal
  for a damaged fence, and `status` reports `fence: unreadable` without the
  filename. First-activation refusal now
  distinguishes an existing `current` generation from a missing one, and a
  damaged published generation refusal keeps the underlying verification
  reason in both the error and `status`. All three advisory state locks use
  one create-new-then-validate helper, refuse a dangling symlink without
  creating its target, and re-check the path after opening it. A damaged
  lifecycle journal error now says to remove the host fence together with the
  journal. The
  [manual-recovery runbook](../docs/cookbook/activation-manual-recovery.md)
  documents repairing damaged state files, checking and releasing any owed IXP
  Manager lock before removing an unreadable lifecycle journal, and the
  recovery to run afterwards.
