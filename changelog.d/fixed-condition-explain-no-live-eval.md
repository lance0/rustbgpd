### Fixed

- Route explanations no longer re-evaluate a conditional advertisement's
  condition policy. The detail keeps the policy and term from the observation
  that made the condition `unknown`, and reading an explanation no longer
  increments that policy's hit counters.
