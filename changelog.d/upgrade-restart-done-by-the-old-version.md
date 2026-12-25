### Upgrade notes

- **The stop during this upgrade is still done by the old version**, so these
  limits of v0.90.0 apply once more. **Action:** (1) Keep the stop shorter
  than `gr_restart_time`, also with long-lived graceful restart; a longer one
  is a cold start. (2) Neighbors with plain graceful restart (RFC 4724) lose
  the routes at the stop, because `rbgp prepare-restart` comes with this
  version. Neighbors with notification graceful restart (RFC 8538) keep them,
  but with more than 64 neighbors a few routes can be withdrawn from them.
  Move traffic that must not be interrupted first. (3) The old version can
  leave a crash report with `A Tokio 1.x context was found, but it is being
  shutdown` at the stop. Nothing is lost, and you can delete it; until then
  `rbgp doctor` reports a recent crash. See [known
  issues](../docs/reference/known-issues.md#resolved).
