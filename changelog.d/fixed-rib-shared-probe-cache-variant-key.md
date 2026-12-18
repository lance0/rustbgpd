### Fixed

- RIB shared exact-export probe cache: keyed cached unicast probe cohorts by `(group_id, payload_variant)` with the existing 8-cohort cap per payload variant and a 16-entry total cap per group (`2 × 8`), dropped unused per-row encoded-length vectors on strict-cohort policy transitions (`CleanTransition` and `AuthoritativeCohort`), and recorded every probe-cache capacity overflow (including ordinary `grouped_distribution`) in `bgp_rib_paced_fallback_total{job, cause="probe_cache_cap"}`.
