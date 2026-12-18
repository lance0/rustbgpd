### Fixed

- RIB shared exact-export probe cache: keyed cached unicast probe cohorts by `(group_id, payload_variant)` with the existing 8-cohort cap per payload variant (and 8 payload variants per group), so RFC 7947 rule-class variants no longer halve the number of wire export profiles cached in one group, and recorded probe-cache capacity overflows in `bgp_rib_paced_fallback_total{cause="probe_cache_cap"}`.
