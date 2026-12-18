### Fixed

- Preserved surviving enabled dynamic neighbors across rolled-back config transactions instead of reaping pre-existing members whose dynamic range had been removed in an earlier committed change, while continuing to fence new dynamic accepts during staged snapshots and release unadmitted disabled or retained members after rollback.
