### Fixed

- BFD resumes sending at the slow rate after a detection time without
  packets, even if the peer previously requested no periodic packets or a
  very long interval. A peer that waits for the first packet can recover.
