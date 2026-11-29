### Fixed

- Back-to-back export-policy reloads keep old-group retirement paged.
  While the next destination preparation waits for the build slot,
  unrelated sessions can finish a refresh and deliver later route updates
  under the installed policy. Effective policy and limit changes keep their order against
  later updates.
