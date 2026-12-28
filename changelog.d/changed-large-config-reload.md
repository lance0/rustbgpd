### Changed

- Reloads repeat less work when a config has many policy files, datasets or
  inline policies. Saving a history entry now reads only the newest entry to
  find a duplicate, not every retained one.
