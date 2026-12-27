### Fixed

- If the working directory or state directory fills up while `rbgp doctor`
  writes its support bundle, it now tries the next default directory instead
  of losing the report. An explicit `--output` path still takes precedence.
