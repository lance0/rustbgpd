### Fixed

- Large ASPA cache changes now let the RIB process updates and answer
  queries between batches. When VRP and ASPA changes overlap, the RIB
  checks both verdicts before choosing a best path. Conditional advertisement
  timers that fall due during revalidation wait for it to finish. New or
  changed definitions still apply immediately on reload.
