### Fixed

- Large ASPA cache changes now let the RIB process updates and answer
  queries between batches. When VRP and ASPA changes overlap, the RIB
  checks both verdicts before choosing a best path. Conditional advertisements
  keep their applied state until revalidation finishes, even if a settle
  timer expires between batches.
