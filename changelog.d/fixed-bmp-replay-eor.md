### Fixed

- A timely RIB refusal of `replay-out` no longer cuts off ordinary BMP
  End-of-RIB markers. Collectors receive markers that waited for the answer
  in order after the routes they cover. A timeout still cannot certify a replay.
