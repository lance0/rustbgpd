### Changed

- Small shared route changes can be written even when other peers occupy all
  16 export slots. Larger shared updates and pages of whole-table operations,
  including small initial-replay pages, still take a slot. A peer waiting for
  writer capacity releases its slot; a peer waiting for a slot can still
  answer session commands.
