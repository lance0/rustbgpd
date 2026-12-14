### Fixed

- Rolling back an import policy no longer leaves routes accepted only by the
  discarded policy advertised as stale after a disconnect. A peer that stayed
  down throughout the edit keeps its original GR or LLGR timers. A live peer
  must replay its routes under the restored policy before it can retain them
  on disconnect.
