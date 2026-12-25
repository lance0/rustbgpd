### Fixed

- A policy reload that was open while a waiting family was released after a
  planned restart ran the whole table in one step once the build's repair log
  overflowed. It now restarts in pages, up to three times, and keeps a
  whole-table fallback past that bound.
