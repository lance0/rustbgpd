### Fixed

- Policy dataset files and `.rpol` modules (as well as `--diff`, `--check`, and `rbgp config` candidate files) are now checked after reading for mid-read changes to file size, byte count, or modification time, refusing half-written in-place saves with a retry message while keeping the previous dataset on reload and still accepting files replaced atomically by rename.
