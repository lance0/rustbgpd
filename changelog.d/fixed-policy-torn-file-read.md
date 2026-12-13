### Fixed

- Reading policy datasets, `.rpol` modules, and config files now refuses a file that changed during the read with a retry message while still accepting files replaced by atomic rename.
