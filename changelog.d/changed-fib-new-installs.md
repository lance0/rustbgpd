### Changed

- When a general FIB batch only installs new routes and the kernel confirms
  every install, rustbgpd keeps the ownership file it synced before the batch
  instead of writing the same file twice.
