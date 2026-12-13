### Fixed

- A tracked EVPN SELF leg that cannot be withdrawn because the kernel entry
  changed now logs one warning per conflict instead of repeating a debug line;
  the warning points at the troubleshooting guide.
