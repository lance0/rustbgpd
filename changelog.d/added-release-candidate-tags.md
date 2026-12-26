### Added

- **Release candidates can be installed for testing.** `install.sh --tag` now
  accepts a candidate tag such as `vX.Y.Z-rc.N`, and the image is published under
  its full version only. Without `--tag`, the installer keeps using the latest
  stable release, and `releases/latest`, `:latest` and `:X.Y` never point to a
  candidate. `rbgp doctor` treats a candidate newer than 0.50.0 like a release
  when it checks a session's outbound registration. See
  [Release candidates](../docs/how-to/deployment.md#release-candidates).
