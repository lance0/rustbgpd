# Package upgrade lab

Use a disposable x86-64 Linux Docker host with cgroup v2, Bash, jq and Compose.
The systemd guests run privileged. No ports are published. Run from the repo root.

```bash
lab=tests/interop/package-upgrades
assets=$(mktemp -d)
for v in 0.90.4 0.89.1 0.88.0; do
  gh release download "v$v" -D "$assets/$v" -p '*amd64.deb' -p '*x86_64.rpm' -p '*linux-amd64*'
  (cd "$assets/$v" && sha256sum -c checksums-linux-amd64.txt) || exit 1
done
docker build -f tests/interop/Dockerfile.bird2 -t bird:v2.20.1-m104 tests/interop
bash "$lab/image.sh"
bash "$lab/run.sh" "$assets" debian12 0.89.1 0.90.4
```

For a branch build, use the amd64 release workflow in a copy with a higher
workspace version and matching lockfile. Put the two packages in `$assets/0.90.5/`.
`bash "$lab/run.sh" "$assets"` tests Debian 12, 0.90.4 → 0.90.5 → 0.90.4.
Pass `debian13`, `ubuntu`, `fedora`, `rocky` or `suse` to `image.sh` and after
the asset directory to `run.sh`. Fedora and openSUSE are exploratory.

Read `run.log`, the journal, doctor snapshots and `peers.log` in the printed
directory. Subtract cumulative loss at each stop from loss at the next ready
mark. The 5 Hz probes start after both routes converge. Removal withdraws
routes. Versions before 0.90.1 lack `prepare-restart`; expect a gap there too.

```bash
bash "$lab/installer.sh" "$assets"  # local HTTP mirror, including failed downloads
bash "$lab/compose.sh" "$assets"    # requires the example's subnets to be free
bash "$lab/faults.sh" "$assets" package-upgrades-debian12
```

`faults.sh` also checks that a rejected reload leaves the daemon running,
bad starts reach the unit's rate limit, and PID 1 restarts a frozen or killed
daemon. The guest uses a 12-second watchdog and the packaged restart policy.

For `service.sh`, pass the name of a disposable Debian 12 systemd guest with
the package installed but stopped. It replaces the configuration and overrides,
creates a dummy link, and uses OpenSSL and a Python container for the peers.
Run `socket.sh` on a separate fresh guest the same way. It checks group access
to a custom socket before and after granting the service a writable directory.
