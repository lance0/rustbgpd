### Documentation

- A new cookbook page covers
  [route injection beside FRR on a SONiC switch](../docs/cookbook/sonic-sidecar.md):
  the container on the switch, a local iBGP session to the switch's own FRR,
  RTBH, leases, restarts and image upgrades. It was tested on one virtual
  switch build, not on hardware. `just lab sonic` runs the same setup.
