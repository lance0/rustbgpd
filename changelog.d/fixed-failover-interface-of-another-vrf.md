### Fixed

- Fast external failover no longer follows an interface of another VRF. If a
  VRF on the host used the same local address and subnet as an eBGP neighbor
  outside it, that neighbor's session could close when the VRF's interface
  went down, and stay up when its own interface did.
