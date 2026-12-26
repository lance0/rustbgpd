### Changed

- Go clients can generate stubs from `proto/rustbgpd.proto` without `-M`
  options: the file names its Go package.
- A confirmed apply that is refused because of an unsafe directory names the
  directory, its mode and its owner, and says how to fix it.
- The error for a dynamic range with an unknown peer group names the range,
  and the error for a blank neighbor-set name names the table.
- The Python example client prints the `google.rpc.ErrorInfo` reason of a
  failed call. Install its `requirements.txt` again.
