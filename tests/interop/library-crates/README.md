# Published crate examples

From the repository root, run `python3 tests/interop/library-crates/run.py`.
Use Python 3.12 or newer, rustup with the workspace minimum Rust version
installed, and access to the Cargo registry or a populated cache.

The driver packages wire, FSM, and RPKI from the working tree, including
uncommitted changes. It extracts them into a temporary directory outside the
workspace and builds a consumer with path dependencies. It rejects registry
copies of the three crates, including transitive copies of wire.

The consumer runs the Rust blocks in the package READMEs and the
[embedding guide](../../../docs/reference/embedding.md) plus the four
packaged examples. It calls the fragment functions and supplies the captured
UPDATE from the wire example. Each wire feature combination runs separately;
the two framing examples require `tokio-codec`.

Keep the example list in `run.py` in sync with new Rust blocks. The driver
does not open BGP sessions or require a daemon. It honors `CARGO_TARGET_DIR`.
