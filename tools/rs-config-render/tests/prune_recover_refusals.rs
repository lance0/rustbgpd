#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rs_config_render::ixp_manager_host::Binding;
use rs_config_render::prune::{Error as PruneError, Options as PruneOptions};
use rs_config_render::recover::{Error as RecoverError, StatusOptions};

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn prune_and_status_refuse_a_mismatched_or_unprivate_state_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    set_mode(root, 0o700);
    let runtime = root.join("b2-rs1-lan1-ipv4");
    let state = runtime.join("activation");
    let host = root.join("host");
    fs::create_dir_all(&state).unwrap();
    set_mode(&runtime, 0o700);
    set_mode(&state, 0o700);
    fs::create_dir(&host).unwrap();
    set_mode(&host, 0o700);
    let binding = Binding::new(
        "b2-rs1-lan1-ipv4",
        &runtime,
        &state,
        &host,
        &format!("unix://{}/grpc.sock", runtime.display()),
    )
    .unwrap();
    let other = root.join("other-state");
    fs::create_dir(&other).unwrap();
    set_mode(&other, 0o700);

    assert_eq!(
        rs_config_render::prune::prune(&PruneOptions {
            state_dir: &other,
            keep: 0,
            apply: false,
            binding: &binding,
        })
        .unwrap_err(),
        PruneError::Refused("state directory must match host binding")
    );
    assert_eq!(
        rs_config_render::recover::status(&StatusOptions {
            state_dir: &other,
            binding: &binding,
            rbgp: None,
        })
        .unwrap_err(),
        RecoverError::Refused("state directory must match host binding")
    );

    set_mode(&state, 0o755);
    assert_eq!(
        rs_config_render::prune::prune(&PruneOptions {
            state_dir: &state,
            keep: 0,
            apply: false,
            binding: &binding,
        })
        .unwrap_err(),
        PruneError::Refused("state directory must be a pre-created absolute mode-0700 directory")
    );
}
