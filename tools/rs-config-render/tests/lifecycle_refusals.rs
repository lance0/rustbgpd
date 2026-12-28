#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rs_config_render::ixp_manager_host::Binding;
use rs_config_render::ixp_manager_lifecycle::{self as lifecycle, Error, ResumeOptions};

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Fixture {
    _temp: tempfile::TempDir,
    state: PathBuf,
    host: PathBuf,
    key: PathBuf,
    empty_key: PathBuf,
    candidate: PathBuf,
    checker: PathBuf,
    rbgp: PathBuf,
    activation: PathBuf,
    activation_args: Vec<OsString>,
    binding: Binding,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        set_mode(&root, 0o700);
        let runtime = root.join("b2-rs1-lan1-ipv4");
        let state = runtime.join("activation");
        let host = root.join("host");
        fs::create_dir_all(&state).unwrap();
        set_mode(&runtime, 0o700);
        set_mode(&state, 0o700);
        fs::create_dir(&host).unwrap();
        set_mode(&host, 0o700);
        let key = root.join("api-key");
        fs::write(&key, "lifecycle-api-key\n").unwrap();
        set_mode(&key, 0o600);
        let empty_key = root.join("empty-key");
        fs::write(&empty_key, "").unwrap();
        set_mode(&empty_key, 0o600);
        let binding = Binding::new(
            "b2-rs1-lan1-ipv4",
            &runtime,
            &state,
            &host,
            &format!("unix://{}/grpc.sock", runtime.display()),
        )
        .unwrap();
        Self {
            _temp: temp,
            state,
            host,
            key,
            empty_key,
            candidate: root.join("candidate"),
            checker: root.join("checker"),
            rbgp: root.join("rbgp"),
            activation: root.join("activate"),
            activation_args: Vec::new(),
            binding,
        }
    }

    fn options<'a>(
        &'a self,
        origin: &'a str,
        api_key_file: &'a Path,
        timeout: Duration,
    ) -> lifecycle::Options<'a> {
        lifecycle::Options {
            ixp_origin: origin,
            router_handle: "b2-rs1-lan1-ipv4",
            api_key_file,
            candidate_dir: &self.candidate,
            state_dir: &self.state,
            checker: &self.checker,
            max_prefix_restart_seconds: 300,
            rbgp: &self.rbgp,
            rbgp_addr: self.binding.rbgp_addr(),
            activation_command: &self.activation,
            activation_args: &self.activation_args,
            settle: Duration::from_secs(2),
            timeout,
            initial: false,
            allow_http_loopback: false,
            binding: &self.binding,
        }
    }

    fn run(
        &self,
        origin: &str,
        api_key_file: &Path,
        timeout: Duration,
    ) -> Result<lifecycle::Status, Error> {
        lifecycle::run(&self.options(origin, api_key_file, timeout))
    }

    fn assert_nothing_written(&self) {
        for dir in [&self.state, &self.host] {
            let entries: Vec<_> = fs::read_dir(dir).unwrap().collect();
            assert!(entries.is_empty(), "{entries:?}");
        }
        assert!(fs::symlink_metadata(&self.candidate).is_err());
    }
}

#[test]
fn lifecycle_run_and_resume_refuse_bad_inputs_before_state_effects() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture
            .run(
                "ftp://ixp.example.com",
                &fixture.key,
                Duration::from_secs(2)
            )
            .unwrap_err(),
        Error::Refused("IXP origin must use HTTPS")
    );
    fixture.assert_nothing_written();
    assert_eq!(
        fixture
            .run(
                "https://ixp.example.com",
                &fixture.key,
                Duration::from_secs(0)
            )
            .unwrap_err(),
        Error::Refused("request timeout must be 1..=300 seconds")
    );
    fixture.assert_nothing_written();
    assert_eq!(
        fixture
            .run(
                "https://ixp.example.com",
                &fixture.empty_key,
                Duration::from_secs(2)
            )
            .unwrap_err(),
        Error::Refused("API key size is invalid")
    );
    fixture.assert_nothing_written();

    set_mode(&fixture.state, 0o755);
    assert_eq!(
        fixture
            .run(
                "https://ixp.example.com",
                &fixture.key,
                Duration::from_secs(2)
            )
            .unwrap_err(),
        Error::Refused("state directory must be a pre-created absolute mode-0700 directory")
    );
    set_mode(&fixture.state, 0o700);

    let lock = fixture.state.join("ixp-manager-lifecycle.lock");
    fs::write(&lock, "").unwrap();
    set_mode(&lock, 0o644);
    assert_eq!(
        fixture
            .run(
                "https://ixp.example.com",
                &fixture.key,
                Duration::from_secs(2)
            )
            .unwrap_err(),
        Error::Refused(
            "ixp-manager-lifecycle.lock is not a private mode-0600 regular file; fix its mode or remove it while no lifecycle command runs"
        )
    );

    let resume = ResumeOptions {
        ixp_origin: "https://ixp.example.com",
        router_handle: "other-handle",
        api_key_file: &fixture.key,
        state_dir: &fixture.state,
        timeout: Duration::from_secs(2),
        allow_http_loopback: false,
        binding: &fixture.binding,
    };
    assert_eq!(
        lifecycle::resume(&resume).unwrap_err(),
        Error::Refused("lifecycle options do not match host binding")
    );
}
