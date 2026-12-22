#![no_main]
//! Fuzz `.rpol` file graphs through the real module resolver.
//!
//! A fuzzer input selects which small set of files exists and up to three
//! imports per file from a fixed path vocabulary covering self-imports,
//! cycles, missing files, `.`/`..` segments, and symlink-free traversal
//! attempts. Loading the graph twice must return the same first error or the
//! same module graph, and no outcome may include a file outside the root.

use std::fs;
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use rustbgpd_policy::rpol::{LoadError, RpolFile};

const MAX_INPUT: usize = 8192;
const FILES: [&str; 5] = ["main.rpol", "a.rpol", "b.rpol", "c.rpol", "sub/d.rpol"];
const IMPORTS: [&str; 12] = [
    "main.rpol",
    "a.rpol",
    "b.rpol",
    "c.rpol",
    "sub/d.rpol",
    "./a.rpol",
    "sub/../a.rpol",
    "../outside.rpol",
    "missing.rpol",
    "sub/missing.rpol",
    "",
    "..",
];
const OUTSIDE_MARKER: &str = "outside_root_marker";

type ModuleSnapshot = Vec<(String, String, Vec<u32>, String)>;

fn module_snapshot(file: &RpolFile) -> ModuleSnapshot {
    file.modules()
        .iter()
        .map(|module| {
            (
                module.path.clone(),
                module.text.clone(),
                module.imports.clone(),
                module.digest.clone(),
            )
        })
        .collect()
}

fn assert_loaded_inside_root(file: &RpolFile, root: &Path) {
    for module in file.modules() {
        let path = Path::new(&module.path);
        assert!(
            path.starts_with(root),
            "loaded a module outside the policy root: {}",
            module.path
        );
        assert!(
            !module.text.contains(OUTSIDE_MARKER),
            "read outside-root marker through {}",
            module.path
        );
    }
}

fn assert_error_inside_root(error: &LoadError, root: &Path) {
    match error {
        LoadError::Io { path, reason } => {
            assert!(
                Path::new(path).starts_with(root),
                "I/O error names a path outside the root: {path}: {reason}"
            );
        }
        LoadError::Compile { sources, .. } => {
            for (path, text) in sources {
                assert!(
                    Path::new(path).starts_with(root),
                    "compile error carries a source outside the root: {path}"
                );
                assert!(
                    !text.contains(OUTSIDE_MARKER),
                    "compile error read outside-root marker through {path}"
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let mut bytes = data.iter().copied();
    let Some(presence) = bytes.next() else {
        return;
    };

    let temp = tempfile::tempdir().expect("create tempdir");
    let root = temp.path().join("root");
    fs::create_dir_all(&root).expect("create policy root");
    let root = fs::canonicalize(root).expect("canonicalize policy root");
    let outside = temp.path().join("outside.rpol");
    fs::write(
        &outside,
        format!("prefix-set {OUTSIDE_MARKER} {{ 203.0.113.0/24 }}\n"),
    )
    .expect("write outside file");

    for (index, name) in FILES.iter().enumerate() {
        if index > 0 && presence & (1 << (index - 1)) == 0 {
            continue;
        }
        let import_count = usize::from(bytes.next().unwrap_or(0) % 4);
        let mut source = String::new();
        for _ in 0..import_count {
            let choice = usize::from(bytes.next().unwrap_or(0)) % IMPORTS.len();
            source.push_str(&format!("import \"{}\"\n", IMPORTS[choice]));
        }
        source.push_str(&format!("prefix-set f{index} {{ 192.0.2.0/24 }}\n"));
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create module directory");
        }
        fs::write(path, source).expect("write module");
    }

    let main = root.join("main.rpol");
    let roots = [root.clone()];
    let first = RpolFile::load(&main, &roots, 1 << 20);
    let second = RpolFile::load(&main, &roots, 1 << 20);
    match (&first, &second) {
        (Ok(first_file), Ok(second_file)) => {
            assert_loaded_inside_root(first_file, &root);
            assert_eq!(
                module_snapshot(first_file),
                module_snapshot(second_file),
                "resolved module graph changed between identical loads"
            );
        }
        (Err(first_error), Err(second_error)) => {
            assert_error_inside_root(first_error, &root);
            assert_eq!(
                first_error.render(false),
                second_error.render(false),
                "first rendered graph error changed between identical loads"
            );
            assert_eq!(
                first_error.render_locations(),
                second_error.render_locations(),
                "first graph error location changed between identical loads"
            );
        }
        _ => panic!("RpolFile::load outcome changed between identical calls"),
    }
});
