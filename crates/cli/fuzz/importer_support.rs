//! Shared property checks for the BIRD, FRR and GoBGP importer targets.

use rustbgpd::config::Config;
use rustbgpctl::importer::{SourceFormat, detect_format, import_source};

const MAX_INPUT: usize = 65_536;

pub fn exercise(format: SourceFormat, path: &str, data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    let first = import_source(format, path, input);
    let second = import_source(format, path, input);
    match (first, second) {
        (Ok(first), Ok(second)) => {
            assert_eq!(
                first.config_toml, second.config_toml,
                "importer output changed between identical calls"
            );
            let first_report =
                serde_json::to_string(&first.report).expect("import report serializes");
            let second_report =
                serde_json::to_string(&second.report).expect("import report serializes");
            assert_eq!(
                first_report, second_report,
                "import report changed between identical calls"
            );
            assert_eq!(
                first.report.render_text(),
                second.report.render_text(),
                "rendered import report changed between identical calls"
            );
            assert_eq!(
                first.report.exit_code, first.report.exit_code(),
                "report exit code disagrees with its skips/warnings"
            );
            match Config::load_toml_with_diagnostics(
                &first.config_toml,
                "imported-config.toml",
            ) {
                Ok(_) => {}
                Err(error) => {
                    assert_ne!(
                        first.report.exit_code, 0,
                        "clean import emitted a config rustbgpd rejects: {error}\n{}",
                        first.config_toml
                    );
                    assert!(
                        !first.report.warnings.is_empty() || !first.report.skipped.is_empty(),
                        "rejected config had no warning or skip: {error}\n{}",
                        first.config_toml
                    );
                }
            }
        }
        (Err(first), Err(second)) => {
            assert_eq!(
                first.to_string(),
                second.to_string(),
                "import refusal changed between identical calls"
            );
            assert_eq!(
                format!("{first:?}"),
                format!("{second:?}"),
                "import refusal variant changed between identical calls"
            );
        }
        (first, second) => panic!(
            "import result changed between identical calls: ok={} vs ok={}",
            first.is_ok(),
            second.is_ok()
        ),
    }

    let detected = detect_format(path, input);
    let detected_again = detect_format(path, input);
    assert_eq!(
        format!("{detected:?}"),
        format!("{detected_again:?}"),
        "format detection changed between identical calls"
    );
}
