//! Parser and in-language test-runner diagnostics and diagnostic-message
//! edges exercised through the public `.rpol` frontend.

use rustbgpd_policy::datasets::DatasetKind;
use rustbgpd_policy::rpol::{check_rpol, parse_dataset_text};

fn rendered(source: &str) -> String {
    let report = check_rpol(source);
    assert!(
        !report.diagnostics.is_empty(),
        "expected diagnostics for {source:?}"
    );
    report.diagnostics.render("test.rpol", source, false)
}

fn assert_error_contains(source: &str, needle: &str) {
    let output = rendered(source);
    assert!(output.contains(needle), "missing {needle:?} in:\n{output}");
}

#[test]
fn asn_member_u32_arg_and_prefix_text_diagnostics() {
    assert_error_contains("asn-set s {", "expected an ASN");
    assert_error_contains(
        "policy p { term t { prepend as \"x\" 1; accept } }",
        "expected an ASN, `self`, `peer`, `origin`, or `path-first`, found string",
    );

    for (prefix, message) in [
        (
            "10.0.0.0/256",
            "invalid prefix `10.0.0.0/256`: invalid prefix length",
        ),
        ("10.0.0.0/33", "IPv4 prefix length exceeds 32"),
        ("2001:db8::/129", "IPv6 prefix length exceeds 128"),
        ("2001:db8::1/64", "host bits set beyond /64"),
        ("999.0.0.0/8", "invalid address"),
    ] {
        assert_error_contains(&format!("prefix-set p {{ {prefix} }}"), message);
    }
}

#[test]
fn dataset_text_lex_error_and_record_cap() {
    let err = parse_dataset_text("10.0.0.0/8\n?\n", DatasetKind::Prefix)
        .expect_err("the second line does not lex");
    assert!(err.starts_with("line 2: "), "{err}");

    let text = "1\n".repeat(1_000_001);
    let err = parse_dataset_text(&text, DatasetKind::Asn).expect_err("over the record cap");
    assert_eq!(err, "line 1000001: more than 1000000 records");
}
