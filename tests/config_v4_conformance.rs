//! Shared schema vectors exercise the real strict loader, including semantic caps.
use serde_json::{Value, json};
use shell_warden::checker::config::load_str;

#[test]
fn v4_schema_vectors_match_loader() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config_v4");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    for fixture in manifest["fixtures"].as_array().unwrap() {
        let name = fixture["path"].as_str().unwrap();
        let text = std::fs::read_to_string(root.join(name)).unwrap();
        assert_eq!(
            load_str(&text).is_ok(),
            fixture["valid"].as_bool().unwrap(),
            "{name}"
        );
    }
}

fn policy(pre_checks: Value) -> Value {
    json!({
        "version": 4,
        "defaults": {"action": "ask", "redirectPolicy": "no-redirects"},
        "redirectPolicies": {
            "no-redirects": {"redirects": {"none": true}, "paths": {"none": true}}
        },
        "profiles": [],
        "preChecks": pre_checks
    })
}

fn check(id: &str, timeout: u32) -> Value {
    json!({
        "id": id, "command": ["/trusted/check"], "timeoutMs": timeout, "message": "Check failed."
    })
}

#[test]
fn v4_prechecks_accept_omission_empty_list_and_inclusive_bounds() {
    let mut omitted = policy(json!([]));
    omitted.as_object_mut().unwrap().remove("preChecks");
    let mut maximum = check(&format!("Z{}", "-._".repeat(21)), 1000);
    maximum["message"] = json!("é".repeat(512));
    maximum["command"] = json!(
        ["/trusted/check".to_owned()]
            .into_iter()
            .chain(std::iter::repeat_n("${UNCHANGED}; *".to_owned(), 30))
            .chain([String::new()])
            .collect::<Vec<_>>()
    );
    let checks = [
        maximum,
        check("a", 100),
        check("b", 100),
        check("c", 100),
        check("d", 100),
        check("e", 100),
        check("f", 100),
        check("g", 400),
    ];

    for (name, config) in [
        ("omitted", omitted),
        ("empty list", policy(json!([]))),
        ("inclusive boundaries", policy(json!(checks))),
    ] {
        load_str(&config.to_string()).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn v4_prechecks_reject_out_of_contract_fields() {
    for (name, field, value, expected) in [
        ("unknown member", "env", json!({}), "unknown field `env`"),
        (
            "non-string argv",
            "command",
            json!(["/trusted/check", 42]),
            "expected a string",
        ),
        (
            "empty argv",
            "command",
            json!([]),
            "command must have 1..32",
        ),
        (
            "oversize argv",
            "command",
            json!(vec!["/trusted/check"; 33]),
            "command must have 1..32",
        ),
        (
            "shell command string",
            "command",
            json!("/trusted/check"),
            "expected a sequence",
        ),
        (
            "relative executable",
            "command",
            json!(["./check"]),
            "command[0] must be absolute",
        ),
        (
            "executable is not expanded",
            "command",
            json!(["{env:HOME}/check"]),
            "command[0] must be absolute",
        ),
        (
            "NUL in argument",
            "command",
            json!(["/trusted/check", "a\0b"]),
            "command[1] contains NUL",
        ),
        (
            "NUL in executable",
            "command",
            json!(["/trusted/check\0"]),
            "command[0] contains NUL",
        ),
        ("empty ID", "id", json!(""), ".id must match"),
        (
            "leading punctuation",
            "id",
            json!("_check"),
            ".id must match",
        ),
        ("non-ASCII ID", "id", json!("zé"), ".id must match"),
        ("trailing newline", "id", json!("check\n"), ".id must match"),
        ("oversize ID", "id", json!("z".repeat(65)), ".id must match"),
        (
            "timeout below minimum",
            "timeoutMs",
            json!(99),
            "timeoutMs must be 100..1000",
        ),
        (
            "timeout above maximum",
            "timeoutMs",
            json!(1001),
            "timeoutMs must be 100..1000",
        ),
        (
            "fractional timeout",
            "timeoutMs",
            json!(100.5),
            "expected u32",
        ),
        (
            "empty message",
            "message",
            json!(""),
            "message must have 1..512",
        ),
        (
            "oversize message",
            "message",
            json!("é".repeat(513)),
            "message must have 1..512",
        ),
    ] {
        let mut entry = check("check", 100);
        entry[field] = value;

        let error = load_str(&policy(json!([entry])).to_string()).unwrap_err();

        assert!(error.contains(expected), "{name}: {error}");
    }
}

#[test]
fn v4_prechecks_reject_missing_fields_and_invalid_lists() {
    let mut incomplete = check("check", 100);
    incomplete.as_object_mut().unwrap().remove("message");
    let too_many = (0..9)
        .map(|id| check(&id.to_string(), 100))
        .collect::<Vec<_>>();

    for (name, list, expected) in [
        ("null", Value::Null, "null is not allowed at /preChecks"),
        ("object", json!({}), "expected a sequence"),
        (
            "positional entry",
            json!([["check", ["/trusted/check"], 100, "Check failed."]]),
            "preChecks[0] must be an object",
        ),
        (
            "missing field",
            json!([incomplete]),
            "missing field `message`",
        ),
        (
            "duplicate ID",
            json!([check("same", 100), check("same", 100)]),
            "duplicate preCheck id \"same\"",
        ),
        (
            "too many checks",
            json!(too_many),
            "preChecks count 9 exceeds cap 8",
        ),
        (
            "excess total timeout",
            json!([check("a", 999), check("b", 901), check("c", 101)]),
            "preChecks total timeoutMs 2001 exceeds cap 2000",
        ),
    ] {
        let error = load_str(&policy(list).to_string()).unwrap_err();

        assert!(error.contains(expected), "{name}: {error}");
    }
}
