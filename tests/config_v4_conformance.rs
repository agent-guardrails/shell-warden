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

fn policy() -> Value {
    json!({
        "version": 4,
        "defaults": {"action": "ask", "redirectPolicy": "no-redirects"},
        "redirectPolicies": {
            "no-redirects": {"redirects": {"none": true}, "paths": {"none": true}}
        },
        "profiles": [{
            "id": "tool", "executables": ["tool"], "options": {},
            "rules": [{
                "id": "safe", "action": "allow", "match": {
                    "classification": "complete", "arguments": {"exact": []},
                    "options": {"none": true}, "environment": {"none": true},
                    "paths": {"none": true}, "facts": {"none": true}, "nestedParts": {"none": true}
                }
            }]
        }]
    })
}

fn rule(config: &mut Value) -> &mut Value {
    &mut config["profiles"][0]["rules"][0]
}

#[test]
fn v4_rule_check_accepts_omission_and_inclusive_argv_and_timeout_bounds() {
    let omitted = policy();
    let mut minimum = policy();
    rule(&mut minimum)["check"] = json!({"command": ["/trusted/check"], "timeoutMs": 100});
    let mut maximum = policy();
    let argv: Vec<_> = ["/trusted/check"]
        .into_iter()
        .chain(std::iter::repeat_n("${UNCHANGED}; *", 30))
        .chain([""])
        .collect();
    rule(&mut maximum)["check"] = json!({"command": argv, "timeoutMs": 1000});

    for (name, config) in [
        ("omitted", omitted),
        ("minimum", minimum),
        ("maximum", maximum),
    ] {
        load_str(&config.to_string()).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn v4_rule_check_rejects_out_of_contract_members() {
    for (name, field, value, expected) in [
        ("extra id", "id", json!("check"), "unknown field `id`"),
        (
            "extra message",
            "message",
            json!("Fallback."),
            "unknown field `message`",
        ),
        ("extra environment", "env", json!({}), "unknown field `env`"),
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
            "no env interpolation",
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
        (
            "below timeout minimum",
            "timeoutMs",
            json!(99),
            "timeoutMs must be 100..1000",
        ),
        (
            "above timeout maximum",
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
    ] {
        let mut config = policy();
        let mut check = json!({"command": ["/trusted/check"], "timeoutMs": 100});
        check[field] = value;
        rule(&mut config)["check"] = check;

        let error = load_str(&config.to_string()).unwrap_err();

        assert!(error.contains(expected), "{name}: {error}");
    }
}

#[test]
fn v4_rule_check_rejects_null_positional_objects_and_missing_fields() {
    for (check, expected) in [
        (
            Value::Null,
            "null is not allowed at /profiles/0/rules/0/check",
        ),
        (
            json!([["/trusted/check"], 500]),
            "array is not allowed at /profiles/0/rules/0/check",
        ),
        (json!({"timeoutMs": 500}), "missing field `command`"),
        (
            json!({"command": ["/trusted/check"]}),
            "missing field `timeoutMs`",
        ),
    ] {
        let mut config = policy();
        rule(&mut config)["check"] = check.clone();

        let error = load_str(&config.to_string()).unwrap_err();

        assert!(error.contains(expected), "{check}: {error}");
    }
}

#[test]
fn v4_only_allow_rules_can_declare_a_check() {
    for action in ["ask", "deny"] {
        let mut config = policy();
        *rule(&mut config) = json!({
            "id": "restriction", "action": action, "match": {"arguments": {"exact": []}},
            "check": {"command": ["/trusted/check"], "timeoutMs": 500}
        });

        let error = load_str(&config.to_string()).unwrap_err();

        assert!(error.contains("check is allow-only"), "{action}: {error}");
    }
}

#[test]
fn v4_rule_message_length_counts_unicode_scalars_and_disallows_empty() {
    let mut config = policy();
    rule(&mut config)["message"] = json!("界".repeat(512));

    load_str(&config.to_string()).expect("512 Unicode scalars must be accepted");

    for (name, message) in [("empty", String::new()), ("over limit", "界".repeat(513))] {
        rule(&mut config)["message"] = json!(message);

        let error = load_str(&config.to_string()).unwrap_err();

        assert!(
            error.contains("message must have 1..=512 Unicode scalar values"),
            "{name}: {error}"
        );
    }
}

#[test]
fn v4_rule_id_length_counts_unicode_scalars() {
    let mut config = policy();
    rule(&mut config)["id"] = json!("規".repeat(128));

    load_str(&config.to_string()).expect("128 Unicode scalars must be accepted");

    rule(&mut config)["id"] = json!("規".repeat(129));
    let error = load_str(&config.to_string()).unwrap_err();

    assert!(
        error.contains("rule id must have 1..=128 Unicode scalar values"),
        "{error}"
    );
}
