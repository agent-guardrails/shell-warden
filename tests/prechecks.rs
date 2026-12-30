//! Real one-shot checker contracts for trusted restriction-only subprocesses.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::{Value, json};
use shell_warden::checker::verdict::VerdictEnvelope;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const JSON_LIKE: &str = r#"{"decision":"deny"}"#;
const MESSAGE: &str = "Check did not pass. Use a bounded target.";
const INVOCATION: &str = "message:call";

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from(std::env::var_os("TMPDIR").expect("TMPDIR must be set"));
        assert!(
            root.is_absolute(),
            "TMPDIR is not an absolute path: {root:?}"
        );
        loop {
            let path = root.join(format!(
                "sw-prechecks-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path.canonicalize().unwrap()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("could not create {path:?}: {e}"),
            }
        }
    }

    fn policy(&self, name: &str, rules: Vec<Value>) -> PathBuf {
        self.write_policy(name, vec![profile("tool", "tool", rules)])
    }

    fn write_policy(&self, name: &str, profiles: Vec<Value>) -> PathBuf {
        let path = self.0.join(name);
        let policy = json!({
            "version": 4,
            "defaults": {"action": "ask", "redirectPolicy": "none"},
            "redirectPolicies": {"none": {"redirects": {"none": true}, "paths": {"none": true}}},
            "profiles": profiles
        });
        std::fs::write(&path, policy.to_string()).unwrap();
        path
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for file in std::fs::read_dir(&self.0).unwrap() {
            std::fs::remove_file(file.unwrap().path()).unwrap();
        }
        std::fs::remove_dir(&self.0).unwrap();
    }
}

fn profile(id: &str, executable: &str, rules: Vec<Value>) -> Value {
    json!({"id": id, "executables": [executable], "options": {}, "rules": rules})
}

fn allow(id: &str, args: &[&str]) -> Value {
    json!({"id": id, "action": "allow", "match": {
        "classification": "complete", "arguments": {"exact": args},
        "options": {"none": true}, "environment": {"none": true},
        "paths": {"none": true}, "facts": {"none": true}, "nestedParts": {"none": true}
    }})
}

fn letter(raw: &str) -> Value {
    json!({
        "version": 1,
        "invocation": {"id": INVOCATION, "sessionID": "session", "projectDir": "/repo", "agent": "builder"},
        "action": "shell",
        "commands": [{"index": 0, "raw": raw, "cwd": "/caller-cwd"}]
    })
}

fn check(id: &str, command: &[&str], timeout_ms: u32) -> Value {
    let mut rule = allow(id, &[]);
    rule["check"] = json!({"command": command, "timeoutMs": timeout_ms});
    rule["message"] = json!(MESSAGE);
    rule
}

fn marker(path: &Path) -> Value {
    check(
        "marker",
        &[
            "/bin/sh",
            "-c",
            r#"printf started > "$1"; exit 9"#,
            "check",
            path.to_str().unwrap(),
        ],
        500,
    )
}

fn reply(id: &str, response: &str) -> Value {
    check(
        id,
        &[
            "/bin/sh",
            "-c",
            "/bin/cat >/dev/null; printf '%s' \"$1\"",
            "check",
            response,
        ],
        350,
    )
}

fn cli(paths: &[&Path]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shell-warden"));
    cmd.env("SW_TEST_INHERITED", "not for scripts");
    for path in paths {
        cmd.arg("--config").arg(path);
    }
    cmd
}

fn start(mut cmd: Command, input: &[u8]) -> Child {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(input) {
        // Invalid config is checked before stdin and may close the pipe early.
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{e}");
    }
    child
}

fn invoke(paths: &[&Path], input: &Value) -> Output {
    start(cli(paths), input.to_string().as_bytes())
        .wait_with_output()
        .unwrap()
}

fn assert_denial(output: &Output, rule_id: &str, message: &str) {
    let result = assert_verdict(output, "deny");
    let command = &result["commands"][0];
    assert_eq!(command["verdict"], "deny");
    assert_eq!(command["ruleId"], rule_id);
    assert_eq!(command["facts"]["matched"], json!([rule_id]));
    assert_eq!(command["facts"]["qualified"], json!([]));
    assert_eq!(command["facts"]["rejected"], json!([]));
    assert_eq!(
        command["facts"]["votes"],
        json!([format!("deny:{rule_id}")])
    );
    assert_eq!(result["message"], message);
}

fn assert_verdict(output: &Output, expected: &str) -> Value {
    assert_verdict_for(output, INVOCATION, 1, expected)
}

fn assert_verdict_for(
    output: &Output,
    invocation: &str,
    command_count: usize,
    expected: &str,
) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let envelope: VerdictEnvelope = serde_json::from_slice(&output.stdout).unwrap();
    let verdict: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verdict["protocol"], "shell-warden.verdict.v3");
    envelope
        .validate_against(invocation, command_count)
        .unwrap_or_else(|e| panic!("{e}: {verdict}"));
    let result = &verdict["result"];
    assert_eq!(result["verdict"], expected, "{verdict}");
    result.clone()
}

#[test]
fn configured_failure_action_preserves_rule_identity_and_diagnostics() {
    for action in ["ask", "deny"] {
        let files = Files::new();
        let mut rule = check(
            "scope",
            &["/bin/sh", "-c", "printf 'Bound the search'; exit 7"],
            500,
        );
        rule["check"]["onFailure"] = json!(action);
        let config = files.policy("config", vec![rule]);

        let result = assert_verdict(&invoke(&[&config], &letter("tool")), action);

        let command = &result["commands"][0];
        assert_eq!(command["ruleId"], "scope", "{action}");
        assert_eq!(command["facts"]["matched"], json!(["scope"]));
        assert_eq!(command["facts"]["qualified"], json!([]));
        assert_eq!(command["facts"]["rejected"], json!([]));
        assert_eq!(
            command["facts"]["votes"],
            json!([format!("{action}:scope")])
        );
        assert_eq!(
            result["message"],
            "Rule scope check failed (exit 7):\nBound the search"
        );
    }
}

#[test]
fn ask_failure_action_uses_configured_message_for_execution_faults() {
    for (name, argv, cause) in [
        (
            "spawn",
            vec!["/nonexistent-shell-warden-check"],
            "spawn failed",
        ),
        (
            "timeout",
            vec![
                "/bin/sh",
                "-c",
                "printf 'Partial output'; exec /bin/sleep 5",
            ],
            "timed out",
        ),
        (
            "signal",
            vec!["/bin/sh", "-c", "printf 'Partial output'; kill -KILL $$"],
            "terminated by signal",
        ),
    ] {
        let files = Files::new();
        let mut rule = check(name, &argv, 100);
        rule["check"]["onFailure"] = json!("ask");
        let config = files.policy("config", vec![rule]);

        let result = assert_verdict(&invoke(&[&config], &letter("tool")), "ask");

        assert_eq!(result["commands"][0]["ruleId"], name);
        assert_eq!(
            result["commands"][0]["facts"]["votes"],
            json!([format!("ask:{name}")])
        );
        assert_eq!(
            result["message"],
            format!("Rule {name} check failed ({cause}):\n{MESSAGE}")
        );
    }
}

#[test]
fn ask_failure_without_useful_message_uses_confirmation_fallback() {
    for message in [None, Some("\u{1b}[31m\u{1b}[0m")] {
        let files = Files::new();
        let mut rule = check("scope", &["/bin/sh", "-c", "exit 1"], 500);
        rule.as_object_mut().unwrap().remove("message");
        if let Some(message) = message {
            rule["message"] = json!(message);
        }
        rule["check"]["onFailure"] = json!("ask");
        let config = files.policy("config", vec![rule]);

        let result = assert_verdict(&invoke(&[&config], &letter("tool")), "ask");

        assert_eq!(
            result["message"],
            "Rule scope check failed (exit 1):\nconfirmation required by shell-warden policy"
        );
    }
}

#[test]
fn ask_failure_action_does_not_change_successful_allow_coverage() {
    for (raw, expected, votes, qualified) in [
        ("tool", "allow", json!(["allow:scope"]), json!(["scope"])),
        ("tool extra", "ask", json!([]), json!([])),
    ] {
        let files = Files::new();
        let mut rule = check("scope", &["/bin/sh", "-c", "exit 0"], 500);
        rule["check"]["onFailure"] = json!("ask");
        let config = files.policy("config", vec![rule]);

        let result = assert_verdict(&invoke(&[&config], &letter(raw)), expected);

        assert_eq!(result["commands"][0]["facts"]["votes"], votes, "{raw}");
        assert_eq!(
            result["commands"][0]["facts"]["qualified"], qualified,
            "{raw}"
        );
    }
}

#[test]
fn ask_failure_participates_in_ordinary_vote_precedence_only_when_covered() {
    for (raw, peer, expected, winner, votes) in [
        (
            "tool",
            allow("peer", &[]),
            "ask",
            "scope",
            json!(["ask:scope", "allow:peer"]),
        ),
        (
            "tool",
            json!({"id":"peer", "action":"deny", "match":{}}),
            "deny",
            "peer",
            json!(["ask:scope", "deny:peer"]),
        ),
        (
            "tool extra",
            allow("peer", &["extra"]),
            "allow",
            "peer",
            json!(["allow:peer"]),
        ),
    ] {
        let files = Files::new();
        let mut rule = check("scope", &["/bin/sh", "-c", "exit 1"], 500);
        rule["check"]["onFailure"] = json!("ask");
        let config = files.policy("config", vec![rule, peer]);

        let result = assert_verdict(&invoke(&[&config], &letter(raw)), expected);

        assert_eq!(result["commands"][0]["ruleId"], winner, "{raw}: {expected}");
        assert_eq!(
            result["commands"][0]["facts"]["votes"], votes,
            "{raw}: {expected}"
        );
    }
}

#[test]
fn invalid_failure_actions_are_rejected_before_script_side_effects() {
    for (name, value, error) in [
        ("allow", json!("allow"), "unknown variant `allow`"),
        ("unknown", json!("ignore"), "unknown variant `ignore`"),
        ("null", Value::Null, "null is not allowed"),
        ("number", json!(1), "expected string or map"),
        ("object", json!({}), "expected map with a single key"),
        ("array", json!([]), "array is not allowed"),
    ] {
        let files = Files::new();
        let sentinel = files.0.join("not-started");
        let mut rule = marker(&sentinel);
        rule["check"]["onFailure"] = value;
        let config = files.policy(name, vec![rule]);

        let output = invoke(&[&config], &letter("tool"));

        assert!(!output.status.success(), "{name}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(error),
            "{name}: {output:?}"
        );
        assert!(!sentinel.exists(), "{name}: invalid config ran a script");
    }
}

#[test]
fn zero_exit_ignores_json_looking_stdout() {
    let files = Files::new();
    let config = files.policy("config", vec![reply("status-only", JSON_LIKE)]);

    let output = invoke(&[&config], &letter("tool"));

    let result = assert_verdict(&output, "allow");
    assert!(result.get("message").is_none());
    let command = &result["commands"][0];
    assert_eq!(command["ruleId"], "status-only");
    assert_eq!(command["facts"]["qualified"], json!(["status-only"]));
    assert_eq!(command["facts"]["votes"], json!(["allow:status-only"]));
}

#[test]
fn nonzero_exit_publishes_stdout_instead_of_the_configured_fallback() {
    let files = Files::new();
    let mut entry = check(
        "explain",
        &[
            "/bin/sh",
            "-c",
            "printf '  Search a narrower target.  \\n'; printf 'secret diagnostic' >&2; exit 7",
        ],
        500,
    );
    entry["message"] = json!("f".repeat(512));
    let config = files.policy("config", vec![entry]);

    let output = invoke(&[&config], &letter("tool"));

    assert_denial(
        &output,
        "explain",
        "Rule explain check failed (exit 7):\nSearch a narrower target.",
    );
}

#[test]
fn successful_check_leaves_ordinary_verdict_and_failed_coverage_unchanged() {
    let files = Files::new();
    let restriction = json!({"id": "danger", "action": "deny", "message": "Dangerous.",
        "match": {"arguments": {"exact": ["danger"]}}});
    let checked_rule = reply("safe", "ignored text");
    let mut unchecked_rule = checked_rule.clone();
    unchecked_rule
        .as_object_mut()
        .unwrap()
        .remove("check")
        .unwrap();
    let baseline = files.policy("baseline", vec![unchecked_rule, restriction.clone()]);
    let checked = files.policy("checked", vec![checked_rule, restriction]);
    for (raw, expected) in [
        ("tool", "allow"),
        ("unknown", "ask"),
        ("tool danger", "deny"),
        ("tool uncovered", "ask"),
        ("tool $(unknown)", "ask"),
    ] {
        let input = letter(raw);

        let ordinary = invoke(&[&baseline], &input);
        let with_check = invoke(&[&checked], &input);

        assert_verdict(&ordinary, expected);
        assert_verdict(&with_check, expected);
        assert_eq!(with_check.stdout, ordinary.stdout, "{raw}");
    }
}

#[test]
fn successful_check_cannot_remove_an_uncertain_restriction() {
    let files = Files::new();
    let mut permit = reply("safe", "ignored");
    permit["expansions"] = json!({"arguments": ["HOME"]});
    permit["match"]
        .as_object_mut()
        .unwrap()
        .remove("classification");
    permit["match"]["arguments"] = json!({"prefix": [], "remainder": {"each": {"any": true}}});
    let coordinate = json!({"argument": {"index": 0, "remainder": true}});
    permit["match"]["paths"] = json!({"all": [{"coordinate": coordinate, "any": true}]});
    let restriction = json!({"id": "restriction", "action": "deny", "match": {
        "paths": {"any": [{"coordinate": coordinate, "within": "/secret"}]}
    }});
    let mut tool = profile("tool", "tool", vec![permit, restriction]);
    tool["pathSources"] = json!([coordinate]);
    let config = files.write_policy("config", vec![tool]);

    let result = assert_verdict(&invoke(&[&config], &letter(r#"tool -- "$HOME""#)), "ask");

    let command = &result["commands"][0];
    assert!(command.get("ruleId").is_none());
    assert_eq!(command["facts"]["votes"], json!(["allow:safe"]));
    assert_eq!(
        command["facts"]["uncertain"],
        json!([{
            "ruleId": "restriction", "predicates": ["/parts/0/match/paths/any/0"]
        }])
    );
}

#[test]
fn check_receives_exact_command_context_and_literal_argv_without_checker_context_inheritance() {
    let files = Files::new();
    let request = files.0.join("request");
    let observations = files.0.join("observations");
    let literal = "spaces; ${HOME} {env:HOME} *";
    let config = files.policy(
        "config",
        vec![check(
            "inspect",
            &[
                "/bin/sh",
                "-c",
                r#"
          /bin/cat > "$1" || exit 1
          printf '%s|%s|%s|%s' "$(/bin/pwd)" "${SW_TEST_INHERITED-unset}" "$3" "$4" >> "$2"
          printf '%s' "$5"
        "#,
                "inspect",
                request.to_str().unwrap(),
                observations.to_str().unwrap(),
                literal,
                "",
                "ignored text",
            ],
            500,
        )],
    );
    let raw = "  sh -c 'tool; tool' | unknown \"a;\\\"b\" \n";
    let cwd = "/caller path\\\"/\nline";
    let mut input = letter(raw);
    input["commands"][0]["cwd"] = json!(cwd);

    let checked = invoke(&[&config], &input);

    assert_verdict(&checked, "ask");
    let data: Value = serde_json::from_slice(&std::fs::read(request).unwrap()).unwrap();
    assert_eq!(data, json!({"cwd": cwd, "command": raw}));
    assert_eq!(
        std::fs::read_to_string(observations).unwrap(),
        format!("/|unset|{literal}|")
    );
}

#[test]
fn letter_command_byte_limits_deliver_exact_fields_and_reject_overflow_before_checks() {
    // The other field stays short, so these exercise the per-field limits,
    // not the 64 KiB limit on the serialized letter.
    for (field, limit, exact) in [
        ("cwd", 4096, format!("/{}aaa", "🚀".repeat(1023))),
        ("raw", 8192, format!("tool '{}a'", "🚀".repeat(2046))),
    ] {
        let files = Files::new();
        let requests = files.0.join("requests");
        let config = files.policy(
            "config",
            vec![with_any_arguments(check(
                "read-context",
                &[
                    "/bin/sh",
                    "-c",
                    r#"{ /bin/cat && printf '\n'; } >> "$1""#,
                    "check",
                    requests.to_str().unwrap(),
                ],
                750,
            ))],
        );
        // A valid first command would start the script if validation were
        // interleaved with evaluation instead of checking the whole letter.
        let mut input = letter("tool");
        input["commands"]
            .as_array_mut()
            .unwrap()
            .push(json!({"index": 1, "raw": "tool", "cwd": "/"}));
        assert_eq!(exact.len(), limit, "{field}");
        input["commands"][1][field] = json!(exact);

        let output = invoke(&[&config], &input);

        assert_verdict_for(&output, INVOCATION, 2, "allow");
        let delivered: Vec<Value> = std::fs::read_to_string(&requests)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            delivered,
            [
                json!({"cwd": "/caller-cwd", "command": "tool"}),
                json!({"cwd": input["commands"][1]["cwd"], "command": input["commands"][1]["raw"]}),
            ],
            "{field} at {limit} bytes"
        );
        std::fs::remove_file(&requests).unwrap();
        input["commands"][1][field] = json!(format!("{exact}x"));

        let output = invoke(&[&config], &input);

        assert_eq!(output.status.code(), Some(1), "{field}: {output:?}");
        assert!(output.stdout.is_empty(), "{field}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains(&format!("letter commands[1].{field} must be 1..{limit}")),
            "{field}: {diagnostic}"
        );
        assert!(!requests.exists(), "{field} overflow started a check");
    }
}

#[test]
fn selected_checks_run_in_canonical_order_once_per_command_across_parts_and_invocations() {
    let files = Files::new();
    let log = files.0.join("sequence");
    let traced = |id, marker, code| {
        check(
            id,
            &[
                "/bin/sh",
                "-c",
                r#"/bin/cat >/dev/null; printf '%s\n' "$2" >> "$1"; printf 'Narrow the search.'; exit "$3""#,
                "trace",
                log.to_str().unwrap(),
                marker,
                code,
            ],
            350,
        )
    };
    let alpha = profile("alpha", "peer", vec![traced("shared", "alpha:shared", "0")]);
    let mut classification_excluded = traced("y-parameter", "omega:parameter-only", "7");
    classification_excluded["match"]["classification"] = json!("parameter");
    let mut not_covered = traced("z-last", "omega:uncovered", "8");
    not_covered["match"]["arguments"]["exact"] = json!(["different"]);
    let mut omega = profile(
        "omega",
        "tool",
        vec![
            not_covered,
            traced("shared", "omega:shared", "9"),
            classification_excluded,
        ],
    );
    let unused = profile(
        "unused",
        "unused",
        vec![traced("unused", "should not run", "1")],
    );
    let first = files.write_policy("first", vec![omega.clone(), unused.clone()]);
    let second = files.write_policy("second", vec![alpha.clone()]);
    omega["rules"].as_array_mut().unwrap().reverse();
    let permuted = files.write_policy("permuted", vec![alpha, unused, omega]);
    let mut input = letter("tool; peer; tool");
    input["commands"].as_array_mut().unwrap().extend([
        json!({"index": 1, "raw": "# tool peer unused", "cwd": "/repo"}),
        json!({"index": 2, "raw": "peer", "cwd": "/other"}),
    ]);

    for paths in [
        vec![first.as_path(), second.as_path()],
        vec![second.as_path(), first.as_path()],
        vec![permuted.as_path()],
    ] {
        std::fs::write(&log, "").unwrap();

        let output = invoke(&paths, &input);

        let result = assert_verdict_for(&output, INVOCATION, 3, "deny");
        let commands = result["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0]["ruleId"], "shared");
        assert_eq!(commands[0]["facts"]["matched"], json!(["shared", "z-last"]));
        // The wire aggregates bare IDs; alpha's actual allow qualifies
        // "shared" even though omega's same-named rule emitted deny.
        assert_eq!(commands[0]["facts"]["qualified"], json!(["shared"]));
        assert_eq!(
            commands[0]["facts"]["votes"],
            json!(["deny:shared", "allow:shared", "deny:shared"])
        );
        assert_eq!(
            commands[0]["facts"]["rejected"],
            json!([{
                "ruleId": "z-last", "reasons": ["allow-coverage-missing"]
            }])
        );
        assert_eq!(commands[1]["verdict"], "ask");
        assert_eq!(commands[2]["verdict"], "allow");
        assert_eq!(
            result["message"],
            "Rule shared check failed (exit 9):\nNarrow the search."
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "alpha:shared\nomega:shared\nomega:parameter-only\nomega:uncovered\nalpha:shared\n"
        );
    }
}

#[test]
fn same_rule_uses_each_command_context_and_the_later_denial_supplies_the_letter_message() {
    let files = Files::new();
    let config = files.policy("config", vec![check("scope", &[
        "/bin/sh", "-c",
        r#"case "$(/bin/cat)" in *'"/blocked"'*) printf 'Use a different directory.'; exit 6;; esac"#,
    ], 500)]);
    let mut input = letter("tool");
    input["commands"]
        .as_array_mut()
        .unwrap()
        .push(json!({"index": 1, "raw": "tool", "cwd": "/blocked"}));

    let output = invoke(&[&config], &input);

    let result = assert_verdict_for(&output, INVOCATION, 2, "deny");
    let commands = result["commands"].as_array().unwrap();
    assert_eq!(commands[0]["verdict"], "allow");
    assert_eq!(commands[0]["ruleId"], "scope");
    assert_eq!(commands[1]["verdict"], "deny");
    assert_eq!(commands[1]["ruleId"], "scope");
    assert_eq!(
        result["message"],
        "Rule scope check failed (exit 6):\nUse a different directory."
    );
}

#[test]
fn uncovered_failed_check_does_not_veto_a_covered_peer_allow() {
    let files = Files::new();
    let mut checked = check("checked", &["/bin/sh", "-c", "exit 4"], 500);
    checked["match"]["arguments"]["exact"] = json!(["in-scope"]);
    let config = files.policy("config", vec![checked, allow("peer", &["out-of-scope"])]);

    let result = assert_verdict(&invoke(&[&config], &letter("tool out-of-scope")), "allow");

    let command = &result["commands"][0];
    assert_eq!(command["ruleId"], "peer");
    assert_eq!(command["facts"]["matched"], json!(["checked", "peer"]));
    assert_eq!(command["facts"]["qualified"], json!(["peer"]));
    assert_eq!(command["facts"]["votes"], json!(["allow:peer"]));
    assert_eq!(
        command["facts"]["rejected"],
        json!([{
            "ruleId": "checked", "reasons": ["allow-coverage-missing"]
        }])
    );
}

#[test]
fn covered_check_denial_wins_over_allow_and_uses_ordinary_deny_message_order() {
    let files = Files::new();
    let mut rules = vec![
        allow("allow", &[]),
        check(
            "z-checked",
            &["/bin/sh", "-c", "printf 'Z text'; exit 3"],
            500,
        ),
        check(
            "a-checked",
            &["/bin/sh", "-c", "printf 'A text'; exit 2"],
            500,
        ),
    ];
    for name in ["forward", "reverse"] {
        let config = files.policy(name, rules.clone());

        let result = assert_verdict(&invoke(&[&config], &letter("tool")), "deny");

        assert_eq!(result["commands"][0]["ruleId"], "a-checked");
        assert_eq!(
            result["message"],
            "Rule a-checked check failed (exit 2):\nA text"
        );
        assert_eq!(
            result["commands"][0]["facts"]["qualified"],
            json!(["allow"])
        );
        rules.reverse();
    }
}

#[test]
fn evidence_overflow_skips_even_checks_for_selected_executables() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let config = files.policy("config", vec![marker(&sentinel)]);
    let mut policy: Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    policy["limits"] = json!({"evidenceItems": 1});
    std::fs::write(&config, policy.to_string()).unwrap();

    let output = invoke(&[&config], &letter("tool; tool"));

    let result = assert_verdict(&output, "ask");
    assert_eq!(result["commands"][0]["classification"], "invalid");
    assert_eq!(result["commands"][0]["facts"]["votes"], json!([]));
    assert!(!sentinel.exists(), "overflow started a check");
}

#[test]
fn positional_objects_are_rejected_before_any_check_can_run() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let path = files.policy("config", vec![marker(&sentinel)]);
    let mut valid: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    valid["profiles"][0]["options"]["allowed"] =
        json!({"aliases": ["--example"], "arity": 1, "inline": true});
    std::fs::write(&path, valid.to_string()).unwrap();

    let output = invoke(&[&path], &letter("tool"));
    assert_verdict(&output, "deny");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "started");
    std::fs::remove_file(&sentinel).unwrap();

    for (pointer, invalid_value) in [
        ("/defaults", json!(["ask", "Fallback.", "none"])),
        ("/profiles/0/rules/0/match/arguments", json!([["danger"]])),
        ("/profiles/0/rules/0/check", json!([["/bin/sh"], 500])),
        (
            "/profiles/0/options/allowed",
            json!([["--example"], 1, true]),
        ),
    ] {
        let mut malformed = valid.clone();
        *malformed.pointer_mut(pointer).unwrap() = invalid_value;
        std::fs::write(&path, malformed.to_string()).unwrap();

        let output = invoke(&[&path], &letter("tool"));

        assert_eq!(output.status.code(), Some(2), "{pointer}: {output:?}");
        assert!(output.stdout.is_empty(), "{pointer}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains("array is not allowed at") && diagnostic.contains(pointer),
            "{pointer}: {diagnostic}"
        );
        assert!(!sentinel.exists(), "{pointer}: invalid config ran a script");
    }
}

#[test]
fn omitted_profile_options_are_rejected_before_any_check_can_run() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let path = files.policy("config", vec![marker(&sentinel)]);
    let mut malformed: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    malformed["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("options")
        .unwrap();
    std::fs::write(&path, malformed.to_string()).unwrap();

    let output = invoke(&[&path], &letter("tool"));

    assert_eq!(
        output.status.code(),
        Some(2),
        "{output:?}; script ran: {}",
        sentinel.exists()
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.contains("config invalid") && diagnostic.contains("missing field `options`"),
        "{diagnostic}"
    );
    assert!(!sentinel.exists(), "missing required options ran a script");
}

#[test]
fn profile_id_with_whitespace_is_rejected_before_any_check_can_run() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let path = files.policy("config", vec![marker(&sentinel)]);
    let mut malformed: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for id in ["with space", "with\u{2003}space", "with\u{feff}space"] {
        malformed["profiles"][0]["id"] = json!(id);
        std::fs::write(&path, malformed.to_string()).unwrap();

        let output = invoke(&[&path], &letter("tool"));

        assert_eq!(
            output.status.code(),
            Some(2),
            "{id:?}: {output:?}; script ran: {}",
            sentinel.exists()
        );
        assert!(output.stdout.is_empty(), "{id:?}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains("config invalid")
                && diagnostic.contains("profile id")
                && diagnostic.contains("whitespace"),
            "{id:?}: {diagnostic}"
        );
        assert!(
            !sentinel.exists(),
            "{id:?}: invalid profile ID ran a script"
        );
    }
}

#[test]
fn profile_ids_accept_nonwhitespace_unicode_including_nel() {
    let files = Files::new();
    let path = files.policy("config", vec![]);
    let mut valid: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    // U+0085 (NEL) is Unicode whitespace for Rust, but not ECMAScript \s.
    for id in ["検索", "left\u{0085}right"] {
        valid["profiles"][0]["id"] = json!(id);
        std::fs::write(&path, valid.to_string()).unwrap();

        let output = cli(&[&path]).arg("--validate-config").output().unwrap();

        assert!(output.status.success(), "{id:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{id:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{id:?}: {output:?}");
    }
}

#[test]
fn rule_id_with_whitespace_is_rejected_before_any_check_can_run() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let config = files.policy("config", vec![marker(&sentinel)]);
    let mut policy: Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();

    for id in [
        "with space",
        "with\u{0085}space",
        "with\u{2003}space",
        "with\u{feff}space",
    ] {
        policy["profiles"][0]["rules"][0]["id"] = json!(id);
        std::fs::write(&config, policy.to_string()).unwrap();

        let output = invoke(&[&config], &letter("tool"));

        assert_eq!(output.status.code(), Some(2), "{id:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{id:?}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            diagnostic.contains("rule id") && diagnostic.contains("must not contain whitespace"),
            "{id:?}: {diagnostic}"
        );
        assert!(!sentinel.exists(), "{id:?}: invalid rule ID ran a script");
    }
}

#[test]
fn checks_do_not_spawn_for_control_calls_or_invalid_inputs() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let first = files.policy("first", vec![marker(&sentinel)]);
    let duplicate = files.write_policy("duplicate", vec![profile("tool", "other", vec![])]);
    let invalid = files.write_policy(
        "invalid",
        vec![profile(
            "other",
            "other",
            vec![check("invalid", &["check"], 350)],
        )],
    );
    let valid_letter = letter("tool").to_string();

    for (control, expected) in [
        ("--help", "Usage:"),
        ("--version", "shell-warden "),
        ("--validate-config", ""),
    ] {
        let output = cli(&[&first]).arg(control).output().unwrap();
        assert!(output.status.success(), "{control}: {output:?}");
        assert!(
            output.stdout.starts_with(expected.as_bytes()),
            "{control}: {output:?}"
        );
        if control == "--validate-config" {
            assert!(output.stdout.is_empty(), "{output:?}");
        }
        assert!(!sentinel.exists(), "{control} started the check");
    }
    for (later, expected) in [
        (&duplicate, "conflicting profile id"),
        (&invalid, "command[0] must be absolute"),
    ] {
        let output = start(cli(&[&first, later]), valid_letter.as_bytes())
            .wait_with_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{later:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{output:?}"
        );
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!sentinel.exists(), "{later:?} allowed valid prefix to run");
    }
    for (input, expected) in [
        ("{}".to_string(), "letter schema violation"),
        (valid_letter.replace("\"id\":\"message:call\"", "\"id\":\"duplicate\",\"id\":\"message:call\""), "duplicate field"),
        (valid_letter.replace("\"projectDir\":\"/repo\"", "\"projectDir\":null"), "projectDir must be a string"),
        (valid_letter.replace("\"projectDir\":\"/repo\"", "\"projectDir\":\"\""), "projectDir must be 1..4096"),
        (r#"{"version":1,"invocation":{"id":"m:c","sessionID":"s"},"action":"shell","commands":[[0,"tool","/repo"]]}"#.to_string(), "must use objects"),
        (
            valid_letter.replace("\"index\":0", "\"index\":1"),
            "must equal position",
        ),
        (" ".repeat(65_537), "letter exceeds"),
    ] {
        let output = start(cli(&[&first]), input.as_bytes())
            .wait_with_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{output:?}"
        );
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!sentinel.exists(), "invalid letter started the check");
    }
}

#[test]
fn missing_or_non_native_executables_do_not_fall_back_to_a_shell() {
    let files = Files::new();
    let script = files.0.join("not-executable-format");
    std::fs::write(&script, "exit 0").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    for executable in [files.0.join("no-such-executable"), script] {
        let config = files.policy(
            "config",
            vec![check("launch", &[executable.to_str().unwrap()], 350)],
        );

        let output = invoke(&[&config], &letter("tool"));

        assert_denial(
            &output,
            "launch",
            &format!("Rule launch check failed (spawn failed):\n{MESSAGE}"),
        );
    }
}

#[test]
fn checker_owns_direct_child_reaping_even_if_its_launcher_ignored_sigchld() {
    let files = Files::new();
    let config = files.policy("config", vec![reply("passing", "ignored text")]);
    let mut command = cli(&[&config]);
    // SAFETY: only the checker child changes its disposition before exec.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGCHLD, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let output = start(command, letter("tool").to_string().as_bytes())
        .wait_with_output()
        .unwrap();

    assert_verdict(&output, "allow");
}

fn large_request_letter() -> Value {
    // JSON escapes each payload scalar in six bytes. Use both fields to send
    // about 64 KiB on the check pipe with a single selected command.
    let raw = format!("tool '{}'", "\u{0001}".repeat(8185));
    let cwd = format!("/caller/{}", "\u{0001}".repeat(2700));
    let mut input = letter(&raw);
    input["commands"][0]["cwd"] = json!(cwd);
    assert!((65_000..=65_536).contains(&input.to_string().len()));
    input
}

fn with_any_arguments(mut rule: Value) -> Value {
    rule["match"]["arguments"] = json!({"prefix": [], "remainder": {"each": {"any": true}}});
    rule
}

#[test]
fn empty_and_unusable_nonzero_stdout_use_fallback() {
    let files = Files::new();
    for (name, script) in [
        ("empty", "exit 4"),
        ("blank", r#"printf '  \t\n'; exit 4"#),
        ("invalid-utf8", r#"printf 'visible junk\377'; exit 4"#),
        (
            "incomplete-untruncated",
            r#"printf 'visible junk\303'; exit 4"#,
        ),
        (
            "terminal-only",
            r#"printf '\033[31m\033]0;title\007\033[0m\007'; exit 4"#,
        ),
    ] {
        let config = files.policy("config", vec![check(name, &["/bin/sh", "-c", script], 500)]);

        let output = invoke(&[&config], &letter("tool"));

        assert_denial(
            &output,
            name,
            &format!("Rule {name} check failed (exit 4):\n{MESSAGE}"),
        );
    }
}

#[test]
fn omitted_rule_message_uses_the_ordinary_deny_fallback() {
    let files = Files::new();
    let mut rule = check("scope", &["/bin/sh", "-c", "exit 4"], 500);
    rule.as_object_mut().unwrap().remove("message");
    let config = files.policy("config", vec![rule]);

    let output = invoke(&[&config], &letter("tool"));

    assert_denial(
        &output,
        "scope",
        "Rule scope check failed (exit 4):\ndenied by shell-warden policy",
    );
}

#[test]
fn visible_nonzero_text_is_sanitized_without_running_terminal_sequences() {
    let files = Files::new();
    let config = files.policy(
        "config",
        vec![check(
            "sanitize",
            &[
                "/bin/sh",
                "-c",
                r#"printf ' \033[31mNarrow\033[0m\tit\r\nagain\007 \033]0;title\033\\'; exit 5"#,
            ],
            500,
        )],
    );

    let output = invoke(&[&config], &letter("tool"));

    assert_denial(
        &output,
        "sanitize",
        "Rule sanitize check failed (exit 5):\nNarrow it\nagain",
    );
}

fn from_file(id: &str, path: &Path, code: &str) -> Value {
    check(
        id,
        &[
            "/bin/sh",
            "-c",
            r#"/bin/cat >/dev/null; /bin/cat "$1"; exit "$2""#,
            "check",
            path.to_str().unwrap(),
            code,
        ],
        600,
    )
}

#[test]
fn stdout_capture_marks_overflow_and_only_ignores_a_truncated_utf8_tail() {
    let files = Files::new();
    let stdout = files.0.join("stdout");
    let config = files.policy("config", vec![from_file("capture", &stdout, "8")]);
    let at_cap = format!("{}Use narrower text.", " ".repeat(4078));
    assert_eq!(at_cap.len(), 4096);
    let mut invalid = vec![b' '; 4097];
    invalid[100] = 0xff;
    // Padding is trimmed so none of these cases hits the 512-scalar message cap.
    let non_bmp_at_cap = format!("{}🚀", " ".repeat(4092));
    let non_bmp_tail_cut = format!("🔎{}🚀", " ".repeat(4089));
    assert_eq!(non_bmp_at_cap.len(), 4096);
    assert_eq!(non_bmp_tail_cut.len(), 4097);

    for (name, bytes, expected) in [
        (
            "exactly 4096 bytes",
            at_cap.clone().into_bytes(),
            "Use narrower text.",
        ),
        (
            "one byte beyond the cap",
            format!("{at_cap}x").into_bytes(),
            "Use narrower text.\n… [truncated]",
        ),
        (
            "truncated multibyte tail",
            format!("Narrow.{}é", " ".repeat(4088)).into_bytes(),
            "Narrow.\n… [truncated]",
        ),
        (
            "non-BMP character ends at the byte cap",
            non_bmp_at_cap.as_bytes().to_vec(),
            "🚀",
        ),
        (
            "one byte beyond the cap after a complete non-BMP character",
            format!("{non_bmp_at_cap}x").into_bytes(),
            "🚀\n… [truncated]",
        ),
        (
            "capture cuts a non-BMP character",
            non_bmp_tail_cut.as_bytes().to_vec(),
            "🔎\n… [truncated]",
        ),
        (
            "incomplete non-BMP character at the cap without overflow",
            non_bmp_tail_cut.as_bytes()[..4096].to_vec(),
            MESSAGE,
        ),
        (
            "invalid earlier byte",
            invalid,
            "Check did not pass. Use a bounded target.\n… [truncated]",
        ),
    ] {
        std::fs::write(&stdout, bytes).unwrap();

        let output = invoke(&[&config], &letter("tool"));

        assert!(output.status.success(), "{name}: {output:?}");
        assert_denial(
            &output,
            "capture",
            &format!("Rule capture check failed (exit 8):\n{expected}"),
        );
    }
}

#[test]
fn total_message_budget_counts_unicode_scalars_and_includes_attribution_and_marker() {
    let files = Files::new();
    let stdout = files.0.join("stdout");
    let marker = "\n… [truncated]";

    for (id, scalar) in [("unicode", "界"), ("unicode-🚀", "🚀")] {
        let config = files.policy("config", vec![from_file(id, &stdout, "6")]);
        let prefix = format!("Rule {id} check failed (exit 6):\n");
        let explanation_budget = 512 - prefix.chars().count();
        let at_cap = scalar.repeat(explanation_budget);
        for (case, data, expected) in [
            ("at limit", at_cap.clone(), format!("{prefix}{at_cap}")),
            (
                "one scalar over",
                format!("{at_cap}{scalar}"),
                format!(
                    "{prefix}{}{marker}",
                    scalar.repeat(explanation_budget - marker.chars().count())
                ),
            ),
        ] {
            std::fs::write(&stdout, data).unwrap();

            let output = invoke(&[&config], &letter("tool"));

            assert!(output.status.success(), "{id}, {case}: {output:?}");
            assert_eq!(expected.chars().count(), 512, "{id}, {case}");
            assert_denial(&output, id, &expected);
        }
    }
}

#[test]
fn longest_rule_id_and_fallback_fit_the_ordinary_denial_message() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let id = "\u{0001}".repeat(256);
    let rule_id = "規".repeat(128);
    let mut entry = marker(&sentinel);
    entry["id"] = json!(rule_id);
    let mut input = letter("tool");
    input["invocation"]["id"] = json!(id);
    let prefix = format!("Rule {rule_id} check failed (exit 9):\n");
    let suffix = "\n… [truncated]";

    for scalar in ["界", "🚀"] {
        entry["message"] = json!(scalar.repeat(512));
        let config = files.policy("config", vec![entry.clone()]);

        let output = invoke(&[&config], &input);

        let expected = format!(
            "{prefix}{}{suffix}",
            scalar.repeat(512 - prefix.chars().count() - suffix.chars().count())
        );
        let result = assert_verdict_for(&output, &id, 1, "deny");
        assert_eq!(result["commands"][0]["ruleId"], rule_id);
        assert_eq!(result["message"], expected, "fallback character: {scalar}");
        assert_eq!(expected.chars().count(), 512);
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "started");
        std::fs::remove_file(&sentinel).unwrap();
    }
}

#[test]
fn out_of_bounds_rule_text_is_rejected_before_check_execution() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    for (name, field, value, expected) in [
        (
            "empty-message",
            "message",
            String::new(),
            "message must have 1..=512",
        ),
        (
            "oversize-message",
            "message",
            "界".repeat(513),
            "message must have 1..=512",
        ),
        (
            "oversize-id",
            "id",
            "規".repeat(129),
            "rule id must have 1..=128",
        ),
    ] {
        let mut entry = marker(&sentinel);
        entry[field] = json!(value);
        let config = files.policy(name, vec![entry]);

        let output = invoke(&[&config], &letter("tool"));

        assert_eq!(output.status.code(), Some(2), "{name}: {output:?}");
        assert!(output.stdout.is_empty(), "{name}: {output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains(expected), "{name}: {diagnostic}");
        assert!(!sentinel.exists(), "{name}: invalid rule ran a script");
    }
}

#[test]
fn a_json_looking_allow_cannot_override_a_nonzero_exit() {
    let files = Files::new();
    let text = r#"{"decision":"allow"}"#;
    let config = files.policy(
        "config",
        vec![check(
            "restricted",
            &[
                "/bin/sh",
                "-c",
                r#"printf '%s' "$1"; exit 42"#,
                "check",
                text,
            ],
            500,
        )],
    );

    let output = invoke(&[&config], &letter("tool"));

    assert_denial(
        &output,
        "restricted",
        &format!("Rule restricted check failed (exit 42):\n{text}"),
    );
}

#[test]
fn zero_exit_output_is_not_published_by_a_later_failure() {
    let files = Files::new();
    let state = files.0.join("state");
    let config = files.policy(
        "config",
        vec![
            reply("a-success", "Do not publish this text."),
            check(
                "state",
                &[
                    "/bin/sh",
                    "-c",
                    r#"if [ -f "$1" ]; then exit 6; fi"#,
                    "check",
                    state.to_str().unwrap(),
                ],
                500,
            ),
        ],
    );
    let input = letter("tool");
    assert_verdict(&invoke(&[&config], &input), "allow");

    std::fs::write(state, "").unwrap();
    let output = invoke(&[&config], &input);

    let result = assert_verdict(&output, "deny");
    assert_eq!(result["commands"][0]["ruleId"], "state");
    assert_eq!(
        result["message"],
        format!("Rule state check failed (exit 6):\n{MESSAGE}")
    );
}

#[test]
fn large_request_and_stdout_flood_make_progress_concurrently() {
    let files = Files::new();
    let output = files.0.join("output");
    let request = files.0.join("request");
    std::fs::write(&output, vec![b'x'; 200_000]).unwrap();
    let config = files.policy(
        "config",
        vec![with_any_arguments(check(
            "pressure",
            &[
                "/bin/sh",
                "-c",
                r#"/bin/cat "$1"; /bin/cat "$1" >&2; /bin/cat > "$2""#,
                "check",
                output.to_str().unwrap(),
                request.to_str().unwrap(),
            ],
            900,
        ))],
    );
    let input = large_request_letter();

    let result = invoke(&[&config], &input);

    assert_verdict(&result, "allow");
    let delivered = std::fs::read(request).unwrap();
    assert!((64_000..=66_560).contains(&delivered.len()));
    assert_eq!(
        serde_json::from_slice::<Value>(&delivered).unwrap(),
        json!({"cwd": input["commands"][0]["cwd"], "command": input["commands"][0]["raw"]})
    );
}

#[test]
fn closed_stdin_does_not_replace_the_direct_childs_exit_status() {
    let files = Files::new();
    let input = large_request_letter();
    let passing = files.policy(
        "passing",
        vec![with_any_arguments(check(
            "early",
            &["/bin/sh", "-c", "exec 0<&-; exit 0"],
            500,
        ))],
    );
    let rejected = files.policy(
        "rejected",
        vec![with_any_arguments(check(
            "early",
            &[
                "/bin/sh",
                "-c",
                "exec 0<&-; printf 'Rejected early.'; exit 8",
            ],
            500,
        ))],
    );

    assert_verdict(&invoke(&[&passing], &input), "allow");
    assert_denial(
        &invoke(&[&rejected], &input),
        "early",
        "Rule early check failed (exit 8):\nRejected early.",
    );
}

#[test]
fn individual_timeout_denies_a_check_that_succeeds_within_the_shared_budget() {
    let files = Files::new();
    // Both invocations have a fresh 2000 ms shared budget. A shared-only
    // deadline would incorrectly allow the 600 ms child in both cases.
    let child = ["/bin/sleep", "0.6"];
    let short = files.policy("short", vec![check("deadline", &child, 350)]);
    let long = files.policy("long", vec![check("deadline", &child, 1000)]);
    let input = letter("tool");

    let successful = invoke(&[&long], &input);

    assert_verdict(&successful, "allow");

    let timed_out = invoke(&[&short], &input);

    assert_denial(
        &timed_out,
        "deadline",
        &format!("Rule deadline check failed (timed out):\n{MESSAGE}"),
    );
}

#[test]
fn timeout_discards_stdout_kills_and_reaps_the_direct_child() {
    let files = Files::new();
    let pid_path = files.0.join("direct-pid");
    let config = files.policy(
        "config",
        vec![with_any_arguments(check(
            "timeout",
            &[
                "/bin/sh",
                "-c",
                r#"printf '%s' "$$" > "$1"; printf 'Incomplete explanation'; exec /bin/sleep 5"#,
                "check",
                pid_path.to_str().unwrap(),
            ],
            350,
        ))],
    );

    let before = Instant::now();
    let output = invoke(&[&config], &large_request_letter());

    assert_denial(
        &output,
        "timeout",
        &format!("Rule timeout check failed (timed out):\n{MESSAGE}"),
    );
    assert!(before.elapsed() < Duration::from_secs(3), "unbounded check");
    let pid = std::fs::read_to_string(pid_path)
        .unwrap()
        .parse::<libc::pid_t>()
        .unwrap();
    // Signal 0 only queries existence; the test never signals a remembered PID.
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        -1,
        "direct child {pid} still exists"
    );
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
}

#[test]
fn shared_budget_exhaustion_across_commands_prevents_spawn() {
    for action in ["deny", "ask"] {
        let files = Files::new();
        let sentinel = files.0.join("not-started");
        let mut last = marker(&sentinel);
        last["check"]["onFailure"] = json!(action);
        let mut remaining = check("remaining", &["/bin/sleep", "0.9"], 1000);
        remaining["check"]["onFailure"] = json!(action);
        let slow = |timeout| {
            let mut rule = check("slow", &["/bin/sleep", "5"], timeout);
            rule["match"]["arguments"]["exact"] = json!(["different"]);
            rule
        };
        let config = files.write_policy(
            "config",
            vec![
                profile("long", "long", vec![slow(900)]),
                profile("short", "short", vec![slow(500)]),
                // This check could finish under its own deadline, but has at
                // most 600 ms left in the invocation after the first two checks.
                profile("remaining", "remaining", vec![remaining]),
                profile("last", "last", vec![last]),
            ],
        );
        let mut input = letter("long");
        input["commands"].as_array_mut().unwrap().extend([
            json!({"index": 1, "raw": "short", "cwd": "/repo"}),
            json!({"index": 2, "raw": "remaining", "cwd": "/repo"}),
            json!({"index": 3, "raw": "last", "cwd": "/repo"}),
        ]);

        let output = invoke(&[&config], &input);

        let result = assert_verdict_for(&output, INVOCATION, 4, action);
        let commands = result["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 4);
        for command in &commands[..2] {
            assert_eq!(command["verdict"], "ask");
            assert_eq!(command["facts"]["votes"], json!([]));
        }
        assert_eq!(commands[2]["verdict"], action);
        assert_eq!(commands[2]["ruleId"], "remaining");
        assert_eq!(commands[3]["verdict"], action);
        assert_eq!(commands[3]["ruleId"], "marker");
        assert_eq!(
            commands[3]["facts"]["votes"],
            json!([format!("{action}:marker")])
        );
        assert!(
            !sentinel.exists(),
            "an exhausted invocation spawned the last script"
        );
    }
}

#[test]
fn signal_exit_has_no_fabricated_numeric_exit_and_discards_stdout() {
    let files = Files::new();
    let config = files.policy(
        "config",
        vec![check(
            "signal",
            &[
                "/bin/sh",
                "-c",
                r#"printf 'Partial output'; kill -KILL "$$""#,
            ],
            500,
        )],
    );

    let output = invoke(&[&config], &letter("tool"));

    assert_denial(
        &output,
        "signal",
        &format!("Rule signal check failed (terminated by signal):\n{MESSAGE}"),
    );
}

#[test]
fn descendants_holding_stdout_do_not_delay_the_direct_childs_normal_exit() {
    use std::os::unix::ffi::OsStrExt;

    let files = Files::new();
    let fifo = files.0.join("fifo");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // The test owns the FIFO. Closing the writer after invocation releases the
    // helper without expecting the checker to supervise that helper.
    assert_eq!(
        unsafe { libc::mkfifo(path.as_ptr(), 0o600) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    let config = files.policy(
        "config",
        vec![check(
            "helper",
            &[
                "/bin/sh",
                "-c",
                r#"
          /bin/cat >/dev/null
          exec 3< "$1"
          (IFS= read -r line <&3; printf '%s' "$line") &
          printf 'Direct explanation.'
          exit 3
        "#,
                "check",
                fifo.to_str().unwrap(),
            ],
            500,
        )],
    );

    let output = invoke(&[&config], &letter("tool"));

    drop((writer, reader));
    assert_denial(
        &output,
        "helper",
        "Rule helper check failed (exit 3):\nDirect explanation.",
    );
}
