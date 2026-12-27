//! Real one-shot checker contracts for trusted restriction-only subprocesses.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::{Value, json};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const JSON_LIKE: &str = r#"{"protocol":"shell-warden.precheck.v1","decision":"deny"}"#;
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

    fn policy(&self, name: &str, checks: Vec<Value>) -> PathBuf {
        let profiles = json!([{
            "id": "tool", "executables": ["tool"], "options": {},
            "rules": [
                {"id": "danger", "action": "deny", "message": "Dangerous.",
                 "match": {"arguments": {"exact": ["danger"]}}},
                {"id": "safe", "action": "allow", "match": {
                    "classification": "complete", "arguments": {"exact": []},
                    "options": {"none": true}, "environment": {"none": true},
                    "paths": {"none": true}, "facts": {"none": true},
                    "nestedParts": {"none": true}
                }}
            ], "fallbackHints": [{"id": "hint", "message": "Not approved."}]
        }]);
        self.write_policy(name, profiles, checks)
    }

    fn checks_only_policy(&self, name: &str, checks: Vec<Value>) -> PathBuf {
        self.write_policy(name, json!([]), checks)
    }

    fn write_policy(&self, name: &str, profiles: Value, checks: Vec<Value>) -> PathBuf {
        let path = self.0.join(name);
        let mut policy = json!({
            "version": 4,
            "defaults": {"action": "ask", "redirectPolicy": "none"},
            "redirectPolicies": {"none": {"redirects": {"none": true}, "paths": {"none": true}}},
            "profiles": profiles
        });
        if !checks.is_empty() {
            policy["preChecks"] = json!(checks);
        }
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

fn letter(raw: &str) -> Value {
    json!({
        "version": 1,
        "invocation": {"id": INVOCATION, "sessionID": "session", "projectDir": "/repo", "agent": "builder"},
        "action": "shell",
        "commands": [{"index": 0, "raw": raw, "cwd": "/caller-cwd"}]
    })
}

fn check(id: &str, command: &[&str], timeout_ms: u32) -> Value {
    json!({"id": id, "command": command, "timeoutMs": timeout_ms, "message": MESSAGE})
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

fn assert_failure(output: &Output, invocation: &str, check_id: &str, reason: &str, message: &str) {
    let context = || {
        format!(
            "check={check_id}, expected={reason}, status={}, stdout={}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(512)]),
            String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(512)])
        )
    };
    assert_eq!(output.status.code(), Some(3), "{}", context());
    assert!(output.stdout.is_empty(), "{}", context());
    assert!(output.stderr.len() <= 8192, "{}", context());
    let failure: Value =
        serde_json::from_slice(&output.stderr).unwrap_or_else(|_| panic!("{}", context()));
    assert_eq!(failure["reason"], reason, "{}", context());
    assert_eq!(
        failure,
        json!({
            "protocol": "shell-warden.precheck-failure.v1",
            "invocationId": invocation, "checkId": check_id, "reason": reason, "message": message
        }),
        "{}",
        context()
    );
}

fn assert_verdict(output: &Output, expected: &str) {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let verdict: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verdict["protocol"], "shell-warden.verdict.v3");
    assert_eq!(verdict["result"]["invocationId"], INVOCATION);
    assert_eq!(verdict["result"]["verdict"], expected, "{verdict}");
}

#[test]
fn zero_exit_ignores_json_looking_stdout() {
    let files = Files::new();
    let config = files.policy("config", vec![reply("status-only", JSON_LIKE)]);

    let output = invoke(&[&config], &letter("tool"));

    assert_verdict(&output, "allow");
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

    assert_failure(
        &output,
        INVOCATION,
        "explain",
        "nonzero-exit",
        "Check explain failed (exit 7):\nSearch a narrower target.",
    );
}

#[test]
fn all_pass_preserves_complete_ordinary_verdict_including_uncertainty() {
    let files = Files::new();
    let baseline = files.policy("baseline", vec![]);
    let checked = files.policy("checked", vec![reply("passing", "ignored text")]);
    for (raw, expected) in [
        ("tool", "allow"),
        ("unknown", "ask"),
        ("tool danger", "deny"),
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
fn check_receives_one_whole_letter_and_literal_argv_without_checker_context_inheritance() {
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
          /bin/cat >> "$1" || exit 1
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
    let mut input = letter("unknown && /usr/bin/env unknown | other");
    input["commands"]
        .as_array_mut()
        .unwrap()
        .push(json!({"index": 1, "raw": "unknown 'a\nb'", "cwd": "/another-caller-cwd"}));

    let checked = invoke(&[&config], &input);

    assert_verdict(&checked, "ask");
    let data: Value = serde_json::from_slice(&std::fs::read(request).unwrap()).unwrap();
    assert_eq!(
        data,
        json!({
            "protocol": "shell-warden.precheck.v1", "cwdProvenance": "caller-supplied", "letter": input
        })
    );
    assert_eq!(
        std::fs::read_to_string(observations).unwrap(),
        format!("/|unset|{literal}|")
    );
}

#[test]
fn checks_follow_file_order_and_stop_at_first_restriction() {
    let files = Files::new();
    let log = files.0.join("sequence");
    let traced = |id, code| {
        check(
            id,
            &[
                "/bin/sh",
                "-c",
                r#"/bin/cat >/dev/null; printf '%s\n' "$2" >> "$1"; printf 'Narrow the search.'; exit "$3""#,
                "trace",
                log.to_str().unwrap(),
                id,
                code,
            ],
            350,
        )
    };
    let first = files.policy("first", vec![traced("first", "0"), traced("second", "0")]);
    let second = files.checks_only_policy(
        "second",
        vec![traced("stop", "9"), traced("unreached", "0")],
    );

    let output = invoke(&[&first, &second], &letter("tool"));

    assert_failure(
        &output,
        INVOCATION,
        "stop",
        "nonzero-exit",
        "Check stop failed (exit 9):\nNarrow the search.",
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "first\nsecond\nstop\n"
    );

    std::fs::write(&log, "").unwrap();
    let output = invoke(&[&second, &first], &letter("tool"));

    assert_failure(
        &output,
        INVOCATION,
        "stop",
        "nonzero-exit",
        "Check stop failed (exit 9):\nNarrow the search.",
    );
    assert_eq!(std::fs::read_to_string(log).unwrap(), "stop\n");
}

#[test]
fn positional_objects_are_rejected_before_any_check_can_run() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let path = files.policy(
        "config",
        vec![check(
            "marker",
            &[
                "/bin/sh",
                "-c",
                r#"printf started > "$1"; exit 9"#,
                "check",
                sentinel.to_str().unwrap(),
            ],
            500,
        )],
    );
    let mut valid: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    valid["profiles"][0]["options"]["allowed"] =
        json!({"aliases": ["--example"], "arity": 1, "inline": true});
    std::fs::write(&path, valid.to_string()).unwrap();

    let output = invoke(&[&path], &letter("tool"));
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "started");
    std::fs::remove_file(&sentinel).unwrap();

    for (pointer, invalid_value) in [
        ("/defaults", json!(["ask", "Fallback.", "none"])),
        ("/profiles/0/rules/0/match/arguments", json!([["danger"]])),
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
    let path = files.policy(
        "config",
        vec![check(
            "marker",
            &[
                "/bin/sh",
                "-c",
                r#"printf started > "$1"; exit 9"#,
                "check",
                sentinel.to_str().unwrap(),
            ],
            500,
        )],
    );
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
    let path = files.policy(
        "config",
        vec![check(
            "marker",
            &[
                "/bin/sh",
                "-c",
                r#"printf started > "$1"; exit 9"#,
                "check",
                sentinel.to_str().unwrap(),
            ],
            500,
        )],
    );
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
fn checks_do_not_spawn_for_control_calls_or_invalid_inputs() {
    let files = Files::new();
    let sentinel = files.0.join("spawned");
    let marker = check(
        "marker",
        &[
            "/bin/sh",
            "-c",
            "printf yes > \"$1\"",
            "mark",
            sentinel.to_str().unwrap(),
        ],
        350,
    );
    let first = files.policy("first", vec![marker.clone()]);
    let duplicate = files.checks_only_policy("duplicate", vec![marker]);
    let invalid = files.checks_only_policy("invalid", vec![check("invalid", &["check"], 350)]);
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
        (&duplicate, "conflicting preCheck id"),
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

        assert_failure(
            &output,
            INVOCATION,
            "launch",
            "spawn-failed",
            &format!("Check launch failed (spawn failed):\n{MESSAGE}"),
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

fn maximum_letter() -> Value {
    let mut input = letter("unused");
    let commands = (0..8)
        .map(|index| {
            json!({
                "index": index,
                "raw": if index == 7 { String::new() } else { "x".repeat(8192) },
                "cwd": "/caller-cwd"
            })
        })
        .collect::<Vec<_>>();
    input["commands"] = json!(commands);
    let remaining = 65_536 - input.to_string().len();
    assert!(remaining <= 8192);
    input["commands"][7]["raw"] = json!("x".repeat(remaining));
    input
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

        assert_failure(
            &output,
            INVOCATION,
            name,
            "nonzero-exit",
            &format!("Check {name} failed (exit 4):\n{MESSAGE}"),
        );
    }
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

    assert_failure(
        &output,
        INVOCATION,
        "sanitize",
        "nonzero-exit",
        "Check sanitize failed (exit 5):\nNarrow it\nagain",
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
            "invalid earlier byte",
            invalid,
            "Check did not pass. Use a bounded target.\n… [truncated]",
        ),
    ] {
        std::fs::write(&stdout, bytes).unwrap();

        let output = invoke(&[&config], &letter("tool"));

        assert_eq!(output.status.code(), Some(3), "{name}: {output:?}");
        assert_failure(
            &output,
            INVOCATION,
            "capture",
            "nonzero-exit",
            &format!("Check capture failed (exit 8):\n{expected}"),
        );
    }
}

#[test]
fn total_message_budget_counts_unicode_scalars_and_includes_attribution_and_marker() {
    let files = Files::new();
    let stdout = files.0.join("stdout");
    let config = files.policy("config", vec![from_file("unicode", &stdout, "6")]);
    let prefix = "Check unicode failed (exit 6):\n";
    let at_cap = "界".repeat(512 - prefix.len());
    let marker = "\n… [truncated]";

    for (data, expected) in [
        (at_cap.clone(), format!("{prefix}{at_cap}")),
        (
            format!("{at_cap}界"),
            format!(
                "{prefix}{}{marker}",
                "界".repeat(512 - prefix.len() - marker.chars().count())
            ),
        ),
    ] {
        std::fs::write(&stdout, data).unwrap();

        let output = invoke(&[&config], &letter("tool"));

        assert_eq!(expected.chars().count(), 512);
        assert_failure(&output, INVOCATION, "unicode", "nonzero-exit", &expected);
    }
}

#[test]
fn escaped_invocation_and_long_fallback_fit_the_typed_failure() {
    let files = Files::new();
    let id = "\u{0001}".repeat(256);
    let check_id = "a".repeat(64);
    let mut entry = check(&check_id, &["/bin/sh", "-c", "exit 7"], 500);
    entry["message"] = json!("界".repeat(512));
    let config = files.policy("config", vec![entry]);
    let mut input = letter("tool");
    input["invocation"]["id"] = json!(id);

    let output = invoke(&[&config], &input);

    let prefix = format!("Check {check_id} failed (exit 7):\n");
    let suffix = "\n… [truncated]";
    let expected = format!(
        "{prefix}{}{suffix}",
        "界".repeat(512 - prefix.len() - suffix.chars().count())
    );
    assert_failure(&output, &id, &check_id, "nonzero-exit", &expected);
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

    assert_failure(
        &output,
        INVOCATION,
        "restricted",
        "nonzero-exit",
        &format!("Check restricted failed (exit 42):\n{text}"),
    );
}

#[test]
fn zero_exit_output_is_not_published_by_a_later_failure() {
    let files = Files::new();
    let state = files.0.join("state");
    let config = files.policy(
        "config",
        vec![
            reply("success", "Do not publish this text."),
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

    assert_failure(
        &output,
        INVOCATION,
        "state",
        "nonzero-exit",
        &format!("Check state failed (exit 6):\n{MESSAGE}"),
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
        vec![check(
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
        )],
    );
    let input = maximum_letter();

    let result = invoke(&[&config], &input);

    assert_verdict(&result, "ask");
    let delivered = std::fs::read(request).unwrap();
    assert!((65_537..=66_560).contains(&delivered.len()));
    assert_eq!(
        serde_json::from_slice::<Value>(&delivered).unwrap()["letter"],
        input
    );
}

#[test]
fn closed_stdin_does_not_replace_the_direct_childs_exit_status() {
    let files = Files::new();
    let input = maximum_letter();
    let passing = files.policy(
        "passing",
        vec![check("early", &["/bin/sh", "-c", "exec 0<&-; exit 0"], 500)],
    );
    let rejected = files.policy(
        "rejected",
        vec![check(
            "early",
            &[
                "/bin/sh",
                "-c",
                "exec 0<&-; printf 'Rejected early.'; exit 8",
            ],
            500,
        )],
    );

    assert_verdict(&invoke(&[&passing], &input), "ask");
    assert_failure(
        &invoke(&[&rejected], &input),
        INVOCATION,
        "early",
        "nonzero-exit",
        "Check early failed (exit 8):\nRejected early.",
    );
}

#[test]
fn timeout_discards_stdout_kills_and_reaps_the_direct_child() {
    let files = Files::new();
    let pid_path = files.0.join("direct-pid");
    let config = files.policy(
        "config",
        vec![check(
            "timeout",
            &[
                "/bin/sh",
                "-c",
                r#"printf '%s' "$$" > "$1"; printf 'Incomplete explanation'; exec /bin/sleep 5"#,
                "check",
                pid_path.to_str().unwrap(),
            ],
            350,
        )],
    );

    let before = Instant::now();
    let output = invoke(&[&config], &maximum_letter());

    assert_failure(
        &output,
        INVOCATION,
        "timeout",
        "timeout",
        &format!("Check timeout failed (timed out):\n{MESSAGE}"),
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

    assert_failure(
        &output,
        INVOCATION,
        "signal",
        "signal-exit",
        &format!("Check signal failed (terminated by signal):\n{MESSAGE}"),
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
    assert_failure(
        &output,
        INVOCATION,
        "helper",
        "nonzero-exit",
        "Check helper failed (exit 3):\nDirect explanation.",
    );
}
