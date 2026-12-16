// Golden suite: letter checker CLI — letter JSON in, verdict v2 envelope out
// (02-letter-verdict §2.7; ADR-0023 verdict v2 only). Repointed to the
// shell-warden-letter bin (see #16); migrating the golden table to the
// orchestrator `check --file` single-shot mode per 10-testing §10.2 is tracked
// separately. JSON out, subset diffed against the case's `expect` (nesting
// mirrors the envelope: result fields live under `result`). Every case lives in
// tests/golden/cases/*.json referencing examples/configs. Spawn latency is
// recorded per case (10 §10.6); the 10 ms p95 gate is checked on the runner
// host before the M1 merge — this suite only guards gross drift in CI.

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

const BIN: &str = env!("CARGO_BIN_EXE_shell-warden");
const CONFIG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/configs");

fn run_case(name: &str, case: &Value) -> Value {
    let config_file = case
        .get("config")
        .map(|config| {
            config
                .as_str()
                .unwrap_or_else(|| panic!("case {name}: config must be a filename string"))
        })
        .unwrap_or("shell-warden.example.jsonc");
    let letter = format!("{}\n", serde_json::to_string(&case["letter"]).unwrap());
    let mut child = Command::new(BIN)
        .arg("--config")
        .arg(std::path::Path::new(CONFIG_DIR).join(config_file))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shell-warden");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(letter.as_bytes())
        .unwrap();
    let started = Instant::now();
    let out = child.wait_with_output().expect("wait");
    let ms = started.elapsed().as_millis();
    eprintln!("case {name}: spawnMs={ms}");
    if !out.status.success() {
        panic!(
            "case {name}: checker exited non-zero: {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("case {name}: verdict not one JSON value: {e}"))
}

/// Subset semantics (10 §10.2): every field present in `expect` must match the
/// actual; extra fields on the actual are ignored. Array expectations declare
/// their element by its `index` field. A `contains:` string prefix (documented
/// in tests/golden/_schema.txt) switches that field to a substring comparison
/// at any nesting depth (verdict v2 nests result fields under `result`).
fn subset_matches(actual: &Value, expect: &Value) -> bool {
    match (actual, expect) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, ev)| a.get(k).map(|av| subset_matches(av, ev)).unwrap_or(false)),
        (Value::Array(a), Value::Array(e)) => {
            // element-wise; an expect element declaring `index` anchors to the
            // actual element at that position (10 §10.2)
            e.iter()
                .all(|ev| match ev.get("index").and_then(Value::as_u64) {
                    Some(i) => a
                        .get(i as usize)
                        .map(|item| subset_matches(item, ev))
                        .unwrap_or(false),
                    None => a.iter().any(|item| subset_matches(item, ev)),
                })
        }
        (Value::String(a), Value::String(e)) => match e.strip_prefix("contains:") {
            Some(needle) => a.contains(needle),
            None => a == e,
        },
        (a, e) => a == e,
    }
}

#[test]
fn version_flag_matches_crate() {
    let out = Command::new(BIN)
        .arg("--version")
        .output()
        .expect("spawn shell-warden --version");
    assert!(out.status.success(), "--version must exit 0");
    let line = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        line,
        format!("shell-warden {}\n", env!("CARGO_PKG_VERSION")),
        "--version must print exactly \"shell-warden <crate version>\"; the tap formula test matches on this"
    );
}

#[test]
fn golden_cases() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/cases");
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("golden cases directory")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "no golden cases found");

    for path in entries {
        let name = path.display().to_string();
        let case: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("case {name} is not one JSON value: {e}"));
        let actual = run_case(&name, &case);
        let expect = &case["expect"];
        if !subset_matches(&actual, expect) {
            panic!(
                "case {name}\nactual: {}\nexpected subset: {}",
                serde_json::to_string_pretty(&actual).unwrap(),
                serde_json::to_string_pretty(expect).unwrap()
            );
        }
    }
}
