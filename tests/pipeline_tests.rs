// Pipeline-level tests for configuration v4 (spec/shell-warden/06-engine-config.md).
// Scenario matrix per the design's evaluation-scenario table, plus the
// monotonicity and order-independence property invariants (§Policy resolution
// properties) and wrapper/nesting behavior. Letter fixtures per 02 §2.2.

use serde_json::{Value, json};
use shell_warden::checker::config::{load_path, load_str};
use shell_warden::checker::evidence::{EvidenceState, reason};
use shell_warden::checker::grammar::Relation;
use shell_warden::checker::letter::Letter;
use shell_warden::checker::pipeline::evaluate;
use shell_warden::checker::split::extract;
use shell_warden::checker::verdict::{Verdict, VerdictEnvelope, VerdictKind};

const SKETCH: &str = include_str!("fixtures/sketch.jsonc");

const SED_XARGS: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {
        "inPlace": { "aliases": ["-i"], "arity": 0 },
        "expression": { "aliases": ["-e"], "arity": 1 }
      },
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/deny-inplace",
          "action": "deny",
          "message": "In-place edits must go through a workspace commit.",
          "match": {
            "classification": "complete",
            "facts": { "any": [{ "name": "executionPrimitive", "value": { "exact": "inPlace" } }] }
          }
        },
        {
          "id": "sed/allow-read",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "f.txt"] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "exact": "readOnly" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "positional" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "expression" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "file" } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    },
    {
      "id": "rm",
      "executables": ["rm"],
      "options": {
        "recursiveForce": { "aliases": ["-rf"], "arity": 0 }
      },
      "analyzer": "generic-v1",
      "rules": [
        {
          "id": "rm/deny-root",
          "action": "deny",
          "message": "rm against / is never allowed.",
          "match": { "arguments": { "containsAny": ["/"] } }
        }
      ]
    },
    {
      "id": "xargs",
      "executables": ["xargs"],
      "options": {},
      "analyzer": "xargs-v1",
      "rules": []
    }
  ]
}"#;

fn letter(raw: &str) -> Letter {
    letter_cwd(raw, "/repo")
}

fn letter_cwd(raw: &str, cwd: &str) -> Letter {
    let src = json!({
        "version": 1,
        "invocation": {"id": "m:c", "sessionID": "s1", "projectDir": "/repo"},
        "action": "shell",
        "commands": [{"index": 0, "raw": raw, "cwd": cwd}],
    })
    .to_string();
    Letter::from_bytes(src.as_bytes()).expect("letter fixture should parse")
}

#[track_caller]
fn run_facts(v: &Verdict) -> serde_json::Value {
    serde_json::to_value(v).unwrap()["commands"][0]["facts"].clone()
}

fn run(config_text: &str, raw: &str) -> Verdict {
    let cfg = load_str(config_text).expect("config must be valid");
    evaluate(&cfg, &letter(raw))
}

#[test]
fn recognized_parameter_syntax_does_not_enable_allow_without_rule_local_grants() {
    for raw in [
        "git status \"$HOME\"",
        "git status \"${HOME}/cache\"",
        "HOME=/tmp git status \"$HOME\"",
        "git status > \"$HOME/out\"",
        "git status > \"/tmp/reports/$HOME/out\"",
        "git status >> \"/var/tmp/git-reports/${HOME}\"",
    ] {
        let verdict = run(SKETCH, raw);
        assert_eq!(verdict.verdict, VerdictKind::Ask, "{raw}");
        assert_eq!(
            run_facts(&verdict)["evidence"],
            serde_json::json!(
                if raw.contains("/tmp/reports/") || raw.contains("/var/tmp/") {
                    "opaque"
                } else {
                    "parameter"
                }
            ),
            "{raw}"
        );
        assert!(run_facts(&verdict)["votes"].as_array().unwrap().is_empty());
    }
}

#[test]
fn redirect_expansions_remain_observed_at_every_occurrence() {
    let graph = extract("git status > \"$HOME/first\" > /tmp/reports/second");
    assert_eq!(graph.parts.len(), 1);
    let part = &graph.parts[0];
    assert_eq!(part.redirects.len(), 2);
    assert_eq!(part.redirects[0].ordinal, 1);
    assert!(!part.redirects[0].target_resolvable);
    assert_eq!(part.redirects[1].ordinal, 2);
    assert!(part.redirects[1].target_resolvable);
    assert_eq!(part.state, EvidenceState::Parameter);
    assert_eq!(
        run(SKETCH, "git status > \"$HOME/first\" > /tmp/reports/second").verdict,
        VerdictKind::Ask
    );
}

#[test]
fn redirect_substitution_children_keep_their_deny_votes() {
    for target in [
        "\"$HOME/$(git push --force origin main)\"",
        "\"${HOME:-$(git push --force origin main)}\"",
        "\"/tmp/reports/`git push --force origin main`\"",
        "\"$HOME/$((1 + $(git push --force origin main)))\"",
    ] {
        let raw = format!("git status > {target}");
        let verdict = run(SKETCH, &raw);
        assert_eq!(verdict.verdict, VerdictKind::Deny, "{raw}");
        assert_eq!(
            verdict.commands[0].rule_id.as_deref(),
            Some("git/deny-force-push"),
            "{raw}"
        );
        let graph = extract(&raw);
        assert_eq!(graph.parts.len(), 2, "{raw}");
        assert_eq!(graph.parts[1].parent, Some(graph.parts[0].id), "{raw}");
        assert_eq!(
            graph.parts[1].relation,
            Relation::CommandSubstitution,
            "{raw}"
        );
        assert_eq!(graph.parts[1].relation_ordinal, 1, "{raw}");
        assert!(graph.parts.iter().any(|part| {
            part.argv.first().is_some_and(|token| token.text == "git")
                && part.argv.get(1).is_some_and(|token| token.text == "push")
        }));
    }
}

#[test]
fn shell_operand_extras_do_not_manufacture_child_options() {
    let raw = "bash -c 'git push origin main' --dry-run";
    assert_eq!(run(SKETCH, raw).verdict, VerdictKind::Ask);
    let graph = extract(raw);
    assert!(
        graph
            .parts
            .iter()
            .filter(|p| p.parent.is_some())
            .all(|p| { !p.argv.iter().any(|a| a.text == "--dry-run") })
    );
    let raw = "bash -c 'git push --force origin main' \"$HOME\"";
    assert_eq!(run(SKETCH, raw).verdict, VerdictKind::Deny);
}

#[test]
fn empty_literal_arguments_are_not_dropped_from_coverage() {
    assert_eq!(run(SKETCH, "git status").verdict, VerdictKind::Allow);
    for raw in ["git status \"\"", "git status ''"] {
        let graph = extract(raw);
        assert_eq!(graph.parts[0].argv.len(), 3, "{raw}");
        assert_eq!(graph.parts[0].argv[2].text, "");
        assert!(graph.parts[0].argv[2].resolvable);
        assert_eq!(run(SKETCH, raw).verdict, VerdictKind::Ask, "{raw}");
    }
}

// ── Design scenario table ───────────────────────────────────────────────────

#[test]
fn force_push_denied() {
    let v = run(SKETCH, "git push --force --dry-run origin main");
    assert_eq!(v.verdict, VerdictKind::Deny);
    assert!(v.message.as_deref().unwrap().contains("without force"));
}

#[test]
fn ask_dominates_allow() {
    // design row: `git log --oneline` plus an explicit matching ask ⇒ ask
    const WITH_ASK: &str = r#"{
  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "git",
      "executables": ["git"],
      "options": { "oneline": { "aliases": ["--oneline"], "arity": 0 } },
      "rules": [
        { "id": "git/ask-log-oneline", "action": "ask", "message": "log asks the human",
          "match": { "arguments": { "prefix": ["log"] }, "options": { "presentAll": ["oneline"] } } },
        { "id": "git/allow-log-oneline", "action": "allow",
          "match": { "classification": "complete", "arguments": { "exact": ["log"] },
            "options": { "allowed": [{ "option": "oneline", "required": true, "repeatable": false }] },
            "environment": { "none": true }, "paths": { "none": true },
            "facts": { "none": true }, "nestedParts": { "none": true } } }
      ]
    }
  ]
}"#;
    const WITHOUT_ASK: &str = r#"{
  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "git",
      "executables": ["git"],
      "options": { "oneline": { "aliases": ["--oneline"], "arity": 0 } },
      "rules": [
        { "id": "git/allow-log-oneline", "action": "allow",
          "match": { "classification": "complete", "arguments": { "exact": ["log"] },
            "options": { "allowed": [{ "option": "oneline", "required": true, "repeatable": false }] },
            "environment": { "none": true }, "paths": { "none": true },
            "facts": { "none": true }, "nestedParts": { "none": true } } }
      ]
    }
  ]
}"#;
    assert_eq!(run(WITH_ASK, "git log --oneline").verdict, VerdictKind::Ask);
    assert_eq!(
        run(WITHOUT_ASK, "git log --oneline").verdict,
        VerdictKind::Allow
    );
}

fn allow_log_oneline_impl() {
    let v = run(SKETCH, "git log --oneline");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

fn split8() -> String {
    // used by tests below that need an allow for log with no redirect
    String::from("git log --oneline")
}

#[test]
fn required_option_absence_prevents_allow() {
    // `git log` misses the required oneline option
    let v = run(SKETCH, "git log");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let _ = split8;
}

#[test]
fn required_dryrun_absence_prevents_allow() {
    let v = run(SKETCH, "git push origin main");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn bare_version_allowed() {
    let v = run(SKETCH, "node --version");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

#[test]
fn bare_node_asks() {
    let v = run(SKETCH, "node");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn non_repeatable_second_occurrence_prevents_allow() {
    let v = run(SKETCH, "git log --oneline --oneline");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn unknown_option_blocks_allow() {
    let v = run(SKETCH, "git status --unknown-option");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let facts = run_facts(&v);
    assert!(
        facts["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "unknown-option")
    );
}

#[test]
fn ungranted_double_quoted_parameter_asks() {
    let v = run(SKETCH, "git log \"$BRANCH\"");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let facts = run_facts(&v);
    assert_eq!(facts["evidence"], "parameter");
}

#[test]
fn redirect_inside_policy_allows() {
    let v = run_cwd(SKETCH, "git status > /tmp/reports/status.txt", "/repo");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

fn run_cwd(config_text: &str, raw: &str, cwd: &str) -> Verdict {
    let cfg = load_str(config_text).expect("config must be valid");
    evaluate(&cfg, &letter_cwd(raw, cwd))
}

#[test]
fn redirect_outside_policy_asks() {
    let v = run_cwd(SKETCH, "git status > /tmp/other/status.txt", "/repo");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let facts = run_facts(&v);
    assert!(
        facts["rejected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "git/allow-status")
    );
}

#[test]
fn append_within_extended_policy_allows() {
    let v = run_cwd(
        SKETCH,
        "git status >> /var/tmp/git-reports/status.txt",
        "/repo",
    );
    assert_eq!(v.verdict, VerdictKind::Allow);
}

#[test]
fn replaced_policy_disallows_redirect() {
    let v = run_cwd(SKETCH, "git log --oneline > /tmp/reports/log.txt", "/repo");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn fd_duplication_not_selected_asks() {
    let v = run_cwd(SKETCH, "git status 2>&1", "/repo");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn dynamic_redirect_target_asks() {
    let v = run_cwd(SKETCH, "git status > \"$REPORT\"", "/repo");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn environment_assignment_prevents_allow() {
    let v = run_cwd(SKETCH, "GIT_DIR=/tmp/repo git status", "/repo");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

// ── Issue #40: environment selector conformance (docs fixtures) ─────────────

/// `EnvironmentMatcher/any.json`: a deny test carries the one-of string-value
/// selector, the prefix flag, and the occurrence; any matching assignment
/// denies, non-matching values fall through to the default.
#[test]
fn environment_any_value_selector_denies_matching_assignment() {
    const CFG: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "git", "executables": ["git"],
      "options": {},
      "rules": [
        {
          "id": "git/deny-env", "action": "deny", "message": "no pinned env overrides",
          "match": {
            "classification": "complete",
            "environment": { "any": [
              { "name": "GIT_DIR", "value": { "oneOf": ["/tmp/repo"] }, "prefix": true, "occurrence": "all" }
            ] }
          }
        }
      ]
    }
  ]
}"#;
    assert_eq!(
        run(CFG, "GIT_DIR=/tmp/repo git status").verdict,
        VerdictKind::Deny
    );
    assert_eq!(
        run(CFG, "GIT_DIR=/elsewhere git status").verdict,
        VerdictKind::Ask,
        "a non-listed value never satisfies the one-of selector"
    );
    assert_eq!(
        run(CFG, "GIT_DIR=/tmp/repoX git status").verdict,
        VerdictKind::Ask,
        "one-of matches whole values only"
    );
}

/// `EnvironmentPolicy/complete.json` through an allow rule: `occurrence`-with
/// `prefix` and the one-of value selector cover the assignment, so the allow
/// votes; an uncovered value blocks the vote (fail closed, no synthesized
/// coverage).
#[test]
fn allow_environment_coverage_by_selector_and_occurrence() {
    const CFG: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {
        "noPrint": { "aliases": ["-n"], "arity": 0 },
        "extendedRegexp": { "aliases": ["-E"], "arity": 0 }
      },
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-read",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "allowed": [{ "option": "extendedRegexp", "required": true, "repeatable": false }] },
            "environment": { "all": [
              { "name": "LANG", "value": { "oneOf": ["C", "C.UTF-8"] }, "prefix": true, "occurrence": "all" }
            ] },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "exact": "readOnly" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "positional" } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    assert_eq!(
        run(CFG, "LANG=C.UTF-8 sed -E s/a/b/ file").verdict,
        VerdictKind::Allow,
        "the LANG=C.UTF-8 assignment is covered by the complete policy"
    );
    assert_eq!(
        run(CFG, "LANG=en_US.UTF-8 sed -E s/a/b/ file").verdict,
        VerdictKind::Ask,
        "an uncovered assignment blocks the allow vote"
    );
    assert_eq!(
        run(CFG, "sed -E s/a/b/ file").verdict,
        VerdictKind::Allow,
        "no assignment: the all-form coverage is vacuously satisfied"
    );
}

/// The authoritative `EnvironmentPolicy/missing-occurrence.json` fixture is
/// rejected at config load — no coverage is synthesized from omitted
/// schema-mandated dimensions.
#[test]
fn allow_environment_missing_occurrence_fails_config_load() {
    const CFG: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed", "executables": ["sed"], "options": {}, "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-read", "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "none": true },
            "environment": { "all": [{ "name": "LANG", "prefix": true }] },
            "paths": { "none": true }, "facts": { "none": true }, "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    let err = load_str(CFG).expect_err("missing-occurrence allow env must fail config load");
    assert!(
        err.contains("require prefix and occurrence"),
        "the error must name the missing dimensions: {err}"
    );
}

#[test]
fn chain_reduces_both_parts() {
    let v = run(SKETCH, "git status; git push --force");
    assert_eq!(v.verdict, VerdictKind::Deny);
}

#[test]
fn pipelne_segments_reduce() {
    let v = run(SKETCH, "git status | cat");
    // `cat` has no profile ⇒ ask dominates the allow of git status
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn sed_in_place_denied_via_analyzer_fact() {
    let v = run(SED_XARGS, "sed -i s/a/b/ f.txt");
    assert_eq!(v.verdict, VerdictKind::Deny);
}

#[test]
fn sed_plain_reads_allowed() {
    let v = run(SED_XARGS, "sed s/a/b/ f.txt");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

#[test]
fn sed_program_form_fact_emitted() {
    // programForm (`positional`) fires for a bare script, and the read
    // allow survives only because every emitted fact (including the
    // safety-relevant executionPrimitive) is typed-covered
    let v = run(SED_XARGS, "sed s/a/b/ f.txt");
    let facts = run_facts(&v);
    assert_eq!(facts["evidence"], "complete");
    assert_eq!(v.verdict, VerdictKind::Allow);

    // expression-form scripts carry the same allow without stdin writes
    let with_e = run(SED_XARGS, "sed -e s/a/b/ f.txt");
    assert_eq!(with_e.verdict, VerdictKind::Ask); // exact positional list differs
}

// ── Issue #43: versioned analyzerFact path coordinates ──────────────────────

/// sed profile declaring the versioned `analyzerFact` path coordinate in
/// `pathSources`; the allow rule's `paths` policy and coordinate version are
/// parameters.
fn sed_fact_path_config(paths: &str, coordinate_version: &str) -> String {
    format!(
        r#"{{
  "version": 4,
  "defaults": {{ "action": "ask", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [{{
    "id": "sed",
    "executables": ["sed"],
    "options": {{
      "inPlace": {{ "aliases": ["-i"], "arity": 0 }},
      "expression": {{ "aliases": ["-e"], "arity": 1 }}
    }},
    "analyzer": "sed-v1",
    "pathSources": [
      {{ "analyzerFact": {{ "analyzer": "sed-v1", "version": "{coordinate_version}", "name": "programForm", "occurrence": "all" }} }}
    ],
    "rules": [
      {{
        "id": "sed/allow-read",
        "action": "allow",
        "match": {{
          "classification": "complete",
          "arguments": {{ "exact": ["s/a/b/", "f.txt"] }},
          "options": {{ "none": true }},
          "environment": {{ "none": true }},
          "paths": {paths},
          "facts": {{ "all": [
            {{ "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": {{ "exact": "readOnly" }} }},
            {{ "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": {{ "exact": "positional" }} }}
          ] }},
          "nestedParts": {{ "none": true }}
        }}
      }}
    ]
  }}]
}}"#
    )
}

/// The allow rule covers the emitted analyzerFact coordinate: same closed
/// arm, catalog version, fact name, and occurrence. The fact value
/// `positional` resolves lexically against the command cwd (`/repo` in the
/// test letters), so the exact policy names `/repo/positional`.
fn covered_fact_path() -> String {
    r#"{ "all": [
        { "coordinate": { "analyzerFact": { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all" } }, "exact": "/repo/positional" }
    ] }"#
    .to_string()
}

#[test]
fn analyzer_fact_path_coordinate_covers_emitted_fact() {
    // the versioned coordinate selects the emitted programForm fact and its
    // exact lexical policy matches the fact value, so the allow stands
    let cfg = sed_fact_path_config(&covered_fact_path(), "1");
    let v = run(&cfg, "sed s/a/b/ f.txt");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

#[test]
fn analyzer_fact_path_coordinate_uncovered_fails_closed() {
    // the declared coordinate still emits, but the allow rule covers no
    // paths: missing coverage must downgrade to ask, never allow
    let cfg = sed_fact_path_config(r#"{ "none": true }"#, "1");
    let v = run(&cfg, "sed s/a/b/ f.txt");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

#[test]
fn analyzer_fact_path_coordinate_wrong_version_config_rejected() {
    let cfg = sed_fact_path_config(&covered_fact_path(), "2");
    let Err(err) = load_str(&cfg) else {
        panic!("stale coordinate version must reject at config load");
    };
    assert!(
        err.contains("config invalid"),
        "stale coordinate version must fail during config parsing: {err}"
    );
}

#[test]
fn xargs_nested_rm_denied() {
    // xargs-v1 emits the nested rm analyzerCommand part; the rm profile deny
    // joins the lattice: xargs rm -rf / ⇒ deny
    let v = run(SED_XARGS, "xargs rm -rf /");
    assert_eq!(v.verdict, VerdictKind::Deny);
}

#[test]
fn xargs_stdin_arg_command_asks() {
    // operand with no matching deny still asks (stdin-append ⇒ opaque)
    let v = run(SED_XARGS, "xargs echo hi");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

// ── Issue #35: typed fact selectors + sed-v1 read-only options ──────────────
//
// Standalone probe configs (loaded through the real config entry point):
// `sed -n` and `sed -E` are read-only options in the sed-v1 closed
// compatibility table; `-i` keeps emitting in-place facts; unknown options,
// uncovered safety-relevant facts, and wrong typed selectors fail closed.

const SED_FULL: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {
        "noPrint": { "aliases": ["-n"], "arity": 0 },
        "extendedRegexp": { "aliases": ["-E"], "arity": 0 },
        "inPlace": { "aliases": ["-i"], "arity": 0 },
        "expression": { "aliases": ["-e"], "arity": 1 },
        "file": { "aliases": ["-f"], "arity": 1 }
      },
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/deny-inplace",
          "action": "deny",
          "message": "In-place edits must go through a workspace commit.",
          "match": {
            "classification": "complete",
            "facts": { "any": [{ "name": "executionPrimitive", "value": { "exact": "inPlace" } }] }
          }
        },
        {
          "id": "sed/allow-n-print",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["1,5p", "file"] },
            "options": { "allowed": [{ "option": "noPrint", "required": true, "repeatable": false }] },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "exact": "readOnly" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "positional" } }
            ] },
            "nestedParts": { "none": true }
          }
        },
        {
          "id": "sed/allow-ERE-substitute",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "allowed": [{ "option": "extendedRegexp", "required": true, "repeatable": false }] },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "exact": "readOnly" } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "positional" } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;

#[test]
fn sed_n_read_only_print_allows() {
    let v = run(SED_FULL, "sed -n '1,5p' file");
    assert_eq!(
        v.verdict,
        VerdictKind::Allow,
        "sed -n read produces a fact {}",
        run_facts(&v)
    );
}

#[test]
fn sed_e_read_only_substitute_allows() {
    let v = run(SED_FULL, "sed -E s/a/b/ file");
    assert_eq!(v.verdict, VerdictKind::Allow);
}

#[test]
fn sed_in_place_keeps_denying() {
    let v = run(SED_FULL, "sed -i 's/a/b/' file");
    assert_eq!(v.verdict, VerdictKind::Deny);
    let facts = run_facts(&v);
    assert!(
        facts["matched"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "sed/deny-inplace"),
        "deny emits through the inPlace analyzer fact: {facts}"
    );
}

#[test]
fn sed_unknown_option_fails_closed() {
    let v = run(SED_FULL, "sed -x s/a/b/ f.txt");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let facts = run_facts(&v);
    assert!(
        facts["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "unknown-option"),
        "unknown sed option must be an unknown-option reason: {facts}"
    );
}

#[test]
fn sed_read_only_without_option_coverage_asks() {
    // same -n command, but the profile has no noPrint declaration/allow:
    // the unknown option makes evidence fail closed.
    const SED_NO_N: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {
        "inPlace": { "aliases": ["-i"], "arity": 0 },
        "expression": { "aliases": ["-e"], "arity": 1 }
      },
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-n-print",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["1,5p", "file"] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "exact": "readOnly" } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    let v = run(SED_NO_N, "sed -n '1,5p' file");
    assert_eq!(v.verdict, VerdictKind::Ask, "-n requires option coverage");
}

#[test]
fn sed_missing_safety_fact_coverage_does_not_allow() {
    // an allow that covers only programForm leaves the safety-relevant
    // executionPrimitive fact uncovered ⇒ the allow emits no vote.
    const SED_UNCOVERED: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {},
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-uncovered",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "exact": "positional" } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    let cfg = load_str(SED_UNCOVERED).expect("config without value must load");
    let v = evaluate(&cfg, &letter("sed s/a/b/ file"));
    assert_eq!(
        v.verdict,
        VerdictKind::Ask,
        "missing safety coverage rejects the allow"
    );
    let facts = run_facts(&v);
    assert!(
        facts["rejected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "sed/allow-uncovered"),
        "rejected allow records coverage failure: {facts}"
    );
}

#[test]
fn sed_wrong_typed_fact_selector_does_not_allow() {
    // a typed selector that compiles but does not select the emitted value
    // (regex "inPlace" vs observed "readOnly") never qualifies the allow.
    const SED_WRONG: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {},
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-wrong",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "string": { "regex": "^inPlace$" } } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    let cfg = load_str(SED_WRONG).expect("wrong-value typed selector is valid config");
    let v = evaluate(&cfg, &letter("sed s/a/b/ file"));
    assert_eq!(
        v.verdict,
        VerdictKind::Ask,
        "wrong typed selector cannot allow"
    );
}

#[test]
fn sed_allow_without_typed_value_still_requires_full_coverage() {
    // omitting the value selector selects every observed occurrence of the
    // fact — coverage must include the safety-relevant fact itself.
    const SED_ALL_VALUES: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "sed",
      "executables": ["sed"],
      "options": {},
      "analyzer": "sed-v1",
      "rules": [
        {
          "id": "sed/allow-any-value",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": ["s/a/b/", "file"] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "all": [
              { "analyzer": "sed-v1", "version": "1", "name": "executionPrimitive", "occurrence": "all", "value": { "any": true } },
              { "analyzer": "sed-v1", "version": "1", "name": "programForm", "occurrence": "all", "value": { "any": true } }
            ] },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    let cfg = load_str(SED_ALL_VALUES).expect("any-typed facts entries must load");
    let v = evaluate(&cfg, &letter("sed s/a/b/ file"));
    assert_eq!(
        v.verdict,
        VerdictKind::Allow,
        "any-typed coverage covers all emitted facts"
    );
}

// ── Wrapper / substitution semantics ────────────────────────────────────────

fn nested_command_substitutions(depth: usize, deepest: &str) -> String {
    let mut raw = deepest.to_string();
    for _ in 0..depth {
        raw = format!("echo $({raw})");
    }
    raw
}

fn repeated_sudo_wrappers(depth: usize, command: &str) -> String {
    format!("{}{command}", "sudo ".repeat(depth))
}

fn repeated_timeout_wrappers(depth: usize, command: &str) -> String {
    format!("{}{command}", "timeout 1s ".repeat(depth))
}

#[track_caller]
fn assert_invalid_raw_evidence_limit(verdict: &Verdict) {
    let wire = serde_json::to_value(verdict).unwrap();
    let facts = run_facts(verdict);
    let invalid_causes: Vec<&str> = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .filter(|code| shell_warden::checker::verdict::is_invalid_cause(code))
        .collect();
    assert_eq!(
        (
            verdict.verdict,
            wire["commands"][0]["classification"].as_str(),
            wire["commands"][0]["match"].as_str(),
            facts["evidence"].as_str(),
            invalid_causes
        ),
        (
            VerdictKind::Ask,
            Some("invalid"),
            Some("raw"),
            Some("invalid"),
            vec![reason::EVIDENCE_LIMIT]
        )
    );
}

#[test]
fn command_substitution_depth_32_is_fully_extracted() {
    // Given
    let deepest = "depth-probe";
    let raw = nested_command_substitutions(32, deepest);

    // When
    let evidence = extract(&raw);

    // Then
    let limit_states: Vec<EvidenceState> = evidence
        .parts
        .iter()
        .filter(|part| part.state.stable_code() == reason::EVIDENCE_LIMIT)
        .map(|part| part.state)
        .collect();
    let deepest_argv = evidence
        .parts
        .iter()
        .find(|part| part.raw == deepest)
        .map(|part| {
            part.argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>()
        });
    assert_eq!(
        (evidence.parts.len(), limit_states, deepest_argv),
        (33, Vec::new(), Some(vec!["depth-probe"])),
        "depth 32 must retain every part and the deepest executable without evidence overflow"
    );
}

#[test]
fn command_substitution_depth_33_keeps_invalid_overflow_argv() {
    // Given
    let deepest = "depth-probe";
    let raw = nested_command_substitutions(33, deepest);

    // When
    let evidence = extract(&raw);

    // Then
    let overflow = evidence
        .parts
        .iter()
        .find(|part| part.state.stable_code() == reason::EVIDENCE_LIMIT)
        .expect("depth 33 must emit an evidence-limit part");
    let overflow_argv: Vec<&str> = overflow
        .argv
        .iter()
        .map(|argument| argument.text.as_str())
        .collect();
    assert_eq!(
        (overflow.state, overflow.raw == deepest, overflow_argv),
        (
            EvidenceState::Invalid(reason::EVIDENCE_LIMIT),
            true,
            vec!["depth-probe"]
        ),
        "depth 33 overflow must stay invalid and identifiable by executable argv"
    );
}

#[test]
fn command_substitution_depth_33_is_invalid_raw_ask() {
    // Given
    let raw = nested_command_substitutions(33, "depth-probe");

    // When
    let verdict = run(SKETCH, &raw);
    let wire = serde_json::to_value(&verdict).unwrap();
    let facts = run_facts(&verdict);

    // Then
    let has_evidence_limit = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == reason::EVIDENCE_LIMIT);
    assert_eq!(
        (
            verdict.verdict,
            wire["commands"][0]["classification"].as_str(),
            wire["commands"][0]["match"].as_str(),
            facts["evidence"].as_str(),
            has_evidence_limit
        ),
        (
            VerdictKind::Ask,
            Some("invalid"),
            Some("raw"),
            Some("invalid"),
            true
        ),
        "depth 33 must surface invalid raw evidence with the evidence-limit reason"
    );
}

#[test]
fn invalid_classification_rule_denies_command_substitution_depth_33() {
    const INVALID_DEPTH_DENY: &str = r#"{
  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "depth-probe",
      "executables": ["depth-probe"],
      "options": {},
      "rules": [
        {
          "id": "depth-probe/deny-invalid",
          "action": "deny",
          "match": { "classification": "invalid" }
        }
      ]
    }
  ]
}"#;

    // Given
    let raw = nested_command_substitutions(33, "depth-probe");

    // When
    let verdict = run(INVALID_DEPTH_DENY, &raw);
    let wire = serde_json::to_value(&verdict).unwrap();
    let facts = run_facts(&verdict);

    // Then
    let invalid_causes: Vec<&str> = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .filter(|code| shell_warden::checker::verdict::is_invalid_cause(code))
        .collect();
    assert_eq!(
        (
            verdict.verdict,
            wire["commands"][0]["ruleId"].as_str(),
            invalid_causes
        ),
        (
            VerdictKind::Deny,
            Some("depth-probe/deny-invalid"),
            vec![reason::EVIDENCE_LIMIT]
        ),
        "an ordinary invalid-classification deny must match the live overflow part"
    );
}

#[test]
fn depth_limit_sudo_32_requires_parent_profiles() {
    // Given
    let raw = repeated_sudo_wrappers(32, "git status");

    // When
    let verdict = run(SKETCH, &raw);

    // Then
    assert_eq!(verdict.verdict, VerdictKind::Ask);
    assert_eq!(run_facts(&verdict)["evidence"], "complete");
}

#[test]
fn depth_limit_sudo_33_is_invalid_raw_ask() {
    // Given
    let raw = repeated_sudo_wrappers(33, "git status");

    // When
    let verdict = run(SKETCH, &raw);

    // Then
    assert_invalid_raw_evidence_limit(&verdict);
}

#[test]
fn depth_limit_timeout_32_requires_parent_profiles() {
    // Given
    let raw = repeated_timeout_wrappers(32, "git status");

    // When
    let verdict = run(SKETCH, &raw);

    // Then
    assert_eq!(verdict.verdict, VerdictKind::Ask);
    assert_eq!(run_facts(&verdict)["evidence"], "complete");
}

#[test]
fn depth_limit_timeout_33_is_invalid_raw_ask() {
    // Given
    let raw = repeated_timeout_wrappers(33, "git status");

    // When
    let verdict = run(SKETCH, &raw);

    // Then
    assert_invalid_raw_evidence_limit(&verdict);
}

#[test]
fn depth_limit_dollar_prefixed_substitution_reaches_literal_sibling() {
    // Given
    let raw = "echo $($BRANCH; git push --force --dry-run origin main)";

    // When
    let verdict = run(SKETCH, raw);
    let wire = serde_json::to_value(&verdict).unwrap();

    // Then
    assert_eq!(
        (verdict.verdict, wire["commands"][0]["ruleId"].as_str()),
        (VerdictKind::Deny, Some("git/deny-force-push")),
        "an opaque prefix must not hide a literal deny-capable sibling"
    );
}

#[test]
fn depth_limit_malformed_leaf_is_invalid_raw() {
    // Given
    let raw = nested_command_substitutions(33, "git status <<< input");

    // When
    let verdict = run(SKETCH, &raw);

    // Then
    assert_invalid_raw_evidence_limit(&verdict);
}

#[test]
fn depth_limit_multisegment_coordinates_do_not_drift() {
    // Given
    let leaf = "git status; git log --oneline";
    let depth_32 = nested_command_substitutions(32, leaf);
    let depth_33 = nested_command_substitutions(33, leaf);

    // When
    let baseline = extract(&depth_32);
    let overflow = extract(&depth_33);

    // Then
    let baseline_coordinates: Vec<(Relation, u32)> = baseline
        .parts
        .iter()
        .filter(|part| part.argv.first().map(|arg| arg.text.as_str()) == Some("git"))
        .map(|part| (part.relation, part.relation_ordinal))
        .collect();
    let overflow_parts: Vec<_> = overflow
        .parts
        .iter()
        .filter(|part| part.argv.first().map(|arg| arg.text.as_str()) == Some("git"))
        .collect();
    assert_eq!(baseline_coordinates.len(), 2);
    assert_eq!(overflow_parts.len(), 2);
    assert!(
        overflow_parts
            .iter()
            .all(|part| part.state == EvidenceState::Invalid(reason::EVIDENCE_LIMIT))
    );
    let overflow_coordinates: Vec<(Relation, u32)> = overflow_parts
        .iter()
        .map(|part| (part.relation, part.relation_ordinal))
        .collect();
    assert_eq!(
        overflow_coordinates, baseline_coordinates,
        "overflow must not change leaf relation or ordinal coordinates"
    );
}

#[test]
fn bash_c_children_reduce() {
    let v = run(SED_XARGS, "bash -c 'xargs rm -rf /' >/dev/null");
    assert_eq!(v.verdict, VerdictKind::Deny);
}

fn invocation_policy(profiles: Vec<Value>) -> Value {
    json!({
        "version": 4,
        "defaults": {"action": "ask", "redirectPolicy": "no-redirects"},
        "redirectPolicies": {
            "no-redirects": {"redirects": {"none": true}, "paths": {"none": true}}
        },
        "profiles": profiles
    })
}

fn invocation_allow(id: &str, positionals: &[&str], options: Value) -> Value {
    json!({
        "id": id, "action": "allow",
        "match": {
            "arguments": {"exact": positionals}, "options": options,
            "environment": {"none": true}, "paths": {"none": true},
            "facts": {"none": true}, "nestedParts": {"none": true}
        }
    })
}

fn bash_noexec_profile(scripts: &[(&str, &[&str])]) -> Value {
    let rules: Vec<_> = scripts
        .iter()
        .map(|(script, argv)| {
            let mut allow = invocation_allow(
                &format!("syntax-check:{}", script.replace(' ', "-")),
                &[script],
                json!({"allowed": [
                    {"option": "noexec", "required": true, "repeatable": false}
                ]}),
            );
            allow["match"]["argv"] = json!({"exact": argv});
            allow
        })
        .collect();
    json!({
        "id": "bash", "executables": ["bash"], "invocationMode": "bash-noexec-v1",
        "options": {
            "noexec": {"aliases": ["-n", "--noexec"], "arity": 0},
            "interactive": {"aliases": ["-i"], "arity": 0},
            "command": {"aliases": ["-c"], "arity": 1}
        },
        "rules": rules
    })
}

#[track_caller]
fn invocation_result(config: &Value, raw: &str) -> Value {
    let envelope = VerdictEnvelope::new(run(&config.to_string(), raw));
    envelope
        .validate_against("m:c", 1)
        .unwrap_or_else(|error| panic!("{raw}: {error}; {envelope:?}"));
    serde_json::to_value(envelope).unwrap()["result"]["commands"][0].clone()
}

fn strict_literal_invocation_policy() -> Value {
    serde_json::from_str(include_str!(
        "../examples/configs/strict-literal-invocations.json"
    ))
    .expect("strict literal invocation example must contain valid JSON")
}

#[test]
fn argv_by_position_allows_unseen_bash_script_operands_without_changing_policy() {
    let config = strict_literal_invocation_policy();

    for raw in [
        "bash -n first.sh",
        "bash -n another-file.sh",
        "bash -n tools/lint.sh",
        "bash -n '/arbitrary directory/file--name.sh'",
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "allow", "{raw}: {result}");
        assert_eq!(result["ruleId"], "bash/syntax-check", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
    }
}

#[test]
fn strict_literal_invocation_example_accepts_decoded_literal_operands() {
    let config = strict_literal_invocation_policy();

    for (raw, rule) in [
        (r"bash '-n' subdir/check\ files.sh", "bash/syntax-check"),
        ("bash -n '検査\n次.sh'", "bash/syntax-check"),
        ("bash -n 'check--file.sh'", "bash/syntax-check"),
        ("bash -n ./-script", "bash/syntax-check"),
        ("bash -n ./+script", "bash/syntax-check"),
        ("bash -n '$(probe)'", "bash/syntax-check"),
        ("bash -n '$SCRIPT'", "bash/syntax-check"),
        ("bash -n '*.sh'", "bash/syntax-check"),
        ("command -v bash", "command/lookup"),
        ("command -v arbitrary-command-name", "command/lookup"),
        ("command -v unseen-tool", "command/lookup"),
        (r"command '-v' lookup\ name", "command/lookup"),
        ("command -v '/opt/tools/道具\nname'", "command/lookup"),
        ("command -v name--suffix", "command/lookup"),
        ("command -v +name", "command/lookup"),
        ("command -v '$(probe)'", "command/lookup"),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "allow", "{raw:?}: {result}");
        assert_eq!(result["ruleId"], rule, "{raw:?}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw:?}: {result}");
    }
}

#[test]
fn strict_literal_bash_example_cannot_activate_unsupported_invocations() {
    let config = strict_literal_invocation_policy();

    for raw in [
        "bash check.sh -n",
        "bash -n",
        "bash -n check.sh extra",
        "bash -c check.sh",
        "bash -nc check.sh",
        "bash -n -n check.sh",
        "bash -ni check.sh",
        "bash -n +n",
        "bash -n -i",
        "bash -n -",
        "bash -n ''",
        "bash -n --",
        r#"bash -n -"-""#,
        "bash -n check.sh --",
        r#"bash -n "$SCRIPT""#,
        "bash -n check*.sh",
        r#"bash -n "$(probe)""#,
        "bash -n <(probe)",
        r#""$(probe)" -n check.sh"#,
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["qualified"], json!([]), "{raw}: {result}");
    }
}

#[test]
fn strict_literal_bash_example_asks_for_recognized_delimiter_forms() {
    let config = strict_literal_invocation_policy();

    for raw in [
        "bash -n -- check.sh",
        r#"bash -n -"-" check.sh"#,
        "bash -n -- -c",
        "bash -n -- +n",
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": "bash/syntax-check", "reasons": ["allow-coverage-missing"]}]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn strict_literal_lookup_example_rejects_complete_argv_of_the_wrong_shape() {
    let config = strict_literal_invocation_policy();

    for raw in [
        "command -v",
        "command tool -v",
        "command -v ''",
        "command -v -",
        "command -v --",
        r#"command -v -"-""#,
        "command -v -- tool",
        "command -v tool extra",
        "command -v tool --",
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": "command/lookup", "reasons": ["allow-coverage-missing"]}]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn strict_literal_lookup_example_rejects_extra_flags_and_unresolved_words() {
    let config = strict_literal_invocation_policy();

    for raw in [
        "command -v -v tool",
        "command -p -v tool",
        "command -V tool",
        "command -vp tool",
        r#"command -v "$ITEM""#,
        "command -v tool*",
        r#"command -v "$(probe)""#,
        "command -v <(probe)",
        r#""$(probe)" -v tool"#,
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["qualified"], json!([]), "{raw}: {result}");
    }
}

#[test]
fn argv_by_position_checks_the_literal_flag_not_just_its_canonical_option() {
    let mut config = strict_literal_invocation_policy();
    config["profiles"][1]["options"]["lookup"]["aliases"] = json!(["-v", "--lookup"]);

    let literal = invocation_result(&config, "command -v tool");
    let alias = invocation_result(&config, "command --lookup tool");

    assert_eq!(literal["verdict"], "allow", "{literal}");
    assert_eq!(alias["verdict"], "ask", "{alias}");
    assert_eq!(alias["facts"]["evidence"], "complete", "{alias}");
    assert_eq!(
        alias["facts"]["rejected"],
        json!([{"ruleId": "command/lookup", "reasons": ["allow-coverage-missing"]}])
    );
}

#[test]
fn strict_literal_invocation_example_still_requires_all_ordinary_coverage() {
    let config = strict_literal_invocation_policy();

    for (raw, rule, reason) in [
        (
            "BASH_ENV=setup.sh bash -n check.sh",
            "bash/syntax-check",
            "allow-coverage-missing",
        ),
        (
            "bash -n check.sh < input",
            "bash/syntax-check",
            "redirect-policy-uncovered",
        ),
        (
            "bash -n check.sh > output",
            "bash/syntax-check",
            "redirect-policy-uncovered",
        ),
        (
            "PATH=/opt/tools command -v tool",
            "command/lookup",
            "allow-coverage-missing",
        ),
        (
            "command -v tool > output",
            "command/lookup",
            "redirect-policy-uncovered",
        ),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": rule, "reasons": [reason]}]),
            "{raw}: {result}"
        );
    }

    let mut uncovered = config;
    uncovered["profiles"][0]["rules"][0]["match"]["arguments"] = json!({"exact": []});
    let result = invocation_result(&uncovered, "bash -n check.sh");

    assert_eq!(result["verdict"], "ask", "{result}");
    assert_eq!(result["facts"]["evidence"], "complete", "{result}");
    assert_eq!(
        result["facts"]["rejected"],
        json!([{"ruleId": "bash/syntax-check", "reasons": ["allow-coverage-missing"]}])
    );
}

#[test]
fn strict_literal_invocation_example_does_not_authorize_chain_siblings() {
    let config = strict_literal_invocation_policy();

    for (raw, rule) in [
        ("bash -n check.sh && unprofiled", "bash/syntax-check"),
        ("unprofiled; command -v tool", "command/lookup"),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(
            result["facts"]["qualified"],
            json!([rule]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn bash_noexec_by_position_requires_mode_and_an_explicit_ordered_proof() {
    let config = strict_literal_invocation_policy();
    let mut no_mode = config.clone();
    no_mode["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("invocationMode");
    let mut no_proof = config;
    no_proof["profiles"][0]["rules"][0]["match"]
        .as_object_mut()
        .unwrap()
        .remove("argv");

    let opaque = invocation_result(&no_mode, "bash -n check.sh");
    let missing = invocation_result(&no_proof, "bash -n check.sh");

    assert_eq!(opaque["verdict"], "ask", "{opaque}");
    assert_eq!(opaque["facts"]["evidence"], "opaque", "{opaque}");
    assert_eq!(missing["verdict"], "ask", "{missing}");
    assert_eq!(missing["facts"]["evidence"], "complete", "{missing}");
    assert_eq!(
        missing["facts"]["rejected"],
        json!([{"ruleId": "bash/syntax-check", "reasons": ["allow-coverage-missing"]}])
    );
}

#[test]
fn bash_noexec_by_position_preserves_ask_and_deny_precedence() {
    let config = strict_literal_invocation_policy();

    for action in ["ask", "deny"] {
        let mut restricted = config.clone();
        restricted["profiles"][0]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "complete-restriction", "action": action,
                "match": {"classification": "complete", "options": {"presentAll": ["noexec"]}}
            }));

        let result = invocation_result(&restricted, "bash -n check.sh");

        assert_eq!(result["verdict"], action, "{result}");
        assert_eq!(result["ruleId"], "complete-restriction", "{result}");
        assert_eq!(
            result["facts"]["qualified"],
            json!(["bash/syntax-check"]),
            "{result}"
        );
    }
}

#[test]
fn argv_by_position_any_cannot_match_a_granted_parameter_word() {
    let mut allow = invocation_allow("literal", &[], json!({"none": true}));
    allow["match"]["arguments"] = json!({"prefix": [], "remainder": {"each": {"any": true}}});
    allow["expansions"] = json!({"arguments": ["ITEM"]});
    let raw = r#"tool -- "$ITEM""#;
    let make_config = |allow| {
        invocation_policy(vec![
            json!({"id": "tool", "executables": ["tool"], "options": {}, "rules": [allow]}),
        ])
    };
    let unrestricted = invocation_result(&make_config(allow.clone()), raw);
    assert_eq!(unrestricted["verdict"], "allow", "{unrestricted}");

    allow["match"]["argv"] = json!({"byPosition": [{"oneOf": ["--"]}, {"any": true}]});
    let config = make_config(allow);
    let unresolved = invocation_result(&config, raw);
    let literal = invocation_result(&config, "tool -- '$ITEM'");

    assert_eq!(unresolved["verdict"], "ask", "{unresolved}");
    assert_eq!(unresolved["facts"]["evidence"], "parameter");
    assert_eq!(
        unresolved["facts"]["rejected"],
        json!([{"ruleId": "literal", "reasons": ["allow-coverage-missing"]}])
    );
    assert_eq!(literal["verdict"], "allow", "{literal}");
}

#[test]
fn argv_by_position_accepts_empty_arrays_and_repeated_selectors_without_option_arity_limits() {
    let mut allow = invocation_allow("literal", &[], json!({"none": true}));
    allow["match"]["arguments"] = json!({"prefix": [], "remainder": {"each": {"any": true}}});
    let make_config = |slots| {
        let mut allow = allow.clone();
        allow["match"]["argv"] = json!({"byPosition": slots});
        invocation_policy(vec![
            json!({"id": "tool", "executables": ["tool"], "options": {}, "rules": [allow]}),
        ])
    };
    let bare = make_config(vec![]);
    let five_slots = make_config(vec![json!({"any": true}); 5]);

    for (config, raw, expected) in [
        (&bare, "tool", "allow"),
        (&bare, "tool --", "ask"),
        (&five_slots, "tool repeat '' repeat third fourth", "allow"),
        (&five_slots, "tool repeat repeat third fourth", "ask"),
        (
            &five_slots,
            "tool repeat '' repeat third fourth extra",
            "ask",
        ),
    ] {
        let result = invocation_result(config, raw);

        assert_eq!(result["verdict"], expected, "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
    }
}

#[test]
fn argv_exact_distinguishes_invocations_with_the_same_ordinary_coverage() {
    let mut allow = invocation_allow(
        "lookup",
        &["go"],
        json!({"allowed": [{"option": "lookup", "required": true, "repeatable": true}]}),
    );
    allow["match"]["argv"] = json!({"exact": ["-v", "go"]});
    let mut config = invocation_policy(vec![json!({
        "id": "command", "executables": ["command"],
        "options": {"lookup": {"aliases": ["-v", "--lookup"], "arity": 0}},
        "rules": [allow]
    })]);

    for (raw, expected) in [
        ("command -v go", "allow"),
        (r"command '-v' g\o", "allow"),
        ("command go -v", "ask"),
        ("command -v -- go", "ask"),
        ("command --lookup go", "ask"),
        ("command -v -v go", "ask"),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], expected, "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        if expected == "ask" {
            assert_eq!(
                result["facts"]["rejected"],
                json!([{"ruleId": "lookup", "reasons": ["allow-coverage-missing"]}]),
                "{raw}: {result}"
            );
        }
    }

    // Narrowing this rule does not veto an independent, broader allow.
    let mut legacy = config["profiles"][0]["rules"][0].clone();
    legacy["id"] = json!("legacy");
    legacy["match"].as_object_mut().unwrap().remove("argv");
    config["profiles"][0]["rules"]
        .as_array_mut()
        .unwrap()
        .push(legacy);
    let result = invocation_result(&config, "command go -v");
    assert_eq!(result["ruleId"], "legacy", "{result}");
    assert_eq!(result["verdict"], "allow", "{result}");
}

#[test]
fn argv_exact_preserves_literal_empty_and_repeated_words() {
    let mut bare = invocation_allow("bare", &[], json!({"none": true}));
    bare["match"]["argv"] = json!({"exact": []});
    let mut literal = invocation_allow(
        "literal",
        &["", "$ITEM", "*"],
        json!({
            "allowed": [{"option": "flag", "required": true, "repeatable": true}]
        }),
    );
    literal["match"]["argv"] = json!({"exact": ["-f", "--flag", "--", "", "$ITEM", "*"]});
    let config = invocation_policy(vec![json!({
        "id": "tool", "executables": ["tool"],
        "options": {"flag": {"aliases": ["-f", "--flag"], "arity": 0}},
        "rules": [bare, literal]
    })]);

    for (raw, expected) in [
        ("tool", "allow"),
        ("tool --", "ask"),
        (r#"tool -f --flag -- "" '$ITEM' '*'"#, "allow"),
        (r#"tool --flag -f -- "" '$ITEM' '*'"#, "ask"),
        (r#"tool -f -- --flag "" '$ITEM' '*'"#, "ask"),
    ] {
        let result = invocation_result(&config, raw);
        assert_eq!(result["verdict"], expected, "{raw}: {result}");
    }
}

#[test]
fn argv_exact_cannot_cover_a_parameter_word_even_with_an_independent_name_grant() {
    let mut allow = invocation_allow("literal", &[], json!({"none": true}));
    allow["match"]["arguments"] = json!({"prefix": [], "remainder": {"each": {"any": true}}});
    allow["expansions"] = json!({"arguments": ["ITEM"]});
    let raw = r#"tool -- "$ITEM""#;
    let make_config = |allow| {
        invocation_policy(vec![
            json!({"id": "tool", "executables": ["tool"], "options": {}, "rules": [allow]}),
        ])
    };
    let legacy = invocation_result(&make_config(allow.clone()), raw);
    assert_eq!(legacy["verdict"], "allow", "{legacy}");

    allow["match"]["argv"] = json!({"exact": ["--", "$ITEM"]});
    let config = make_config(allow);
    let unresolved = invocation_result(&config, raw);
    let literal = invocation_result(&config, "tool -- '$ITEM'");

    assert_eq!(unresolved["verdict"], "ask", "{unresolved}");
    assert_eq!(unresolved["facts"]["evidence"], "parameter");
    assert_eq!(
        unresolved["facts"]["rejected"],
        json!([{"ruleId": "literal", "reasons": ["allow-coverage-missing"]}])
    );
    assert_eq!(literal["verdict"], "allow", "{literal}");
}

#[test]
fn bash_noexec_recognizes_only_the_literal_script_file_forms() {
    let config = invocation_policy(vec![bash_noexec_profile(&[
        ("check.sh", &["-n", "check.sh"]),
        ("/opt/scripts/check.sh", &["-n", "/opt/scripts/check.sh"]),
        ("space name.sh", &["-n", "--", "space name.sh"]),
        ("-c", &["-n", "--", "-c"]),
        ("+n", &["-n", "--", "+n"]),
    ])]);

    for raw in [
        "bash -n check.sh",
        "bash -n /opt/scripts/check.sh",
        "bash '-n' 'check.sh'",
        r"bash -n -- space\ name.sh",
        "bash -n -- 'space name.sh'",
        "bash -n -- -c",
        "bash -n -- +n",
    ] {
        let graph = extract(raw);
        let result = invocation_result(&config, raw);

        assert_eq!(graph.parts.len(), 1, "{raw}: {graph:?}");
        assert_eq!(
            graph.parts[0].state,
            EvidenceState::Opaque(reason::OPAQUE_EXPANSION),
            "{raw}: extraction cannot enable the mode"
        );
        assert_eq!(result["verdict"], "allow", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(result["classification"], "static", "{raw}: {result}");
        assert_eq!(result["match"], "argv", "{raw}: {result}");
    }
}

#[test]
fn bash_noexec_does_not_upgrade_other_invocation_shapes() {
    let mut bash = bash_noexec_profile(&[("check.sh", &["-n", "check.sh"])]);
    bash["rules"].as_array_mut().unwrap().push(json!({
        "id": "opaque-bash", "action": "ask", "match": {"classification": "opaque"}
    }));
    let config = invocation_policy(vec![bash]);

    for raw in [
        "bash check.sh -n",
        "bash -n check.sh --",
        "bash -- -n check.sh",
        "bash -n +n check.sh",
        "bash -n +n",
        "bash -n -- -",
        "bash -n -",
        "bash -n",
        "bash -n ''",
        "bash -n -- ''",
        "bash -n -i",
        "bash -ni check.sh",
        "bash -n -n check.sh",
        "bash --noexec check.sh",
        "bash -n check.sh extra",
        r#"bash -n "$SCRIPT""#,
        "bash -n check*.sh",
        "bash -n \"$(probe)\"",
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "opaque", "{raw}: {result}");
        assert_eq!(result["ruleId"], "opaque-bash", "{raw}: {result}");
    }
}

#[test]
fn bash_noexec_activation_requires_an_exact_allow_but_preserves_restrictive_votes() {
    let mut bash = bash_noexec_profile(&[("check.sh", &["-n", "check.sh"])]);
    let exact = bash["rules"][0].clone();
    bash["rules"][0]["match"]
        .as_object_mut()
        .unwrap()
        .remove("argv");
    bash["rules"][0]["id"] = json!("legacy");
    let raw = "bash -n check.sh";

    let complete_ask = invocation_result(&invocation_policy(vec![bash.clone()]), raw);
    assert_eq!(complete_ask["verdict"], "ask", "{complete_ask}");
    assert_eq!(complete_ask["facts"]["evidence"], "complete");
    assert!(complete_ask.get("ruleId").is_none());
    assert_eq!(
        complete_ask["facts"]["rejected"],
        json!([{"ruleId": "legacy", "reasons": ["allow-coverage-missing"]}])
    );

    bash["rules"] = json!([exact, {
        "id": "opaque", "action": "deny", "match": {"classification": "opaque"}
    }]);
    assert_eq!(
        invocation_result(&invocation_policy(vec![bash.clone()]), raw)["verdict"],
        "allow"
    );
    let mut legacy = bash.clone();
    legacy.as_object_mut().unwrap().remove("invocationMode");
    let opaque = invocation_result(&invocation_policy(vec![legacy]), raw);
    assert_eq!(opaque["verdict"], "deny", "{opaque}");
    assert_eq!(opaque["ruleId"], "opaque");
    assert_eq!(opaque["facts"]["evidence"], "opaque");

    for action in ["ask", "deny"] {
        let mut restricted = bash.clone();
        restricted["rules"].as_array_mut().unwrap().push(json!({
            "id": "complete-restriction", "action": action,
            "match": {"classification": "complete", "options": {"presentAll": ["noexec"]}}
        }));
        let result = invocation_result(&invocation_policy(vec![restricted]), raw);

        assert_eq!(result["verdict"], action, "{result}");
        assert_eq!(result["ruleId"], "complete-restriction");
        assert_eq!(result["facts"]["evidence"], "complete");
        assert_eq!(
            result["facts"]["qualified"],
            json!(["syntax-check:check.sh"]),
            "{result}"
        );
    }
}

#[test]
fn bash_noexec_exact_argv_does_not_replace_ordinary_coverage() {
    let bash = bash_noexec_profile(&[("check.sh", &["-n", "check.sh"])]);
    let cases = [
        ("MODE=test bash -n check.sh", None, "allow-coverage-missing"),
        (
            "bash -n check.sh > /repo/out",
            None,
            "redirect-policy-uncovered",
        ),
        (
            "bash -n check.sh",
            Some(("arguments", json!({"exact": []}))),
            "allow-coverage-missing",
        ),
        (
            "bash -n check.sh",
            Some(("options", json!({"none": true}))),
            "option-not-allowed",
        ),
    ];

    for (raw, replace, reason) in cases {
        let mut profile = bash.clone();
        if let Some((key, value)) = replace {
            profile["rules"][0]["match"][key] = value;
        }
        let result = invocation_result(&invocation_policy(vec![profile]), raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": "syntax-check:check.sh", "reasons": [reason]}]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn bash_noexec_allows_a_completely_covered_literal_assignment() {
    let mut bash = bash_noexec_profile(&[("check.sh", &["-n", "check.sh"])]);
    bash["rules"][0]["match"]["environment"] = json!({"all": [
        {"name": "MODE", "value": {"oneOf": ["test"]}, "prefix": true, "occurrence": "all"}
    ]});
    let config = invocation_policy(vec![bash]);

    let result = invocation_result(&config, "MODE=test bash -n check.sh");

    assert_eq!(result["verdict"], "allow", "{result}");
    assert_eq!(result["facts"]["evidence"], "complete", "{result}");
    assert_eq!(result["ruleId"], "syntax-check:check.sh", "{result}");
}

#[test]
fn bash_noexec_requires_complete_current_observations_and_preserves_invalidity() {
    let config = invocation_policy(vec![bash_noexec_profile(&[(
        "check.sh",
        &["-n", "check.sh"],
    )])]);

    for (raw, evidence, reason) in [
        (
            r#"INPUT="$VAR" bash -n check.sh"#,
            "opaque",
            "opaque-expansion",
        ),
        (
            r#"INPUT="$(probe)" bash -n check.sh"#,
            "opaque",
            "opaque-expansion",
        ),
        (
            r#"bash -n check.sh > "$DEST""#,
            "opaque",
            "opaque-expansion",
        ),
        (
            r#"bash -n check.sh > "$(probe)""#,
            "opaque",
            "opaque-expansion",
        ),
        ("bash -n check.sh <<< data", "invalid", "unsupported-syntax"),
        ("bash -n --unknown", "invalid", "unknown-option"),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], evidence, "{raw}: {result}");
        assert!(
            result["facts"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!(reason)),
            "{raw}: {result}"
        );
        assert_eq!(result["facts"]["votes"], json!([]), "{raw}: {result}");
    }
}

#[test]
fn bash_c_parent_observes_effective_child_classification_and_inherited_obligations() {
    let script = "bash -n check.sh";
    let child = bash_noexec_profile(&[("check.sh", &["-n", "check.sh"])]);
    let mut parent_allow = invocation_allow(
        "script-wrapper",
        &[],
        json!({"allowed": [
            {"option": "command", "required": true, "repeatable": false,
             "values": {"each": {"oneOf": [script]}}}
        ]}),
    );
    parent_allow["match"]["nestedParts"] = json!({"all": [
        {"relation": "wrapper", "profile": "bash", "occurrence": "all",
         "classification": "complete", "verdict": "allow"}
    ]});
    let opaque_child = json!({
        "id": "opaque-child", "action": "deny",
        "match": {"nestedParts": {"any": [
            {"relation": "wrapper", "profile": "bash", "classification": "opaque"}
        ]}}
    });
    let mut parent = bash_noexec_profile(&[]);
    parent["id"] = json!("wrapper-bash");
    parent["executables"] = json!(["/opt/bash"]);
    parent["rules"] = json!([parent_allow, opaque_child]);
    let config = invocation_policy(vec![parent, child]);

    let raw = "/opt/bash -c 'bash -n check.sh'";
    let result = invocation_result(&config, raw);
    assert_eq!(result["verdict"], "allow", "{result}");
    assert_eq!(result["facts"]["evidence"], "complete", "{result}");
    assert_eq!(
        result["facts"]["qualified"],
        json!(["script-wrapper", "syntax-check:check.sh"]),
        "{result}"
    );

    for (raw, evidence, reason) in [
        (
            "INPUT=literal /opt/bash -c 'bash -n check.sh'",
            "opaque",
            "allow-coverage-missing",
        ),
        (
            "/opt/bash -c 'bash -n check.sh' > /repo/out",
            "complete",
            "redirect-policy-uncovered",
        ),
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "ask", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], evidence, "{raw}: {result}");
        assert!(
            result["facts"]["rejected"]
                .as_array()
                .unwrap()
                .contains(&json!({"ruleId": "syntax-check:check.sh", "reasons": [reason]})),
            "{raw}: {result}"
        );
    }

    for raw in [
        r#"INPUT="$VAR" /opt/bash -c 'bash -n check.sh'"#,
        r#"/opt/bash -c 'bash -n check.sh' > "$DEST""#,
        r#"/opt/bash -c 'bash -n check.sh' > "$(probe)""#,
    ] {
        let result = invocation_result(&config, raw);

        assert_eq!(result["verdict"], "deny", "{raw}: {result}");
        assert_eq!(result["ruleId"], "opaque-child", "{raw}: {result}");
        assert_eq!(result["facts"]["evidence"], "opaque", "{raw}: {result}");
    }
}

#[test]
fn bash_noexec_cannot_reclassify_a_wrapper_child_at_depth_overflow() {
    let config = invocation_policy(vec![bash_noexec_profile(&[(
        "check.sh",
        &["-n", "check.sh"],
    )])]);
    let command = "bash -n check.sh";

    let at_limit = invocation_result(&config, &repeated_sudo_wrappers(32, command));
    let overflow = invocation_result(&config, &repeated_sudo_wrappers(33, command));

    assert_eq!(at_limit["verdict"], "ask", "{at_limit}");
    assert_eq!(at_limit["facts"]["evidence"], "complete", "{at_limit}");
    assert_eq!(
        at_limit["facts"]["votes"],
        json!(["allow:syntax-check:check.sh"]),
        "{at_limit}"
    );
    assert_eq!(overflow["verdict"], "ask", "{overflow}");
    assert_eq!(overflow["facts"]["evidence"], "invalid", "{overflow}");
    assert_eq!(overflow["facts"]["votes"], json!([]), "{overflow}");
    assert!(
        overflow["facts"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("evidence-limit"))
    );
}

#[test]
fn command_substitution_children_reduce() {
    let v = run(SKETCH, "echo $(git push --force)");
    assert_eq!(v.verdict, VerdictKind::Deny);
}

#[test]
fn sudo_child_allow_does_not_authorize_parent() {
    let v = run(SKETCH, "sudo git status");
    assert_eq!(v.verdict, VerdictKind::Ask);
}

// ── Monotonicity + order-independence properties ────────────────────────────

const MONO_BASE: &str = r#"{
  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "ls",
      "executables": ["ls"],
      "options": { "all": { "aliases": ["-a"], "arity": 0 } },
      "rules": [
        { "id": "ls/ask-all", "action": "ask", "message": "ls -a asks",
          "match": { "options": { "presentAny": ["all"] } } }
      ]
    }
  ]
}"#;

#[test]
fn added_allow_cannot_lower_ask() {
    let cfg = load_str(MONO_BASE).unwrap();
    let v0 = evaluate(&cfg, &letter("ls -a"));
    assert_eq!(v0.verdict, VerdictKind::Ask);

    let plus = r#""rules": [
        { "id": "ls/ask-all", "action": "ask", "message": "ls -a asks",
          "match": { "options": { "presentAny": ["all"] } } },
        { "id": "ls/allow-all", "action": "allow",
          "match": { "classification": "complete",
                     "arguments": { "exact": [] },
                     "options": { "allowed": [{ "option": "all", "required": false, "repeatable": false }] },
                     "environment": { "none": true },
                     "paths": { "none": true },
                     "facts": { "none": true },
                     "nestedParts": { "none": true } } }
      ]"#;
    let cfg2_text = MONO_BASE.replace(
        r#""rules": [
        { "id": "ls/ask-all", "action": "ask", "message": "ls -a asks",
          "match": { "options": { "presentAny": ["all"] } } }
      ]"#,
        plus,
    );
    let cfg2 = load_str(&cfg2_text).unwrap();
    let v2 = evaluate(&cfg2, &letter("ls -a"));
    assert_eq!(v2.verdict, VerdictKind::Ask);
}

#[test]
fn reorder_rules_options_policies_keeps_verdicts() {
    // permute the sketch by hand: reverse rule order, put node first
    let permuted = r#"{
  "version": 4,
  "defaults": { "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "safe-local-io" },
  "profiles": [
    {
      "id": "node-version",
      "executables": ["node"],
      "options": { "version": { "aliases": ["--version", "-V"], "arity": 0 } },
      "redirectPolicy": { "mode": "replace", "policies": ["no-redirects"] },
      "analyzer": "generic-v1",
      "rules": [
        { "id": "node-version/allow-bare-version", "action": "allow",
          "match": { "classification": "complete", "arguments": { "exact": [] },
            "options": { "allowed": [{ "option": "version", "required": true, "repeatable": false }] },
            "environment": { "none": true }, "paths": { "none": true },
            "facts": { "none": true }, "nestedParts": { "none": true } } }
      ]
    },
    {
      "id": "git",
      "executables": ["git"],
      "options": {
        "dryRun": { "aliases": ["--dry-run", "-n"], "arity": 0 },
        "oneline": { "aliases": ["--oneline"], "arity": 0 },
        "force": { "aliases": ["--force", "-f"], "arity": 0 }
      },
      "analyzer": "generic-v1",
      "rules": [
        { "id": "git/allow-log-oneline", "action": "allow",
          "redirectPolicy": { "mode": "replace", "policies": ["no-redirects"] },
          "match": { "classification": "complete", "arguments": { "exact": ["log"] },
            "options": { "allowed": [{ "option": "oneline", "required": true, "repeatable": false }] },
            "environment": { "none": true }, "paths": { "none": true },
            "facts": { "none": true }, "nestedParts": { "none": true } } },
        { "id": "git/allow-status-append-report", "action": "allow",
          "redirectPolicy": { "mode": "extend", "inline": {
            "redirects": { "all": [{ "sourceFd": "default", "operator": ">>", "occurrence": "all", "target": { "kind": "literalPath" } }] },
            "paths": { "all": [{ "coordinate": { "redirect": { "operator": ">>", "sourceFd": "default", "occurrence": "all" } }, "within": "/var/tmp/git-reports" }] } } },
          "match": { "classification": "complete", "arguments": { "exact": ["status"] },
            "options": { "none": true }, "environment": { "none": true },
            "paths": { "none": true }, "facts": { "none": true },
            "nestedParts": { "none": true } } },
        { "id": "git/allow-push-dry-run", "action": "allow",
          "redirectPolicy": { "mode": "replace", "policies": ["no-redirects"] },
          "match": { "classification": "complete", "arguments": { "exact": ["push", "origin", "main"] },
            "options": { "allowed": [{ "option": "dryRun", "required": true, "repeatable": false }] },
            "environment": { "none": true }, "paths": { "none": true },
            "facts": { "none": true }, "nestedParts": { "none": true } } },
        { "id": "git/allow-status", "action": "allow",
          "match": { "classification": "complete", "arguments": { "exact": ["status"] },
            "options": { "none": true }, "environment": { "none": true },
            "paths": { "none": true }, "facts": { "none": true },
            "nestedParts": { "none": true } } },
        { "id": "git/deny-force-push", "action": "deny",
          "message": "Push without force, or create a branch and open a pull request.",
          "match": { "arguments": { "prefix": ["push"] }, "options": { "presentAny": ["force"] } } }
      ]
    }
  ],
  "redirectPolicies": {
    "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } },
    "safe-local-io": {
      "redirects": { "all": [{ "sourceFd": "default", "operator": ">", "occurrence": "all", "target": { "kind": "literalPath" } }] },
      "paths": { "all": [{ "coordinate": { "redirect": { "operator": ">", "sourceFd": "default", "occurrence": "all" } }, "within": "/tmp/reports" }] }
    }
  }
}"#;
    let a = load_str(SKETCH).unwrap();
    let b = load_str(permuted).unwrap();
    for case in [
        "git push --force --dry-run origin main",
        "git status > /tmp/reports/status.txt",
        "git log --oneline",
        "node --version",
        "git push origin main",
    ] {
        assert_eq!(
            evaluate(&a, &letter(case)).verdict,
            evaluate(&b, &letter(case)).verdict,
            "verdict differs across equivalent permutations for {case}"
        );
    }
}

#[test]
fn allow_log_oneline_smoke() {
    allow_log_oneline_impl();
}

// ── Canonical configuration v4 shapes: fixture probe ────────────────────────
//
// Standalone temporary config files, loaded through the real config entry
// point (`load_path`): canonical one-level forms load and their allow
// coverage holds; nested externally tagged, mixed, and unknown forms are
// rejected during config parsing — before any verdict is produced.

fn probe_config(remainder_value: &str) -> String {
    format!(
        r#"{{
  "version": 4,
  "defaults": {{ "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "git",
      "executables": ["git"],
      "options": {{ "oneline": {{ "aliases": ["--oneline"], "arity": 0 }} }},
      "rules": [
        {{
          "id": "git/allow-push-suffix", "action": "allow",
          "match": {{
            "classification": "complete",
            "arguments": {{ "prefix": ["push"], "remainder": {remainder_value} }},
            "options": {{ "none": true }}, "environment": {{ "none": true }},
            "paths": {{ "none": true }}, "facts": {{ "none": true }},
            "nestedParts": {{ "none": true }}
          }},
          "redirectPolicy": {{ "mode": "replace", "policies": ["no-redirects"] }}
        }}
      ]
    }}
  ]
}}"#
    )
}

fn probe_path(name: &str, text: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "shell-warden-34-{}-{}.jsonc",
        name,
        std::process::id()
    ));
    std::fs::write(&p, text).expect("probe fixture must be writable");
    p
}

/// The one-shot decision binary: letter in on stdin, verdict out on stdout,
/// exit 0 verdict / 2 config invalid with empty stdout (02-letter-verdict).
/// The letter is fed from a pre-filled file (`Stdio::from(File)`), not from a
/// pipe: a fail-fast child (config invalid ⇒ exit 2 without reading stdin)
/// would otherwise race `write_all` into a broken pipe and flake the test.
fn run_checker(config_path: &std::path::Path, letter: &str) -> (i32, String, String) {
    use std::process::{Command, Stdio};
    // unique letter file per call: test threads run in parallel and must not
    // share the letter fixture the spawned binary reads
    static CALL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = CALL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = probe_path("letter", "");
    let letter_path = std::path::PathBuf::from(format!(
        "{}-{}",
        base.display().to_string().trim_end_matches(".jsonc"),
        n
    ));
    std::fs::write(&letter_path, letter).expect("letter fixture must be writable");
    let letter_file = std::fs::File::open(&letter_path).expect("letter fixture must be readable");
    let out = Command::new(env!("CARGO_BIN_EXE_shell-warden"))
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::from(letter_file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("checker binary must run");
    let _ = std::fs::remove_file(&letter_path);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn binary_evaluates_strict_literal_invocations_from_the_example_config() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/configs/strict-literal-invocations.json");
    let request = json!({
        "version": 1,
        "invocation": {"id": "m:c", "sessionID": "s1"},
        "action": "shell",
        "commands": [
            {"index": 0, "cwd": "/repo", "raw": "bash -n 'unseen path.sh'"},
            {"index": 1, "cwd": "/repo", "raw": "command -v unseen-tool"},
            {"index": 2, "cwd": "/repo", "raw": "bash -n -- unseen.sh"},
            {"index": 3, "cwd": "/repo", "raw": "command -v --"}
        ],
    });

    let (code, stdout, stderr) = run_checker(&path, &request.to_string());

    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let envelope: VerdictEnvelope =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    envelope
        .validate_against("m:c", 4)
        .unwrap_or_else(|e| panic!("{e}: {stdout}"));
    let verdict = envelope.result;
    assert_eq!(verdict.verdict, VerdictKind::Ask, "{stdout}");
    let commands: Vec<_> = verdict
        .commands
        .iter()
        .map(|cmd| (cmd.index, cmd.verdict, cmd.rule_id.as_deref()))
        .collect();
    assert_eq!(
        commands,
        [
            (0, VerdictKind::Allow, Some("bash/syntax-check")),
            (1, VerdictKind::Allow, Some("command/lookup")),
            (2, VerdictKind::Ask, None),
            (3, VerdictKind::Ask, None),
        ],
        "{stdout}"
    );
}

// verifies the trailing-input hardening on the exact public surface: the letter
// is valid, only the config text carries junk after the first JSON value.
#[test]
fn binary_rejects_trailing_config_input_with_exit_2() {
    const VALID_LETTER: &str = r#"{"version":1,"invocation":{"id":"p","sessionID":"p"},"action":"shell","commands":[{"index":0,"cwd":"/repo","raw":"git push"}]}"#;
    const VALID_CONFIG: &str = r#"{ "version": 4, "defaults": { "action": "ask", "redirectPolicy": "no-redirects" }, "redirectPolicies": {}, "profiles": [] }"#;
    for (name, suffix) in [
        ("trailing second object", r#" {"x":1}"#),
        ("trailing scalar", " 42"),
        ("trailing garbage", "\n{oops"),
    ] {
        let path = probe_path(
            &format!("trailing-binary-{name}"),
            &format!("{VALID_CONFIG}{suffix}"),
        );
        let (code, stdout, stderr) = run_checker(&path, VALID_LETTER);
        assert_eq!(code, 2, "{name} must exit 2 (stderr: {stderr})");
        assert!(
            stdout.is_empty(),
            "{name} must print nothing on stdout: {stdout:?}"
        );
        assert!(
            stderr.contains("config invalid"),
            "{name} must diagnose config invalid: {stderr}"
        );
        let _ = std::fs::remove_file(&path);
    }
    // the clean config keeps exit 0 with a verdict on stdout
    let clean = probe_path("trailing-binary-clean", VALID_CONFIG);
    let (code, stdout, stderr) = run_checker(&clean, VALID_LETTER);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("\"verdict\""),
        "clean config must produce a verdict on stdout: {stdout:?}{stderr}"
    );
    assert_eq!(stderr, "");
    let _ = std::fs::remove_file(&clean);
}

// ── Required configuration v4 root fields ──────────────────────────────────
//
// The authoritative docs contract makes the root fields `defaults`,
// `redirectPolicies`, and `profiles` required (Config.required) along with
// the `defaults` members `action` and `redirectPolicy` (Defaults.required);
// only `limits` defaulting is allowed. Omission must fail at the parse
// boundary, before any command is evaluated. The fixtures below isolate
// omission of required fields and a complete minimal configuration.

/// Every required root field except
/// `defaults` is present, so the only fault is the fail-open omission.
const DOCS_FAIL_OPEN_OMITTED_DEFAULTS: &str = r#"{
  "version": 4,
  "redirectPolicies": {
    "no-redirects": {
      "redirects": { "none": true },
      "paths": { "none": true }
    }
  },
  "profiles": []
}"#;

/// A minimal valid fixture: every required root field and
/// `defaults` member present, one echo allow rule.
const DOCS_MINIMAL_CONFIG: &str = r#"{
  "version": 4,
  "defaults": {
    "action": "ask",
    "redirectPolicy": "no-redirects"
  },
  "redirectPolicies": {
    "no-redirects": {
      "redirects": { "none": true },
      "paths": { "none": true }
    }
  },
  "profiles": [
    {
      "id": "echo",
      "executables": ["echo"],
      "options": {},
      "analyzer": "generic-v1",
      "rules": [
        {
          "id": "echo/allow-empty",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": [] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "none": true },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;

const ECHO_LETTER: &str = r#"{"version":1,"invocation":{"id":"p","sessionID":"p"},"action":"shell","commands":[{"index":0,"cwd":"/repo","raw":"echo"}]}"#;

const PUSH_LETTER: &str = r#"{"version":1,"invocation":{"id":"p","sessionID":"p"},"action":"shell","commands":[{"index":0,"cwd":"/repo","raw":"git push"}]}"#;

/// The docs `Config/fail-open-omitted-defaults` fixture must exit 2 with
/// empty stdout through the real binary. The letter carries a real command:
/// had the config deserialized through synthesized fail-open defaults, the
/// command would evaluate and print a verdict on stdout — an empty stdout
/// plus the missing-field diagnosis proves the rejection happened at the
/// parse boundary, before command evaluation.
#[test]
fn binary_rejects_fail_open_omitted_defaults_before_evaluation() {
    let path = probe_path(
        "fail-open-omitted-defaults",
        DOCS_FAIL_OPEN_OMITTED_DEFAULTS,
    );
    let (code, stdout, stderr) = run_checker(&path, PUSH_LETTER);
    assert_eq!(code, 2, "omitted defaults must exit 2 (stderr: {stderr})");
    assert!(
        stdout.is_empty(),
        "omitted defaults must never print a verdict: {stdout:?}"
    );
    assert!(
        stderr.contains("config invalid: schema: missing field `defaults`"),
        "omitted defaults must be diagnosed at the schema parse boundary: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

/// The docs minimal valid Config fixture continues to load and, through the
/// real binary, evaluates its echo allow rule to an Allow verdict.
#[test]
fn minimal_docs_config_still_loads_and_evaluates() {
    let path = probe_path("minimal-docs-config", DOCS_MINIMAL_CONFIG);
    let cfg = load_path(&path).unwrap_or_else(|e| panic!("docs minimal config must load: {e}"));
    assert_eq!(
        evaluate(&cfg, &letter("echo")).verdict,
        VerdictKind::Allow,
        "the echo allow rule must hold"
    );
    let (code, stdout, stderr) = run_checker(&path, ECHO_LETTER);
    assert_eq!(code, 0, "binary must succeed (stderr: {stderr})");
    assert!(
        stdout.contains("\"verdict\"") && stdout.contains("allow"),
        "binary must produce the allow verdict on stdout: {stdout:?}"
    );
    assert_eq!(stderr, "");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn remainder_dto_probe_accepts_canonical_forms() {
    // canonical `{"none": true}`: the bare prefix allows; any argument beyond
    // the closure asks (proving the remainder semantics, not route effects).
    let none_path = probe_path("none-canonical", &probe_config(r#"{ "none": true }"#));
    let none_cfg =
        load_path(&none_path).unwrap_or_else(|e| panic!("canonical none must load: {e}"));
    assert_eq!(
        evaluate(&none_cfg, &letter("git push")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&none_cfg, &letter("git push origin")).verdict,
        VerdictKind::Ask,
        "arguments beyond the none closure never allow"
    );

    // canonical `{"each": {"oneOf": [...]}}`: members allow, non-members ask.
    let one_of_path = probe_path(
        "each-one-of",
        &probe_config(r#"{ "each": { "oneOf": ["origin", "main"] } }"#),
    );
    let one_of_cfg =
        load_path(&one_of_path).unwrap_or_else(|e| panic!("canonical each-oneOf must load: {e}"));
    assert_eq!(
        evaluate(&one_of_cfg, &letter("git push origin main")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&one_of_cfg, &letter("git push unknown")).verdict,
        VerdictKind::Ask,
        "remainder tokens outside the oneOf member list never allow"
    );

    // canonical `{"each": {"path": {"within": ...}}}` (absolute lexical path
    // root): lexical paths under the root allow, anything outside asks.
    let within_path = probe_path(
        "each-path-within",
        &probe_config(r#"{ "each": { "path": { "within": "/repo" } } }"#),
    );
    let within_cfg =
        load_path(&within_path).unwrap_or_else(|e| panic!("canonical each-path must load: {e}"));
    assert_eq!(
        evaluate(&within_cfg, &letter_cwd("git push README.md", "/repo")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&within_cfg, &letter_cwd("git push /etc/passwd", "/repo")).verdict,
        VerdictKind::Ask,
        "paths outside the within root never allow"
    );

    for p in [&none_path, &one_of_path, &within_path] {
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn remainder_dto_probe_rejects_non_canonical_forms() {
    for (name, remainder_value) in [
        // nested externally tagged forms (docs fixtures RemainderPolicy/
        // nested-serde-none.json, OptionValueCoverage/nested-serde-each.json)
        ("none-nested", r#"{ "none": { "none": true } }"#),
        ("each-nested", r#"{ "each": { "each": { "any": true } } }"#),
        // mixed union arms
        ("mixed", r#"{ "none": true, "each": { "any": true } }"#),
        // not-the-closed-form values and unknown forms
        ("false-none", r#"{ "none": false }"#),
        ("unknown", r#"{ "any": true }"#),
        // the interim v0.3.0 `exact-member` and bare `within` alias forms are
        // not part of the closed contract
        ("exact-alias", r#"{ "each": { "exact": ["origin"] } }"#),
        ("within-alias", r#"{ "each": { "within": "/repo" } }"#),
        // oneOf alternatives must be unique
        (
            "one-of-duplicates",
            r#"{ "each": { "oneOf": ["origin", "origin"] } }"#,
        ),
    ] {
        let path = probe_path(name, &probe_config(remainder_value));
        let err = load_path(&path)
            .err()
            .unwrap_or_else(|| panic!("{name} probe must not parse"));
        assert!(
            err.contains("config invalid"),
            "{name} probe must fail during config parsing: {err}"
        );
        let _ = std::fs::remove_file(&path);
    }
}

// ── Option-value coverage + fixed arity (issue 32 matching probes) ─────────

/// A cargo-profile allow probe: one value option covered by a closed
/// selector plus an optional fixed arity-two rename option. Set
/// `name_values` to inject the coverage selector; `name_decl` and
/// `option_id` select the declaration.
fn option_probe_config(
    option_id: &str,
    decl: &str,
    values: &str,
    required: bool,
    repeatable: bool,
    rename_values: Option<&str>,
) -> String {
    let rename_entry = rename_values
        .map(|v| format!(r#", {{ "option": "rename", "required": false, "repeatable": false, "values": {v} }}"#))
        .unwrap_or_default();
    format!(
        r#"{{
  "version": 4,
  "defaults": {{ "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "cargo",
      "executables": ["cargo"],
      "options": {{
        {decl},
        "rename": {{ "aliases": ["--rename"], "arity": 2 }}
      }},
      "rules": [
        {{
          "id": "cargo/allow-init", "action": "allow",
          "match": {{
            "classification": "complete",
            "arguments": {{ "exact": ["init"] }},
            "options": {{ "allowed": [
              {{ "option": "{option_id}", "required": {required}, "repeatable": {repeatable}, "values": {values} }}
              {rename_entry}
            ] }},
            "environment": {{ "none": true }},
            "paths": {{ "none": true }},
            "facts": {{ "none": true }},
            "nestedParts": {{ "none": true }}
          }},
          "redirectPolicy": {{ "mode": "replace", "policies": ["no-redirects"] }}
        }}
      ]
    }}
  ]
}}"#
    )
}

const NAME_DECL: &str = r#""name": { "aliases": ["--name"], "arity": 1 }"#;
const FILE_DECL: &str = r#""file": { "aliases": ["--file"], "arity": 1 }"#;
const FILE_INLINE_DECL: &str = r#""file": { "aliases": ["--file"], "arity": 1, "inline": true }"#;

#[test]
fn option_value_selectors_cover_closed_arms() {
    // `any` covers one complete literal value
    let cfg = load_str(&option_probe_config(
        "name",
        NAME_DECL,
        r#"{ "each": { "any": true } }"#,
        false,
        true,
        None,
    ))
    .expect("any probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name one")).verdict,
        VerdictKind::Allow
    );

    // `oneOf` covers a listed literal only
    let cfg = load_str(&option_probe_config(
        "name",
        NAME_DECL,
        r#"{ "each": { "oneOf": ["one"] } }"#,
        false,
        true,
        None,
    ))
    .expect("oneOf probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name one")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name two")).verdict,
        VerdictKind::Ask,
        "a oneOf non-member never allows"
    );

    // whole-value `re2-v1` regex: matches the entire value, never a substring
    let cfg = load_str(&option_probe_config(
        "name",
        NAME_DECL,
        r#"{ "each": { "regex": "[a-z]+" } }"#,
        false,
        true,
        None,
    ))
    .expect("regex probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name abc")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name abc1")).verdict,
        VerdictKind::Ask,
        "regex selectors match whole values, not substrings"
    );

    // lexical `path` selector with component-boundary containment (a `file`
    // option carries path-like values)
    let cfg = load_str(&option_probe_config(
        "file",
        FILE_DECL,
        r#"{ "each": { "path": { "within": "/work/repo" } } }"#,
        false,
        true,
        None,
    ))
    .expect("path probe config must load");
    assert_eq!(
        evaluate(
            &cfg,
            &letter_cwd("cargo init --file /work/repo/src", "/repo")
        )
        .verdict,
        VerdictKind::Allow
    );
    // `/work/repo2` is NOT within `/work/repo` (component boundary)
    assert_eq!(
        evaluate(
            &cfg,
            &letter_cwd("cargo init --file /work/repo2/src", "/repo")
        )
        .verdict,
        VerdictKind::Ask
    );
}

#[test]
fn repeated_occurrences_and_each_coverage() {
    // two `--file` occurrences, one selector, both values must satisfy it
    let cfg = load_str(&option_probe_config(
        "file",
        FILE_DECL,
        r#"{ "each": { "oneOf": ["a", "b"] } }"#,
        false,
        true,
        None,
    ))
    .expect("each probe config must load");
    // repeated occurrences are individual-covered; an uncovered value fails
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init --file a --file b", "/repo")).verdict,
        VerdictKind::Allow
    );
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init --file a --file x", "/repo")).verdict,
        VerdictKind::Ask,
        "one uncovered value prevents the allow — no first-or-last acting"
    );

    // `repeatable: false` rejects the second occurrence for positive arity
    let cfg = load_str(&option_probe_config(
        "file",
        FILE_DECL,
        r#"{ "each": { "oneOf": ["a", "b"] } }"#,
        false,
        false,
        None,
    ))
    .expect("repeatable probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init --file a --file b", "/repo")).verdict,
        VerdictKind::Ask,
        "option-not-repeatable: occurrences are never collapsed"
    );
}

#[test]
fn fixed_arity_probes() {
    // missing value for a declared arity-one option is invalid evidence —
    // the arity-two rename probe (issue 32 red test "cargo init --name")
    let cfg = load_str(&option_probe_config(
        "name",
        NAME_DECL,
        r#"{ "each": { "any": true } }"#,
        false,
        true,
        None,
    ))
    .expect("arity probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("cargo init --name")).verdict,
        VerdictKind::Ask,
        "an option value that is never supplied is invalid evidence"
    );

    // byPosition: the rename option consumes exactly two tokens; selectors
    // apply per ordinal (this is the fixed-arity rename probe)
    let cfg = load_str(&option_probe_config(
        "name",
        NAME_DECL,
        r#"{ "each": { "any": true } }"#,
        false,
        true,
        Some(
            r#"{ "byPosition": [ { "oneOf": ["old"] }, { "path": { "within": "/work/project" } } ] }"#,
        ),
    ))
    .expect("byPosition probe config must load");
    assert_eq!(
        evaluate(
            &cfg,
            &letter_cwd("cargo init --rename old /work/project/new", "/repo")
        )
        .verdict,
        VerdictKind::Allow
    );
    // swapped ordinals do not satisfy the positional selectors
    assert_eq!(
        evaluate(
            &cfg,
            &letter_cwd("cargo init --rename new /work/project/old", "/repo")
        )
        .verdict,
        VerdictKind::Ask
    );
    // arity two: only one value supplied — invalid, never a variable read
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init --rename old", "/repo")).verdict,
        VerdictKind::Ask
    );
    // an inline `--rename=x` is rejected: the option never declared inline
    assert_eq!(
        evaluate(
            &cfg,
            &letter_cwd("cargo init --rename=x /work/project/new", "/repo")
        )
        .verdict,
        VerdictKind::Ask
    );
}

// ── Review regressions: fail-closed option parsing and path coordinates ─────

/// `rm -rf /` with a policy that allows `-r`/`-f` but no positional arguments
/// must never allow: the cluster is one argv token and the argument `/`
/// stays an uncovered positional (historical bug: the cluster swallowed the
/// following argv token, a fail-open allow).
#[test]
fn short_option_cluster_never_swallows_the_argument() {
    let config = r#"
{
  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "rm", "executables": ["rm"],
      "options": { "recursive": { "aliases": ["-r"], "arity": 0 }, "force": { "aliases": ["-f"], "arity": 0 } },
      "rules": [
        {
          "id": "rm/allow-recursive-force", "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": [] },
            "options": { "allowed": [
              { "option": "recursive", "required": false, "repeatable": false },
              { "option": "force", "required": false, "repeatable": false }
            ] },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "none": true },
            "nestedParts": { "none": true }
          },
          "redirectPolicy": { "mode": "replace", "policies": ["no-redirects"] }
        }
      ]
    }
  ]
}"#;
    let cfg = load_str(config).expect("cluster probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("rm -rf /")).verdict,
        VerdictKind::Ask,
        "the `/` argument stays an uncovered positional — no fail-open allow"
    );
    assert_eq!(
        evaluate(&cfg, &letter("rm -r -f /")).verdict,
        VerdictKind::Ask
    );
    assert_eq!(
        evaluate(&cfg, &letter("rm -rf")).verdict,
        VerdictKind::Allow,
        "the flag-only cluster still allows"
    );
}

/// `{index, remainder: true}` path sources select the positionals from the
/// index onwards (inclusive) — not every positional (historical bug: the
/// index was ignored).
#[test]
fn remainder_path_source_selects_from_the_index() {
    let config = |index: u32| {
        format!(
            r#"
{{
  "version": 4,
  "defaults": {{ "action": "ask", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "cargo", "executables": ["cargo"],
      "options": {{}},
      "pathSources": [{{ "argument": {{ "index": {index}, "remainder": true }} }}],
      "rules": [
        {{
          "id": "cargo/allow-init-a", "action": "allow",
          "match": {{
            "classification": "complete",
            "arguments": {{ "exact": ["init", "a"] }},
            "options": {{ "none": true }},
            "environment": {{ "none": true }},
            "paths": {{ "none": true }},
            "facts": {{ "none": true }},
            "nestedParts": {{ "none": true }}
          }},
          "redirectPolicy": {{ "mode": "replace", "policies": ["no-redirects"] }}
        }}
      ]
    }}
  ]
}}"#
        )
    };
    // positionals of `cargo init a` are [init(0), a(1)]: with `{index: 2,
    // remainder: true}` no coordinate may be produced → paths none holds
    let cfg = load_str(&config(2)).expect("remainder probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init a", "/repo")).verdict,
        VerdictKind::Allow,
        "indices below the remaindes start stay unselected"
    );
    // with `{index: 1, remainder: true}` the index-1 positional exists and
    // the `{ "none": true }` paths policy can no longer allow
    let cfg = load_str(&config(1)).expect("remainder probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("cargo init a", "/repo")).verdict,
        VerdictKind::Ask,
        "the coordinate is produced from the bound index onwards"
    );
}

// ── Review round 3 regressions ──────────────────────────────────────────────

/// Ask/deny path predicates respect the entry's lexical policy: a deny rule
/// over `paths.any [{ within: "/home" }]` must fire only when the recorded
/// path coordinate text actually lies within the root. The `exact` and
/// `outside` arms, unresolvable (non-literal) paths, and the `paths.all`
/// universal form behave accordingly.
#[test]
fn ask_deny_path_predicates_apply_lexical_policy() {
    let config = |list_kind: &str, policy_arm: &str, root: &str| {
        format!(
            r#"
{{
  "version": 4,
  "defaults": {{ "action": "ask", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "rm", "executables": ["rm"],
      "options": {{}},
      "pathSources": [{{ "argument": {{ "index": 0, "remainder": true }} }}],
      "rules": [
        {{
          "id": "rm/deny-protected", "action": "deny",
          "message": "protected path",
          "match": {{
            "arguments": {{ "prefix": [] }},
            "paths": {{ "{list_kind}": [{{ "coordinate": {{ "argument": {{ "index": 0, "remainder": true }} }}, "{policy_arm}": "{root}" }}] }}
          }}
        }}
      ]
    }}
  ]
}}"#
        )
    };
    let cfg = load_str(&config("any", "within", "/home/denied"))
        .expect("path predicate probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x", "/repo")).verdict,
        VerdictKind::Deny,
        "a coordinate inside the within-root fires the deny"
    );
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /etc/hosts", "/repo")).verdict,
        VerdictKind::Ask,
        "the same coordinate tag outside the within-root never fires deny"
    );

    // `exact` (normalized): the deny fires only at the exact path
    let cfg =
        load_str(&config("any", "exact", "/home/denied/x")).expect("exact probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x", "/repo")).verdict,
        VerdictKind::Deny
    );
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x2", "/repo")).verdict,
        VerdictKind::Ask
    );

    // `outside`: the deny fires only outside the root
    let cfg = load_str(&config("any", "outside", "/etc")).expect("outside probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x", "/repo")).verdict,
        VerdictKind::Deny
    );
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /etc/hosts", "/repo")).verdict,
        VerdictKind::Ask
    );

    // an unresolvable path (active expansion) is never a literal the lexical
    // policy can compare against: the deny stays silent
    let cfg = load_str(&config("any", "within", "/home/denied"))
        .expect("unresolved probe config must load");
    let v = evaluate(&cfg, &letter_cwd("rm $HOME/x", "/repo"));
    assert_eq!(v.verdict, VerdictKind::Ask);
    // the deny rule was evaluated but not matched-equal: no deny vote recorded
    let facts = run_facts(&v);
    assert!(
        facts["matched"]
            .as_array()
            .unwrap()
            .iter()
            .all(|id| id.as_str().unwrap() != "rm/deny-protected"),
        "an unresolvable path must not activate the lexical deny rule: {facts}"
    );

    // `paths.all` requires EVERY coordinate to satisfy its entry: one
    // in-policy coordinate plus one out-of-policy never fires
    let cfg =
        load_str(&config("all", "within", "/home/denied")).expect("all probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x", "/repo")).verdict,
        VerdictKind::Deny,
        "a single covered coordinate satisfies an all-policy"
    );
    assert_eq!(
        evaluate(&cfg, &letter_cwd("rm /home/denied/x /etc/hosts", "/repo")).verdict,
        VerdictKind::Ask,
        "the uncovered second coordinate suppresses the deny"
    );

    // an `ask` rule under a deny default only records when its own policy holds
    let ask_config = config("any", "within", "/etc").replace(
        r#""action": "deny", "message": "protected path""#,
        r#""action": "ask", "message": "asked path""#,
    );
    let cfg = load_str(&ask_config).expect("ask probe config must load");
    let facts = run_facts(&evaluate(&cfg, &letter_cwd("rm /etc/hosts", "/repo")));
    assert!(
        facts["matched"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id.as_str().unwrap() == "rm/deny-protected"),
        "the ask rule fires (and votes) when its path policy holds: {facts}"
    );
    let facts = run_facts(&evaluate(&cfg, &letter_cwd("rm /home/x", "/repo")));
    assert!(
        facts["matched"]
            .as_array()
            .unwrap()
            .iter()
            .all(|id| id.as_str().unwrap() != "rm/deny-protected"),
        "the ask rule stays silent outside its path policy: {facts}"
    );
}

/// A schema-accepted trailing-slash exact root equals the slashless root
/// through a real rule evaluation: both spellings cover the same coordinate.
#[test]
fn trailing_slash_exact_root_matches_normalized() {
    let config = |root: &str| {
        format!(
            r#"
{{
  "version": 4,
  "defaults": {{ "action": "ask", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "cargo", "executables": ["cargo"],
      "options": {{ "file": {{ "aliases": ["--file"], "arity": 1 }} }},
      "pathSources": [{{ "optionValue": {{ "option": "file", "valueOrdinal": 1 }} }}],
      "rules": [
        {{
          "id": "cargo/allow-init", "action": "allow",
          "match": {{
            "classification": "complete",
            "arguments": {{ "exact": ["init"] }},
            "options": {{ "allowed": [{{ "option": "file", "required": false, "repeatable": false,
              "values": {{ "each": {{ "any": true }} }} }}] }},
            "environment": {{ "none": true }},
            "paths": {{ "all": [{{ "coordinate": {{ "optionValue": {{ "option": "file", "valueOrdinal": 1 }} }}, "exact": "{root}" }}] }},
            "facts": {{ "none": true }}, "nestedParts": {{ "none": true }}
          }},
          "redirectPolicy": {{ "mode": "replace", "policies": ["no-redirects"] }}
        }}
      ]
    }}
  ]
}}"#
        )
    };
    // the slashless candidate matches both exact spellings
    for root in ["/work/repo/file", "/work/repo/file/"] {
        let cfg = load_str(&config(root))
            .unwrap_or_else(|e| panic!("exact {root} config must load: {e}"));
        assert_eq!(
            evaluate(&cfg, &letter_cwd("cargo init --file file", "/work/repo")).verdict,
            VerdictKind::Allow,
            "--file file under cwd /work/repo is /work/repo/file: exact {root} covers it"
        );
    }
}

/// The environment path coordinate produces only the occurrences it names
/// (1-based assignment ordinals).
#[test]
fn environment_coordinate_produces_selected_occurrences() {
    // paths { none: true } with an allow rule: any produced coordinate
    // blocks the allow, so the verdict shows which assignments were selected
    let config = |occurrence_json: &str| {
        format!(
            r#"
{{
  "version": 4,
  "defaults": {{ "action": "ask", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "echo", "executables": ["echo"],
      "options": {{}},
      "pathSources": [{{ "environment": {{ "occurrence": {occurrence_json} }} }}],
      "rules": [
        {{
          "id": "echo/allow", "action": "allow",
          "match": {{
            "classification": "complete", "arguments": {{ "exact": [] }},
            "options": {{ "none": true }},
            "environment": {{ "all": [
              {{ "name": "A", "prefix": true, "occurrence": "all" }},
              {{ "name": "B", "prefix": true, "occurrence": "all" }}
            ] }},
            "paths": {{ "none": true }},
            "facts": {{ "none": true }}, "nestedParts": {{ "none": true }}
          }},
          "redirectPolicy": {{ "mode": "replace", "policies": ["no-redirects"] }}
        }}
      ]
    }}
  ]
}}"#
        )
    };
    // one assignment (`B`): occurrence 2 selects nothing → allow; occurrence
    // 1 selects it → blocked by paths { none: true }
    let unselected = load_str(&config("2")).expect("env probe (2) config must load");
    assert_eq!(
        evaluate(&unselected, &letter("B=1 echo")).verdict,
        VerdictKind::Allow,
        "occurrence 2 does not select assignment ordinal 1"
    );
    let selected = load_str(&config("1")).expect("env probe (1) config must load");
    assert_eq!(
        evaluate(&selected, &letter("B=1 echo")).verdict,
        VerdictKind::Ask,
        "occurrence 1 selects the assignment ordinal 1"
    );
    // occurrence-less coordinate selects every assignment
    let every = load_str(&config("\"all\"")).expect("env probe (all) config must load");
    assert_eq!(
        evaluate(&every, &letter("B=1 echo")).verdict,
        VerdictKind::Ask
    );
    // the object coordinate form carries the selector end-to-end
    let two = load_str(&config("2")).expect("env probe (2) config must load");
    assert_eq!(
        evaluate(&two, &letter("A=1 B=2 echo")).verdict,
        VerdictKind::Ask,
        "the second assignment is selected by the occurrence-2 selector"
    );
} // selector per canonical option; the existential test is ∃ occurrence × value.
// The empty value arrives as an *inline* form (`--message=`, declared
// `inline: true`), because an empty argument token is dropped by the parser.
#[test]
fn options_values_predicate_uses_closed_token_selector() {
    let config = r#"
{
  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "cargo",
      "executables": ["cargo"],
      "options": {
        "message": { "aliases": ["--message"], "arity": 1, "inline": true }
      },
      "rules": [
        {
          "id": "cargo/deny-empty", "action": "deny",
          "message": "empty commit message is forbidden",
          "match": {
            "arguments": { "prefix": ["commit"] },
            "options": { "values": { "message": { "regex": "" } } }
          }
        }
      ]
    }
  ]
}"#;
    let cfg = load_str(config).expect("predicate probe config must load");
    assert_eq!(
        evaluate(&cfg, &letter("cargo commit --message=")).verdict,
        VerdictKind::Deny,
        "an empty inline value whole-matches the empty regex"
    );
    assert_eq!(
        evaluate(&cfg, &letter("cargo commit --message=fix")).verdict,
        VerdictKind::Ask,
        "a non-matching value keeps the deny rule unselected"
    );
}

/// Through the real binary with a temporary standalone config: the exact
/// red/green probe battery from issue 32 (fixed arity, repeated `--file`,
/// inline arity one, `each` coverage).
#[test]
fn binary_option_probes_exit_with_verdicts() {
    let config = option_probe_config(
        "file",
        FILE_INLINE_DECL,
        r#"{ "each": { "oneOf": ["a", "b"] } }"#,
        false,
        true,
        None,
    );
    let config_path = probe_path("option-binary-probe", &config);
    for (raw, expected) in [
        // inline arity-one value covered by `each`
        ("cargo init --file=a", "allow"),
        ("cargo init --file a", "allow"),
        ("cargo init --file b --file a", "allow"),
        ("cargo init --file x", "ask"),
        ("cargo init --file", "ask"),
    ] {
        let raw_letter = format!(
            r#"{{"version":1,"invocation":{{"id":"p","sessionID":"p"}},"action":"shell","commands":[{{"index":0,"raw":"{raw}","cwd":"/repo"}}]}}"#
        );
        let (code, stdout, stderr) = run_checker(&config_path, &raw_letter);
        assert_eq!(code, 0, "{raw} must exit 0: {stderr}");
        assert!(
            stdout.contains(&format!("\"verdict\": \"{expected}\""))
                || stdout.contains(&format!("\"verdict\":\"{expected}\"")),
            "{raw} must be {expected}: {stdout}"
        );
    }
    let _ = std::fs::remove_file(&config_path);
}

// ── Issue #41: nested-part selectors on the public wire ─────────────────────
//
// The only parent shape carrying nested evidence is `xargs`: the xargs-v1
// analyzer relabels its operand child as `analyzer-command` with a
// per-child reduced verdict. Substitution and wrapper children join the
// aggregate as siblings, so xargs probes are the honest end-to-end
// exercise of the nested-part selectors.

/// A minimal configuration v4 loads and its echo allow fires on the real pipeline.
#[test]
fn config_v4_minimal_fixture_control() {
    const MINIMAL: &str = r#"{
  "version": 4,
  "defaults": {
    "action": "ask",
    "redirectPolicy": "no-redirects"
  },
  "redirectPolicies": {
    "no-redirects": {
      "redirects": { "none": true },
      "paths": { "none": true }
    }
  },
  "profiles": [
    {
      "id": "echo",
      "executables": ["echo"],
      "options": {},
      "analyzer": "generic-v1",
      "rules": [
        {
          "id": "echo/allow-empty",
          "action": "allow",
          "match": {
            "classification": "complete",
            "arguments": { "exact": [] },
            "options": { "none": true },
            "environment": { "none": true },
            "paths": { "none": true },
            "facts": { "none": true },
            "nestedParts": { "none": true }
          }
        }
      ]
    }
  ]
}"#;
    assert_eq!(run(MINIMAL, "echo").verdict, VerdictKind::Allow);
}

/// Probe config: the xargs profile carries one allow rule whose
/// `nestedParts.all` coverage holds the authoritative
/// `NestedPartPolicy/complete.json` body verbatim, and one ask rule whose
/// `nestedParts.any` holds `probe_entry` verbatim with message
/// `PROBE:<name>`. The `rm-safe` profile is declared for the closed
/// reference cross-check; its rules stay empty so child verdicts reduce to
/// the default ask and every probe verdict is attributable to the parent's
/// nested matcher alone.
fn nested_probe_config(probe_name: &str, probe_entry: &str) -> String {
    format!(
        r#"{{
  "version": 4,
  "defaults": {{ "action": "ask", "message": "No approved command profile matched.", "redirectPolicy": "no-redirects" }},
  "redirectPolicies": {{ "no-redirects": {{ "redirects": {{ "none": true }}, "paths": {{ "none": true }} }} }},
  "profiles": [
    {{
      "id": "xargs",
      "executables": ["xargs"],
      "options": {{}},
      "analyzer": "xargs-v1",
      "rules": [
        {{
          "id": "xargs/allow-probe", "action": "allow",
          "match": {{
            "classification": "complete",
            "arguments": {{ "exact": [] }},
            "options": {{ "none": true }}, "environment": {{ "none": true }},
            "paths": {{ "none": true }}, "facts": {{ "none": true }},
            "nestedParts": {{ "all": [
              {{ "relation": "analyzer-command", "occurrence": 1, "profile": "rm-safe",
                 "classification": "complete", "verdict": "ask" }}
            ] }}
          }}
        }},
        {{
          "id": "probe/{probe_name}", "action": "ask",
          "message": "PROBE:{probe_name}",
          "match": {{ "nestedParts": {{ "any": [{probe_entry}] }} }}
        }}
      ]
    }},
    {{
      "id": "rm-safe",
      "executables": ["rm"],
      "options": {{}},
      "analyzer": "generic-v1",
      "rules": []
    }}
  ]
}}"#
    )
}

/// The authoritative rm-safe arm fitted to the engine's xargs child:
/// analyzer-command relation, ordinal 1, selected profile, opaque evidence,
/// reduced ask verdict (the rm-safe profile declares no rules).
const RM_SAFE_ENTRY: &str = r#"{ "relation": "analyzer-command", "occurrence": 1,
    "profile": "rm-safe", "classification": "opaque", "verdict": "ask" }"#;

/// The literal-none arm for unprofiled xargs children.
const UNPROFILED_ENTRY: &str = r#"{ "relation": "analyzer-command", "occurrence": 1,
    "profile": "none", "classification": "opaque", "verdict": "ask" }"#;

fn probe(raw: &str, name: &str, entry: &str) -> Verdict {
    run(&nested_probe_config(name, entry), raw)
}

fn probe_message_contains(v: &Verdict, needle: &str) -> bool {
    v.message.as_deref().unwrap_or_default().contains(needle)
}

/// The authoritative fixtures pass through the real loader and evaluate on
/// the real pipeline: the `NestedPartPolicy/complete.json` body sits
/// verbatim in the allow rule's coverage (parse acceptance, closed
/// references resolve), and the `NestedPartsMatcher/any` shape fires on
/// the matching parent part.
#[test]
fn nested_part_fixtures_load_and_evaluate() {
    let v = probe("xargs rm -rf /", "rm-safe-child", RM_SAFE_ENTRY);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(
        probe_message_contains(&v, "PROBE:rm-safe-child"),
        "the full rm-safe selector must fire on the matching child: {:?}",
        v.message
    );
}

/// Fail-closed by dimension: every mismatching selector keeps the probe
/// rule silent, so only the bare default ask survives.
#[test]
fn nested_part_mismatched_selectors_stay_silent() {
    // verdict mismatch: the child reduces to ask, the selector demands deny
    let deny_verdict = RM_SAFE_ENTRY.replace(r#""verdict": "ask""#, r#""verdict": "deny""#);
    let v = probe("xargs rm -rf /", "deny-verdict", &deny_verdict);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(!probe_message_contains(&v, "PROBE:"));

    // profile mismatch: the rm child is selected into rm-safe, not none
    let v = probe("xargs rm -rf /", "none-on-profiled", UNPROFILED_ENTRY);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(!probe_message_contains(&v, "PROBE:"));

    // relation mismatch: the xargs child is analyzer-command, not chain
    let chain = RM_SAFE_ENTRY.replace(
        r#""relation": "analyzer-command""#,
        r#""relation": "chain""#,
    );
    let v = probe("xargs rm -rf /", "chain-relation", &chain);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(!probe_message_contains(&v, "PROBE:"));

    // classification mismatch: the xargs child is opaque, never complete
    let complete = RM_SAFE_ENTRY.replace(
        r#""classification": "opaque""#,
        r#""classification": "complete""#,
    );
    let v = probe("xargs rm -rf /", "complete-classification", &complete);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(!probe_message_contains(&v, "PROBE:"));
}

/// The literal `none` profile covers unprofiled xargs children, and the
/// occurrence ordinal is exact: a selector for ordinal 2 stays silent when
/// the child carries ordinal 1.
#[test]
fn nested_part_none_profile_and_ordinal() {
    let v = probe("xargs cat notes", "none-child", UNPROFILED_ENTRY);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(
        probe_message_contains(&v, "PROBE:none-child"),
        "the none profile must cover the unprofiled child: {:?}",
        v.message
    );

    let second = UNPROFILED_ENTRY.replace(r#""occurrence": 1"#, r#""occurrence": 2"#);
    let v = probe("xargs cat notes", "second-ordinal", &second);
    assert_eq!(v.verdict, VerdictKind::Ask);
    assert!(
        !probe_message_contains(&v, "PROBE:"),
        "ordinal 2 must not match the first child: {:?}",
        v.message
    );
}

/// The authoritative invalid fixture (docs
/// `invalid/NestedPartPolicy/nested-serde-form.json`) — a nested
/// externally tagged relation — fails during config parsing, before any
/// evaluation.
#[test]
fn nested_serde_fixture_rejected_before_evaluation() {
    let invalid = nested_probe_config(
        "nested-serde",
        r#"{ "relation": { "analyzer-command": true }, "occurrence": 1,
             "profile": "rm-safe", "classification": "complete", "verdict": "ask" }"#,
    );
    let mut path = std::env::temp_dir();
    path.push(format!(
        "shell-warden-41-nested-serde-{}.jsonc",
        std::process::id()
    ));
    std::fs::write(&path, &invalid).expect("probe fixture must be writable");
    let err = load_path(&path)
        .err()
        .unwrap_or_else(|| panic!("nested-serde-form probe must not parse"));
    assert!(
        err.contains("config invalid"),
        "must fail during config parsing, before evaluation: {err}"
    );
    let _ = std::fs::remove_file(&path);
}

// ── Verdict v2 wire contract (02-letter-verdict §2.7/§2.8, ADR-0023) ────────

#[test]
fn v3_classification_and_match_follow_the_evidence_state() {
    // complete → static + argv (02 §2.7 mapping table)
    let v = run(SKETCH, "git status");
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["classification"], "static");
    assert_eq!(j["commands"][0]["match"], "argv");

    // supported parameter → parameter + expression (not static argv)
    let v = run(SKETCH, "git log \"$BRANCH\"");
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["classification"], "parameter");
    assert_eq!(j["commands"][0]["match"], "expression");

    // invalid → invalid + raw; the ask floor keeps it ask, and the bare
    // default ask (no ordinary vote) MUST omit ruleId (08 §8.6.4)
    let v = run(SKETCH, "git status --wat");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["classification"], "invalid");
    assert_eq!(j["commands"][0]["match"], "raw");
    assert!(j["commands"][0]["ruleId"].is_null());
    assert_eq!(
        run_facts(&v)["evidence"],
        "invalid",
        "v2 carries the true evidence state"
    );
}

#[test]
fn invalid_evidence_can_emit_ask_and_deny_from_ordinary_rules() {
    // an emitted ask vote on invalid evidence carries the deterministic ruleId
    let cfg = load_str(UTF8_RULES).expect("config must be valid");
    let v = evaluate(&cfg, &letter("git status --wat"));
    assert_eq!(v.verdict, VerdictKind::Ask);
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["ruleId"], "policy/ask-invalid");
    assert_eq!(j["commands"][0]["classification"], "invalid");

    // an ordinary deny rule matching raw text stays dominant on invalid evidence
    let v = run(SKETCH, "git push --force --wat origin main");
    assert_eq!(v.verdict, VerdictKind::Deny);
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["classification"], "invalid");
    assert_eq!(j["commands"][0]["match"], "raw");
    assert_eq!(j["commands"][0]["ruleId"], "git/deny-force-push");
    // deny commands MUST carry ruleId; aggregate deny carries a message
    assert!(v.message.is_some());
}

#[test]
fn empty_command_is_invalid_raw_ask() {
    let v = run(SKETCH, "   ");
    assert_eq!(v.verdict, VerdictKind::Ask);
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["classification"], "invalid");
    assert_eq!(j["commands"][0]["match"], "raw");
    let facts = run_facts(&v);
    assert_eq!(facts["evidence"], "invalid");
    let reasons: Vec<&str> = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"empty-command"), "reasons: {reasons:?}");
}

#[test]
fn diagnostics_are_canonical_sorted_and_anchored() {
    // complete evidence carries the complete anchor (02 §2.8)
    let v = run(SKETCH, "git status");
    let facts = run_facts(&v);
    let reasons: Vec<&str> = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"complete"), "reasons: {reasons:?}");
    assert!(reasons.windows(2).all(|w| w[0] < w[1]), "sorted reasons");
    let matched: Vec<&str> = facts["matched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert!(matched.windows(2).all(|w| w[0] < w[1]), "sorted matched");

    // opaque evidence carries the opaque-expansion anchor
    let v = run(SKETCH, "git log \"$BRANCH\"");
    let facts = run_facts(&v);
    let reasons: Vec<&str> = facts["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert!(
        reasons.contains(&"parameter-expansion"),
        "reasons: {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|r| shell_warden::checker::verdict::is_invalid_cause(r)),
        "opaque evidence must not carry an invalid-cause reason"
    );

    // rejected allow findings collapse to one canonical entry per ruleId with
    // sorted coverage reasons (08 §8.7)
    let v = run(SKETCH, "git log");
    let facts = run_facts(&v);
    let rejected = facts["rejected"].as_array().unwrap();
    assert!(!rejected.is_empty());
    let mut ids: Vec<&str> = rejected
        .iter()
        .map(|e| e["ruleId"].as_str().unwrap())
        .collect();
    let dedup_len = {
        ids.sort();
        ids.dedup();
        ids.len()
    };
    assert_eq!(rejected.len(), dedup_len, "one entry per rejected rule id");
    for entry in rejected {
        let codes: Vec<&str> = entry["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert!(
            codes.windows(2).all(|w| w[0] < w[1]),
            "sorted codes: {codes:?}"
        );
    }
}

const UTF8_RULES: &str = r#"{  "version": 4,
  "defaults": { "action": "ask", "redirectPolicy": "no-redirects" },
  "redirectPolicies": { "no-redirects": { "redirects": { "none": true }, "paths": { "none": true } } },
  "profiles": [
    {
      "id": "git",
      "executables": ["git"],
      "options": {},
      "rules": [
        {
          "id": "policy/ask-invalid",
          "action": "ask",
          "match": { "arguments": { "prefix": ["status"] } }
        },
        {
          "id": "policy/ask-status",
          "action": "ask",
          "match": { "arguments": { "prefix": ["status"] } }
        }
      ]
    }
  ]
}"#;

#[test]
fn rule_id_is_the_utf8_byte_order_smallest_winning_vote() {
    let cfg = load_str(UTF8_RULES).expect("config must be valid");
    // both rules emit ask votes for `git status`; the UTF-8 byte-order smallest
    // wins ("policy/ask-invalid" < "policy/ask-status")
    let v = evaluate(&cfg, &letter("git status"));
    assert_eq!(v.verdict, VerdictKind::Ask);
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["commands"][0]["ruleId"], "policy/ask-invalid");
    let facts = run_facts(&v);
    assert_eq!(
        facts["votes"],
        serde_json::json!(["ask:policy/ask-invalid", "ask:policy/ask-status"]),
        "votes stay in evaluation order"
    );
    // `git fetch origin`: no rule matches — the bare default ask MUST omit
    // ruleId even though the evidence itself is complete (static/argv/ask)
    let v = evaluate(&cfg, &letter("git fetch origin"));
    assert_eq!(v.verdict, VerdictKind::Ask);
    let j = serde_json::to_value(&v).unwrap();
    assert!(j["commands"][0]["ruleId"].is_null());
    assert_eq!(j["commands"][0]["classification"], "static");
    assert_eq!(j["commands"][0]["match"], "argv");
    let facts = run_facts(&v);
    assert_eq!(facts["votes"], serde_json::json!([]));
}
