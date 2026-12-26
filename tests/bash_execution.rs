// https://github.com/agent-guardrails/shell-warden/issues/74
// Only the checker process runs; the shell text is inert letter data.
use serde_json::{Value, json};
use shell_warden::checker::config::load_str;
use shell_warden::checker::evidence::EvidenceState;
use shell_warden::checker::grammar::Relation;
use shell_warden::checker::letter::Letter;
use shell_warden::checker::pipeline::evaluate;
use shell_warden::checker::split::extract;
use shell_warden::checker::verdict::VerdictEnvelope;
use std::io::Write;
use std::process::{Command, Stdio};

const SCRIPT: &str = "/opt/tools/service-cli.sh";
const INVOCATION: &str = "bash /opt/tools/service-cli.sh list-items 123";

fn profile(id: &str, head: &str, arguments: Value) -> Value {
    json!({
        "id": id, "executables": [head], "options": {},
        "rules": [{
            "id": format!("{id}-allow"), "action": "allow",
            "match": {
                "classification": "complete", "arguments": arguments,
                "options": {"none": true}, "environment": {"none": true},
                "paths": {"none": true}, "facts": {"none": true},
                "nestedParts": {"none": true}
            }
        }]
    })
}

fn nested(profile: &str) -> Value {
    json!({"relation": "wrapper", "occurrence": "all", "profile": profile,
           "classification": "complete", "verdict": "allow"})
}

fn wrapper(id: &str, head: &str, arguments: Value, child: &str) -> Value {
    let mut profile = profile(id, head, arguments);
    profile["rules"][0]["match"]["nestedParts"] = json!({"all": [nested(child)]});
    profile
}

fn shell_command(head: &str) -> Value {
    let mut profile = wrapper(head, head, json!({"exact": []}), "probe");
    profile["options"]["command"] = json!({"aliases": ["-c"], "arity": 1});
    profile["rules"][0]["match"]["options"] = json!({"allowed": [
        {"option": "command", "required": true, "repeatable": false,
         "values": {"each": {"oneOf": ["probe"]}}}
    ]});
    profile
}

fn policy() -> Value {
    let mut bash = shell_command("bash");
    bash["executables"] = json!(["bash", "/bin/bash"]);
    let script_mode = wrapper(
        "bash-script",
        "bash",
        json!({"exact": [SCRIPT, "list-items", "123"]}),
        "script",
    );
    bash["rules"]
        .as_array_mut()
        .unwrap()
        .push(script_mode["rules"][0].clone());

    let mut script = profile("script", SCRIPT, json!({"exact": ["list-items", "123"]}));
    script["rules"].as_array_mut().unwrap().push(json!({
        "id": "deny-mutation", "action": "deny", "message": "Read-only operation required.",
        "match": {"arguments": {"containsAny": ["delete-items"]}}
    }));
    let mut blocked = profile("blocked", "blocked", json!({"exact": []}));
    blocked["rules"] = json!([{
        "id": "deny-blocked", "action": "deny", "message": "Use an approved command.",
        "match": {"arguments": {"exact": []}}
    }]);
    json!({
        "version": 4,
        "defaults": {"action": "ask", "redirectPolicy": "no-redirects"},
        "redirectPolicies": {
            "no-redirects": {"redirects": {"none": true}, "paths": {"none": true}}
        },
        "profiles": [
            bash, script, profile("probe", "probe", json!({"exact": []})),
            shell_command("sh"), blocked
        ]
    })
}

fn letter(raw: &str) -> Value {
    json!({
        "version": 1,
        "invocation": {"id": "bash-test", "sessionID": "test", "projectDir": "/repo"},
        "action": "shell", "commands": [{"index": 0, "raw": raw, "cwd": "/repo"}]
    })
}

fn evaluate_letter(config: &Value, input: &Value, count: usize) -> Value {
    let config = load_str(&config.to_string()).expect("valid v4 policy");
    let letter = Letter::from_bytes(input.to_string().as_bytes()).expect("valid test letter");
    let result = VerdictEnvelope::new(evaluate(&config, &letter));
    result
        .validate_against("bash-test", count)
        .expect("valid verdict envelope");
    serde_json::to_value(result).unwrap()["result"].clone()
}

#[track_caller]
fn outcome(config: &Value, raw: &str, expected: &str) -> Value {
    let result = evaluate_letter(config, &letter(raw), 1);
    assert_eq!(result["verdict"], expected, "{raw}: {result}");
    result["commands"][0].clone()
}

#[test]
fn exact_bash_parent_and_script_child_allow_standalone_and_in_chains() {
    let config = policy();

    for raw in [
        INVOCATION,
        "bash -- /opt/tools/service-cli.sh list-items 123",
        "/bin/bash '/opt/tools/service-cli.sh' list-items 123",
        "probe && bash /opt/tools/service-cli.sh list-items 123; probe",
        "probe | bash /opt/tools/service-cli.sh list-items 123",
        "bash /opt/tools/service-cli.sh list-items 123 # comment\nprobe",
    ] {
        outcome(&config, raw, "allow");
    }

    let evaluation = outcome(&config, INVOCATION, "allow");
    assert_eq!(
        evaluation["facts"]["selectedProfiles"],
        json!(["bash", "script"])
    );
    let votes = evaluation["facts"]["votes"].as_array().unwrap();
    assert_eq!(votes.len(), 2);
    for vote in ["allow:bash-script-allow", "allow:script-allow"] {
        assert!(votes.contains(&json!(vote)), "{votes:?}");
    }
}

#[test]
fn canonical_two_profile_fixture_enrolls_only_the_list_operation() {
    let config = serde_json::from_str(include_str!("config_v4/valid/bash-script.json")).unwrap();

    outcome(&config, INVOCATION, "allow");
    outcome(
        &config,
        "bash -- /opt/tools/service-cli.sh list-items 123",
        "allow",
    );
    outcome(
        &config,
        "bash /opt/tools/service-cli.sh -- list-items 123",
        "ask",
    );
    outcome(
        &config,
        "bash /opt/tools/service-cli.sh delete-items 123",
        "ask",
    );
}

#[test]
fn missing_parent_child_or_nested_opt_in_asks() {
    let mut missing_parent_allow = policy();
    missing_parent_allow["profiles"][0]["rules"]
        .as_array_mut()
        .unwrap()
        .pop();

    let mut missing_child_allow = policy();
    missing_child_allow["profiles"][1]["rules"]
        .as_array_mut()
        .unwrap()
        .remove(0);

    let mut missing_nested_coverage = policy();
    missing_nested_coverage["profiles"][0]["rules"][1]["match"]["nestedParts"] =
        json!({"none": true});

    outcome(&missing_parent_allow, INVOCATION, "ask");
    outcome(&missing_child_allow, INVOCATION, "ask");
    outcome(&missing_nested_coverage, INVOCATION, "ask");
    outcome(
        &policy(),
        "/other/bin/bash /opt/tools/service-cli.sh list-items 123",
        "ask",
    );
}

#[test]
fn unsupported_and_uncovered_operands_ask_without_dropping_arguments() {
    let config = policy();

    for raw in [
        "bash /tmp/service-cli.sh list-items 123",
        "bash ./service-cli.sh list-items 123",
        "bash service-cli.sh list-items 123",
        "bash /opt/tools/../tools/service-cli.sh list-items 123",
        "bash /opt//tools/service-cli.sh list-items 123",
        "bash \"$SCRIPT\" list-items 123",
        "bash /opt/tools/service-cli.sh list-items 456",
        "bash /opt/tools/service-cli.sh list-items 123 extra",
        "bash /opt/tools/service-cli.sh list-items 123 ''",
        "bash /opt/tools/service-cli.sh list-items 123 \"\"",
        "bash /opt/tools/service-cli.sh list-items 123\r",
        "bash /opt/tools/service-cli.sh list-items $(probe)",
        "bash $(probe) list-items 123",
        "bash -s /opt/tools/service-cli.sh list-items 123",
        "sh /opt/tools/service-cli.sh list-items 123",
        "probe | bash /tmp/service-cli.sh list-items 123",
        "bash /tmp/service-cli.sh list-items 123 & probe",
    ] {
        outcome(&config, raw, "ask");
    }
}

#[test]
fn script_dash_c_is_positional_for_bash_and_option_for_the_script_profile() {
    let mut config = policy();
    config["profiles"][0]["rules"][1]["match"]["arguments"] =
        json!({"exact": [SCRIPT, "-c", "probe"]});
    config["profiles"][1]["options"]["mode"] = json!({"aliases": ["-c"], "arity": 1});
    config["profiles"][1]["rules"][0]["match"]["arguments"] = json!({"exact": []});
    config["profiles"][1]["rules"][0]["match"]["options"] = json!({"allowed": [
        {"option": "mode", "required": true, "repeatable": false,
         "values": {"each": {"oneOf": ["probe"]}}}
    ]});

    for raw in [
        "bash /opt/tools/service-cli.sh -c probe",
        "bash -- /opt/tools/service-cli.sh -c probe",
    ] {
        let result = outcome(&config, raw, "allow");
        assert_eq!(
            result["facts"]["selectedProfiles"],
            json!(["bash", "script"])
        );
    }
    outcome(&config, "bash /tmp/service-cli.sh -c probe", "ask");
}

#[test]
fn bash_noexec_and_file_execution_keep_separate_coverage_in_one_profile() {
    let mut config = policy();
    let mut syntax = profile("syntax-check", "bash", json!({"exact": [SCRIPT]}));
    syntax["rules"][0]["match"]["argv"] = json!({"exact": ["-n", "--", SCRIPT]});
    syntax["rules"][0]["match"]["options"] = json!({"allowed": [
        {"option": "noexec", "required": true, "repeatable": false}
    ]});
    let bash = &mut config["profiles"][0];
    bash["invocationMode"] = json!("bash-noexec-v1");
    bash["options"]["noexec"] = json!({"aliases": ["-n"], "arity": 0});
    bash["rules"]
        .as_array_mut()
        .unwrap()
        .push(syntax["rules"][0].clone());
    bash["rules"][1]["match"]["arguments"] = json!({"exact": [SCRIPT, "-n", "-c"]});
    let script = &mut config["profiles"][1];
    script["options"] = json!({
        "first": {"aliases": ["-n"], "arity": 0},
        "second": {"aliases": ["-c"], "arity": 0}
    });
    script["rules"][0]["match"]["arguments"] = json!({"exact": []});
    script["rules"][0]["match"]["options"] = json!({"allowed": [
        {"option": "first", "required": true, "repeatable": false},
        {"option": "second", "required": true, "repeatable": false}
    ]});

    let checked = outcome(&config, &format!("bash -n -- {SCRIPT}"), "allow");
    assert_eq!(checked["facts"]["selectedProfiles"], json!(["bash"]));
    assert_eq!(
        checked["facts"]["votes"],
        json!(["allow:syntax-check-allow"])
    );
    outcome(&config, &format!("bash -n {SCRIPT}"), "ask");

    for raw in [
        format!("bash {SCRIPT} -n -c"),
        format!("bash -- {SCRIPT} -n -c"),
    ] {
        let executed = outcome(&config, &raw, "allow");
        assert_eq!(
            executed["facts"]["selectedProfiles"],
            json!(["bash", "script"])
        );
        assert_eq!(
            executed["facts"]["qualified"],
            json!(["bash-script-allow", "script-allow"])
        );
    }
}

#[test]
fn file_execution_argv_exact_distinguishes_the_interpreter_delimiter() {
    let mut config = policy();
    let bash_rules = config["profiles"][0]["rules"].as_array_mut().unwrap();
    bash_rules.remove(0); // Keep only the file-execution rule.
    bash_rules[0]["match"]["argv"] = json!({"exact": ["--", SCRIPT, "list-items", "123"]});

    outcome(
        &config,
        &format!("bash -- {SCRIPT} list-items 123"),
        "allow",
    );
    let without_delimiter = outcome(&config, INVOCATION, "ask");

    assert_eq!(without_delimiter["facts"]["evidence"], "complete");
    assert_eq!(
        without_delimiter["facts"]["rejected"],
        json!([{"ruleId": "bash-script-allow", "reasons": ["allow-coverage-missing"]}])
    );
}

#[test]
fn script_side_dashdash_keeps_an_opaque_parent_and_restrictive_child() {
    let mut config = policy();
    // Cover `--` on the Bash parent, and the same arguments without it on the
    // child. Semantic opacity, not a missing parent match, prevents an allow.
    config["profiles"][0]["rules"][1]["match"]["arguments"] =
        json!({"exact": [SCRIPT, "--", "list-items", "123"]});
    config["profiles"][0]["rules"][1]["match"]["argv"] =
        json!({"exact": [SCRIPT, "--", "list-items", "123"]});

    let result = outcome(
        &config,
        "bash /opt/tools/service-cli.sh -- list-items 123",
        "ask",
    );
    assert_eq!(result["facts"]["evidence"], "opaque");
    outcome(
        &config,
        "bash /opt/tools/service-cli.sh -- delete-items 123",
        "deny",
    );
    outcome(
        &policy(),
        "bash /opt/tools/service-cli.sh -- list-items 123",
        "ask",
    );
}

#[test]
fn bounded_non_exact_arguments_require_independent_parent_and_child_coverage() {
    let mut config = policy();
    let bash_rules = config["profiles"][0]["rules"].as_array_mut().unwrap();
    bash_rules.remove(0); // Keep only the file-execution rule.
    bash_rules[0]["match"]["arguments"] = json!({
        "prefix": [SCRIPT, "list-items"],
        "remainder": {"each": {"oneOf": ["123", "456"]}}
    });
    config["profiles"][1]["rules"][0]["match"]["arguments"] = json!({
        "prefix": ["list-items"], "remainder": {"each": {"oneOf": ["123", "789"]}}
    });

    for raw in [
        INVOCATION,
        "bash -- /opt/tools/service-cli.sh list-items 123 123",
    ] {
        let result = outcome(&config, raw, "allow");

        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["qualified"],
            json!(["bash-script-allow", "script-allow"]),
            "{raw}: {result}"
        );
    }

    for (arguments, qualified, rejected) in [
        (
            "123 789",
            json!(["script-allow"]),
            json!([{"ruleId": "bash-script-allow", "reasons": ["remainder-uncovered"]}]),
        ),
        (
            "123 456",
            json!([]),
            json!([
                {"ruleId": "bash-script-allow", "reasons": ["allow-coverage-missing"]},
                {"ruleId": "script-allow", "reasons": ["remainder-uncovered"]}
            ]),
        ),
        (
            "123 999",
            json!([]),
            json!([
                {"ruleId": "bash-script-allow", "reasons": ["allow-coverage-missing", "remainder-uncovered"]},
                {"ruleId": "script-allow", "reasons": ["remainder-uncovered"]}
            ]),
        ),
    ] {
        let raw = format!("bash {SCRIPT} list-items {arguments}");
        let result = outcome(&config, &raw, "ask");

        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["selectedProfiles"],
            json!(["bash", "script"]),
            "{raw}: {result}"
        );
        assert_eq!(result["facts"]["qualified"], qualified, "{raw}: {result}");
        assert_eq!(result["facts"]["rejected"], rejected, "{raw}: {result}");
    }
}

#[test]
fn non_exact_parent_cannot_authorize_script_after_child_allow_is_removed() {
    let mut config = policy();
    let bash_rules = config["profiles"][0]["rules"].as_array_mut().unwrap();
    bash_rules.remove(0); // Keep only the file-execution rule.
    bash_rules[0]["match"]["arguments"] = json!({
        "prefix": [SCRIPT, "list-items"],
        "remainder": {"each": {"oneOf": ["123", "456"]}}
    });
    config["profiles"][1]["rules"][0]["match"]["arguments"] = json!({
        "prefix": ["list-items"], "remainder": {"each": {"oneOf": ["123", "456"]}}
    });

    for raw in [
        INVOCATION,
        "bash -- /opt/tools/service-cli.sh list-items 123 456",
    ] {
        let allowed = outcome(&config, raw, "allow");
        assert_eq!(
            allowed["facts"]["qualified"],
            json!(["bash-script-allow", "script-allow"]),
            "{raw}: {allowed}"
        );

        let mut without_child_allow = config.clone();
        without_child_allow["profiles"][1]["rules"]
            .as_array_mut()
            .unwrap()
            .remove(0);

        let result = outcome(&without_child_allow, raw, "ask");

        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["selectedProfiles"],
            json!(["bash", "script"]),
            "{raw}: {result}"
        );
        assert_eq!(result["facts"]["qualified"], json!([]), "{raw}: {result}");
        assert_eq!(result["facts"]["votes"], json!([]), "{raw}: {result}");
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": "bash-script-allow", "reasons": ["allow-coverage-missing"]}]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn non_exact_bash_and_script_arguments_preserve_script_delimiter_opacity() {
    let mut config = policy();
    let bash_rules = config["profiles"][0]["rules"].as_array_mut().unwrap();
    bash_rules.remove(0); // Keep only the file-execution rule.
    bash_rules[0]["match"]["arguments"] =
        json!({"prefix": [SCRIPT], "remainder": {"each": {"any": true}}});
    // Exercise the mandatory evidence guard, not an explicit classification filter.
    bash_rules[0]["match"]
        .as_object_mut()
        .unwrap()
        .remove("classification");
    config["profiles"][1]["rules"][0]["match"]["arguments"] =
        json!({"prefix": [], "remainder": {"each": {"any": true}}});

    for raw in [
        "bash /opt/tools/service-cli.sh list-items 456 extra ''",
        "bash -- /opt/tools/service-cli.sh list-items 456 extra ''",
    ] {
        let result = outcome(&config, raw, "allow");

        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
        assert_eq!(
            result["facts"]["qualified"],
            json!(["bash-script-allow", "script-allow"]),
            "{raw}: {result}"
        );
    }

    for raw in [
        "bash /opt/tools/service-cli.sh -- list-items 456 extra ''",
        "bash /opt/tools/service-cli.sh list-items 456 extra '' --",
        "bash -- /opt/tools/service-cli.sh -- list-items 456 extra ''",
    ] {
        let result = outcome(&config, raw, "ask");

        assert_eq!(result["facts"]["evidence"], "opaque", "{raw}: {result}");
        assert_eq!(
            result["facts"]["selectedProfiles"],
            json!(["bash", "script"]),
            "{raw}: {result}"
        );
        assert_eq!(
            result["facts"]["qualified"],
            json!(["script-allow"]),
            "{raw}: {result}"
        );
        assert_eq!(
            result["facts"]["rejected"],
            json!([{"ruleId": "bash-script-allow", "reasons": ["allow-evidence-not-complete"]}]),
            "{raw}: {result}"
        );
    }
}

#[test]
fn quotes_and_escapes_do_not_erase_script_arguments() {
    let mut config = policy();
    config["profiles"][0]["rules"][1]["match"]["arguments"] =
        json!({"exact": [SCRIPT, "", "list-items", "123"]});
    config["profiles"][1]["rules"][0]["match"]["arguments"] =
        json!({"exact": ["", "list-items", "123"]});

    for raw in [
        "bash /opt/tools/service-cli.sh '' list-items 123",
        "bash /opt/tools/service-cli.sh \"\" list-items 123",
    ] {
        outcome(&config, raw, "allow");
    }
    outcome(&config, INVOCATION, "ask");

    let mut config = policy();
    config["redirectPolicies"]["reports"] = report_redirects();
    config["defaults"]["redirectPolicy"] = json!("reports");
    for raw in [
        "bash /opt/tools/service-cli.sh list-items 123 >/reports/out",
        "bash /opt/tools/service-cli.sh list-items 123 2>/reports/out",
        "bash /opt/tools/service-cli.sh list-items 123 2\\\n>/reports/out",
    ] {
        outcome(&config, raw, "allow");
    }
    for raw in [
        "bash /opt/tools/service-cli.sh list-items 123 '2'>/reports/out",
        "bash /opt/tools/service-cli.sh list-items 123 \"2\">/reports/out",
        r"bash /opt/tools/service-cli.sh list-items 123 \2>/reports/out",
        "bash /opt/tools/service-cli.sh list-items 123 2''>/reports/out",
    ] {
        outcome(&config, raw, "ask");
        let graph = extract(raw);
        assert_eq!(graph.parts[1].argv[3].text, "2", "{raw}");
        assert_eq!(graph.parts[1].redirects[0].source_fd, None, "{raw}");
    }
}

#[test]
fn script_filename_does_not_dispatch_wrapper_extraction_again() {
    let graph = extract("bash /approved/bash -c blocked");

    assert_eq!(graph.parts.len(), 2);
    let script = &graph.parts[1];
    assert_eq!(script.relation, Relation::Wrapper);
    assert_eq!(script.parent, Some(0));
    let words: Vec<_> = script.argv.iter().map(|arg| arg.text.as_str()).collect();
    assert_eq!(words, ["/approved/bash", "-c", "blocked"]);
}

#[test]
fn startup_context_cannot_be_authorized_as_an_environment_string() {
    let mut config = policy();
    for (profile, rule) in [(0, 0), (0, 1), (1, 0), (2, 0), (3, 0)] {
        config["profiles"][profile]["rules"][rule]["match"]["environment"] = json!({"all": [
            {"name": "STARTUP", "value": {"oneOf": [""]}, "prefix": true, "occurrence": "all"},
            {"name": "BASH_ENV", "value": {"oneOf": ["/startup"]}, "prefix": true, "occurrence": "all"},
            {"name": "ENV", "value": {"oneOf": ["/startup"]}, "prefix": true, "occurrence": "all"}
        ]});
    }
    let env = wrapper(
        "env",
        "env",
        json!({"exact": ["BASH_ENV=/startup", "bash", SCRIPT, "list-items", "123"]}),
        "bash",
    );
    config["profiles"].as_array_mut().unwrap().push(env);

    outcome(&config, "STARTUP= BASH_ENV=/startup probe", "allow");
    outcome(
        &config,
        &format!("env BASH_ENV=/startup {INVOCATION}"),
        "ask",
    );
    for raw in [
        "STARTUP= BASH_ENV=/startup bash -c 'probe'",
        "STARTUP= BASH_ENV=/startup bash /opt/tools/service-cli.sh list-items 123",
        "ENV=/startup sh -c 'probe'",
    ] {
        let result = outcome(&config, raw, "ask");
        assert_eq!(result["facts"]["evidence"], "opaque", "{raw}: {result}");
    }
}

#[test]
fn assignment_and_redirect_obligations_reach_nested_shells_in_order() {
    let graph = extract(
        "A=outer bash -c 'B=inner nohup bash /opt/tools/service-cli.sh list-items 123 >/inner' >/outer",
    );
    let inner_bash = &graph.parts[2];
    let child = &graph.parts[3];

    assert_eq!(inner_bash.argv[0].text, "bash");
    assert_eq!(inner_bash.state, EvidenceState::Opaque("opaque-expansion"));
    assert_eq!(child.argv[0].text, SCRIPT);
    assert_eq!(
        child
            .assigns
            .iter()
            .map(|arg| (arg.text.as_str(), arg.ordinal))
            .collect::<Vec<_>>(),
        [("A=outer", 1), ("B=inner", 2)]
    );
    assert_eq!(
        child
            .redirects
            .iter()
            .map(|arg| (arg.target.as_str(), arg.ordinal))
            .collect::<Vec<_>>(),
        [("/outer", 1), ("/inner", 2)]
    );
}

fn report_redirects() -> Value {
    json!({
        "redirects": {"all": [
            {"sourceFd": "default", "operator": ">", "occurrence": "all", "target": {"kind": "literalPath"}},
            {"sourceFd": 2, "operator": ">", "occurrence": "all", "target": {"kind": "literalPath"}}
        ]},
        "paths": {"all": [
            {"coordinate": {"redirect": {"operator": ">", "sourceFd": "default", "occurrence": "all"}}, "within": "/reports"},
            {"coordinate": {"redirect": {"operator": ">", "sourceFd": 2, "occurrence": "all"}}, "within": "/reports"}
        ]}
    })
}

#[test]
fn script_and_bash_each_require_redirect_coverage() {
    let raw = format!("{INVOCATION} >/reports/out");
    let mut config = policy();
    config["redirectPolicies"]["reports"] = report_redirects();

    outcome(&config, &raw, "ask");
    for covered in [0, 1] {
        let mut partial = config.clone();
        partial["profiles"][covered]["redirectPolicy"] =
            json!({"mode": "replace", "policies": ["reports"]});
        outcome(&partial, &raw, "ask");
    }
    config["defaults"]["redirectPolicy"] = json!("reports");
    outcome(&config, &raw, "allow");
}

#[test]
fn unsupported_interpreter_options_ask_even_with_explicit_option_coverage() {
    let mut config = policy();
    config["profiles"][0]["options"]["startup"] = json!({"aliases": ["--rcfile"], "arity": 1});
    config["profiles"][0]["rules"][1]["match"]["options"] = json!({"allowed": [
        {"option": "startup", "required": false, "repeatable": false,
         "values": {"each": {"oneOf": ["/startup"]}}}
    ]});
    outcome(&config, INVOCATION, "allow");

    let result = outcome(
        &config,
        "bash --rcfile /startup /opt/tools/service-cli.sh list-items 123",
        "ask",
    );
    assert_eq!(result["facts"]["evidence"], "opaque");
    for raw in [
        "bash -- -c probe",
        "bash -l -c probe",
        "bash -lc probe",
        "bash -c",
        "bash -c probe extra",
    ] {
        outcome(&config, raw, "ask");
    }
}

#[test]
fn restrictive_parts_dominate_opaque_parents_and_allowed_chain_siblings() {
    let config = policy();

    for (raw, rule) in [
        ("BASH_ENV=/startup bash -c 'blocked'", "deny-blocked"),
        ("env BASH_ENV=/startup bash -c 'blocked'", "deny-blocked"),
        (
            "env BASH_ENV=\"$STARTUP\" bash -c 'blocked'",
            "deny-blocked",
        ),
        ("bash -c 'blocked' extra", "deny-blocked"),
        (
            "bash /opt/tools/service-cli.sh list-items $(blocked)",
            "deny-blocked",
        ),
        (
            "bash /opt/tools/service-cli.sh list-items 123 >$(blocked)",
            "deny-blocked",
        ),
        (
            "bash /opt/tools/service-cli.sh list-items 123 # comment\nblocked",
            "deny-blocked",
        ),
        (
            "bash /opt/tools/service-cli.sh list-items 123 | blocked",
            "deny-blocked",
        ),
        (
            "bash /opt/tools/service-cli.sh list-items 123 & blocked",
            "deny-blocked",
        ),
        (
            "BASH_ENV=/startup bash /opt/tools/service-cli.sh delete-items 123",
            "deny-mutation",
        ),
    ] {
        let result = outcome(&config, raw, "deny");
        assert_eq!(result["ruleId"], rule, "{raw}: {result}");
    }
}

#[test]
fn assignment_only_segments_keep_a_default_ask() {
    let config = policy();

    for raw in [
        "BASH_ENV=/startup; bash -c 'probe'",
        "BASH_ENV=/startup; bash /opt/tools/service-cli.sh list-items 123",
    ] {
        let result = outcome(&config, raw, "ask");
        assert_eq!(result["facts"]["evidence"], "complete", "{raw}: {result}");
    }
}

#[test]
fn script_parent_and_child_count_against_depth_and_item_limits() {
    let mut config = policy();
    let mut nohup = wrapper(
        "nohup",
        "nohup",
        json!({"prefix": [], "remainder": {"each": {"any": true}}}),
        "bash",
    );
    nohup["rules"][0]["match"]["nestedParts"]["all"] = json!([nested("bash"), nested("nohup")]);
    config["profiles"].as_array_mut().unwrap().push(nohup);

    outcome(
        &config,
        &format!("{}{INVOCATION}", "nohup ".repeat(31)),
        "allow",
    );
    let result = outcome(
        &config,
        &format!("{}{INVOCATION}", "nohup ".repeat(32)),
        "ask",
    );
    assert_eq!(result["facts"]["evidence"], "invalid");
    assert!(
        result["facts"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("evidence-limit"))
    );

    config["limits"] = json!({"evidenceItems": 2});
    outcome(&config, INVOCATION, "allow");
    config["limits"]["evidenceItems"] = json!(1);
    let result = outcome(&config, INVOCATION, "ask");
    assert_eq!(result["facts"]["evidence"], "invalid");
    assert!(
        result["facts"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("evidence-limit"))
    );
}

#[test]
fn a_multi_command_letter_aggregates_script_allow_startup_ask_and_child_deny() {
    let config = policy();
    let mut input = letter(INVOCATION);
    input["commands"] = json!([
        {"index": 0, "raw": INVOCATION, "cwd": "/repo"},
        {"index": 1, "raw": "BASH_ENV=/startup bash -c 'probe'", "cwd": "/repo"},
        {"index": 2, "raw": "BASH_ENV=/startup bash -c 'blocked'", "cwd": "/repo"}
    ]);

    let result = evaluate_letter(&config, &input, 3);

    assert_eq!(result["verdict"], "deny");
    let decisions: Vec<_> = result["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["verdict"].as_str().unwrap())
        .collect();
    assert_eq!(decisions, ["allow", "ask", "deny"]);
}

#[test]
fn real_checker_cli_returns_allow_ask_and_deny_for_script_letters() {
    struct ConfigFile(std::path::PathBuf);
    impl Drop for ConfigFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("sw-bash-execution-{}.json", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let config = ConfigFile(path);
    file.write_all(policy().to_string().as_bytes()).unwrap();
    drop(file);

    for (raw, expected) in [
        ("bash -c 'probe'", "allow"),
        (INVOCATION, "allow"),
        (
            "probe && bash /opt/tools/service-cli.sh list-items 123",
            "allow",
        ),
        ("bash /opt/tools/service-cli.sh list-items 456", "ask"),
        ("bash /opt/tools/service-cli.sh -- list-items 123", "ask"),
        ("BASH_ENV=/startup bash -c 'probe'", "ask"),
        ("env BASH_ENV=/startup bash -c 'probe'", "ask"),
        (
            "bash /opt/tools/service-cli.sh list-items 123 # comment\nblocked",
            "deny",
        ),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_shell-warden"))
            .arg("--config")
            .arg(&config.0)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(letter(raw).to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();

        assert_eq!(output.status.code(), Some(0), "{raw}: {output:?}");
        assert!(output.stderr.is_empty(), "{raw}: {output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            result["protocol"], "shell-warden.verdict.v3",
            "{raw}: {result}"
        );
        assert_eq!(result["result"]["verdict"], expected, "{raw}: {result}");
    }
}
