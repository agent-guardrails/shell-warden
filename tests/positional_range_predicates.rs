//! Contract checks from v4 policy and parsed letter to validated verdict.
//! Command strings are evaluated as evidence, never executed.

use serde_json::{Value, json};
use shell_warden::checker::{
    config::load_str,
    letter::Letter,
    matcher::{PartFacts, predicate_holds},
    pipeline::evaluate,
    split,
    verdict::VerdictEnvelope,
};

const CWD: &str = "/work/project";

fn policy(rules: Vec<Value>) -> Value {
    json!({
        "version":4,"defaults":{"action":"ask","redirectPolicy":"none"},
        "redirectPolicies":{"none":{"redirects":{"none":true},"paths":{"none":true}}},
        "profiles":[{
            "id":"tool","executables":["tool"],
            "options":{"flag":{"aliases":["--flag"],"arity":0}},
            "rules":rules
        }]
    })
}

fn allow(arguments: Value) -> Value {
    json!({
        "id":"allow","action":"allow",
        "match":{
            "arguments":arguments,"options":{"none":true},"environment":{"none":true},
            "paths":{"none":true},"facts":{"none":true},"nestedParts":{"none":true}
        }
    })
}

fn allow_with_parameter() -> Value {
    let mut rule = allow(json!({"prefix":[],"remainder":{"each":{"any":true}}}));
    rule["expansions"] = json!({"arguments":["ROOT"]});
    rule
}

fn restriction(action: &str, coordinate: Value, value: Value) -> Value {
    json!({
        "id":"restriction","action":action,
        "match":{"arguments":{"anyNot":{"coordinate":coordinate,"value":value}}}
    })
}

fn result(policy: &Value, raw: &str) -> Value {
    let config = load_str(&policy.to_string()).expect("test policy must load");
    let letter = Letter::from_bytes(
        json!({
            "version":1,"invocation":{"id":"positional-range","sessionID":"test"},"action":"shell",
            "commands":[{"index":0,"cwd":CWD,"raw":raw}]
        })
        .to_string()
        .as_bytes(),
    )
    .expect("test letter must parse");
    let envelope = VerdictEnvelope::new(evaluate(&config, &letter));
    envelope.validate_against("positional-range", 1).unwrap();
    serde_json::from_slice::<Value>(&envelope.to_wire().unwrap()).unwrap()["result"].take()
}

fn assert_verdict(result: &Value, case: &str, expected: &str) {
    assert_eq!(result["verdict"], expected, "{case}: {result}");
    assert_eq!(
        result["commands"][0]["verdict"], expected,
        "{case}: {result}"
    );
}

#[test]
fn any_not_distinguishes_single_index_inclusive_suffix_and_empty_selection() {
    for (coordinate, raw, expected) in [
        (json!({"index":1}), "tool bad /good bad", "allow"),
        (
            json!({"index":1,"remainder":false}),
            "tool bad /good bad",
            "allow",
        ),
        (
            json!({"index":1,"remainder":true}),
            "tool bad /good bad",
            "deny",
        ),
        (json!({"index":1}), "tool /good bad /good", "deny"),
        (
            json!({"index":1,"remainder":true}),
            "tool /good bad /good",
            "deny",
        ),
        (
            json!({"index":1,"remainder":true}),
            "tool bad /good /also-good",
            "allow",
        ),
        (json!({"index":1}), "tool bad", "allow"),
        (json!({"index":1,"remainder":true}), "tool bad", "allow"),
        (
            json!({"index":4294967295_u32,"remainder":true}),
            "tool bad",
            "allow",
        ),
        (json!({"index":1,"remainder":true}), "tool /good ''", "deny"),
    ] {
        let policy = policy(vec![
            allow(json!({"prefix":[],"remainder":{"each":{"any":true}}})),
            restriction("deny", coordinate.clone(), json!({"regex":"/.*"})),
        ]);

        let verdict = result(&policy, raw);

        assert_verdict(&verdict, &format!("{coordinate}: {raw}"), expected);
    }
}

#[test]
fn any_not_unknown_keeps_an_attributed_ask_floor_without_a_restrictive_vote() {
    let raw = r#"tool -- "$ROOT" /known"#;
    for action in ["ask", "deny"] {
        let policy = policy(vec![
            allow_with_parameter(),
            restriction(
                action,
                json!({"index":0,"remainder":true}),
                json!({"regex":"/.*"}),
            ),
        ]);

        let verdict = result(&policy, raw);

        assert_verdict(&verdict, raw, "ask");
        let command = &verdict["commands"][0];
        assert_eq!(command["classification"], "parameter");
        assert!(command.get("ruleId").is_none(), "{command}");
        assert_eq!(command["facts"]["votes"], json!(["allow:allow"]));
        assert_eq!(
            command["facts"]["uncertain"],
            json!([{
                "ruleId":"restriction","predicates":["/parts/0/match/arguments/anyNot/value"]
            }])
        );
    }
}

#[test]
fn any_not_known_mismatch_wins_over_unknown_in_either_order() {
    for action in ["ask", "deny"] {
        let policy = policy(vec![
            allow_with_parameter(),
            restriction(
                action,
                json!({"index":0,"remainder":true}),
                json!({"regex":"/.*"}),
            ),
        ]);
        for raw in [r#"tool -- "$ROOT" relative"#, r#"tool -- relative "$ROOT""#] {
            let verdict = result(&policy, raw);

            assert_verdict(&verdict, raw, action);
            let command = &verdict["commands"][0];
            assert_eq!(command["ruleId"], "restriction", "{raw}: {command}");
            assert_eq!(command["facts"]["uncertain"], json!([]), "{raw}: {command}");
        }
    }
}

#[test]
fn false_conjunct_suppresses_any_not_mismatch_or_uncertainty() {
    let mut restriction = restriction(
        "deny",
        json!({"index":0,"remainder":true}),
        json!({"regex":"/.*"}),
    );
    restriction["match"]["options"] = json!({"presentAny":["flag"]});
    let policy = policy(vec![allow_with_parameter(), restriction]);

    for raw in [r#"tool -- "$ROOT""#, "tool relative"] {
        let verdict = result(&policy, raw);

        assert_verdict(&verdict, raw, "allow");
        assert_eq!(
            verdict["commands"][0]["facts"]["votes"],
            json!(["allow:allow"]),
            "{raw}: {verdict}"
        );
    }
}

#[test]
fn any_not_conjoins_with_other_argument_predicates() {
    let mut restriction = restriction(
        "deny",
        json!({"index":1,"remainder":true}),
        json!({"regex":"/.*"}),
    );
    restriction["match"]["arguments"]["prefix"] = json!(["inspect"]);
    restriction["match"]["arguments"]["containsAny"] = json!(["*relative"]);
    let policy = policy(vec![allow_with_parameter(), restriction]);

    for (raw, expected) in [
        ("tool inspect relative", "deny"),
        ("tool other relative", "allow"),
        ("tool inspect elsewhere", "allow"),
        ("tool inspect relative /absolute", "deny"),
        ("tool inspect /relative", "allow"),
    ] {
        let verdict = result(&policy, raw);

        assert_verdict(&verdict, raw, expected);
    }
}

#[test]
fn any_not_reuses_whole_value_regex_any_one_of_and_lexical_path_selectors() {
    for (selector, raw, expected) in [
        (json!({"regex":"ok"}), "tool prefix-ok-suffix", "deny"),
        (json!({"regex":"ok"}), "tool ok", "allow"),
        (json!({"any":true}), r#"tool -- "$ROOT""#, "allow"),
        (json!({"any":true}), "tool ''", "allow"),
        (json!({"oneOf":["a*"]}), "tool 'a*'", "allow"),
        (json!({"oneOf":["a*"]}), "tool ab", "deny"),
        (
            json!({"oneOf":["$ROOT/name"]}),
            r#"tool -- "${ROOT}/name""#,
            "allow",
        ),
        (
            json!({"path":{"within":"/work/project/safe"}}),
            "tool ./safe/file",
            "allow",
        ),
        (
            json!({"path":{"within":"/work/project/safe"}}),
            "tool ./safe/../outside",
            "deny",
        ),
    ] {
        let policy = policy(vec![
            allow_with_parameter(),
            restriction("deny", json!({"index":0}), selector),
        ]);

        let verdict = result(&policy, raw);

        assert_verdict(&verdict, raw, expected);
    }
}

#[test]
fn any_not_fallback_hint_matches_only_a_definite_failure() {
    let mut policy = policy(vec![]);
    let matcher = restriction("deny", json!({"index":1}), json!({"regex":"/.*"}));
    policy["profiles"][0]["fallbackHints"] = json!([{
        "id":"hint","message":"Choose an absolute path.","match":matcher["match"]
    }]);
    let config = load_str(&policy.to_string()).expect("hint policy must load");
    let profile = &config.profiles()[0];

    for (raw, expected) in [
        ("tool inspect relative", true),
        ("tool inspect /absolute", false),
        ("tool inspect", false),
        (r#"tool inspect "$ROOT""#, false),
    ] {
        let graph = split::extract(raw);
        let part = &graph.parts[0];
        let facts = PartFacts {
            option_parameters: vec![],
            parameter_boundary: false,
            part,
            profile_id: Some(&profile.id),
            positionals: &part.argv[1..],
            canonical: Default::default(),
            path_coords: &[],
            nested: &[],
            cwd: CWD,
            regexes: &config.regexes,
        };

        let matched = predicate_holds(profile.fallback_hints[0].r#match.as_ref().unwrap(), &facts);

        assert_eq!(matched, expected, "{raw}");
    }
}

#[test]
fn ordinary_loader_rejects_empty_matcher_and_allow_remainder_alongside_any_not() {
    let restriction = restriction("deny", json!({"index":0}), json!({"oneOf":["ok"]}));
    for (arguments, error) in [
        (json!({}), "empty arguments matcher"),
        (
            json!({
                "anyNot":restriction["match"]["arguments"]["anyNot"],
                "remainder":{"each":{"any":true}}
            }),
            "arguments.remainder is an allow-only coverage form",
        ),
    ] {
        let mut rule = restriction.clone();
        rule["match"]["arguments"] = arguments.clone();
        let rules_policy = policy(vec![rule]);
        let mut hint_policy = policy(vec![]);
        hint_policy["profiles"][0]["fallbackHints"] = json!([{
            "id":"hint","message":"Choose an absolute path.","match":{"arguments":arguments}
        }]);

        for policy in [rules_policy, hint_policy] {
            let actual = load_str(&policy.to_string()).expect_err("invalid policy");

            assert!(actual.contains(error), "expected {error:?}; got {actual}");
        }
    }
}

#[test]
fn allow_loader_rejects_any_not_even_with_complete_exact_coverage() {
    let policy = policy(vec![allow(json!({
        "exact":[],
        "anyNot":{"coordinate":{"index":0},"value":{"any":true}}
    }))]);

    let error = load_str(&policy.to_string()).expect_err("invalid allow");

    assert!(
        error.contains("arguments.anyNot is unavailable to allow"),
        "{error}"
    );
}

#[test]
fn loader_rejects_invalid_any_not_regex_in_rules_and_hints() {
    let restriction = restriction("deny", json!({"index":0}), json!({"regex":"(?=ok)"}));
    let mut hint_policy = policy(vec![]);
    hint_policy["profiles"][0]["fallbackHints"] = json!([{
        "id":"hint","message":"Choose a path.","match":restriction["match"]
    }]);

    for policy in [policy(vec![restriction]), hint_policy] {
        let error = load_str(&policy.to_string()).expect_err("invalid regex");

        assert!(
            error.starts_with("config invalid: re2-v1 pattern syntax:")
                && error.contains("look-around"),
            "{error}"
        );
    }
}

#[test]
fn exact_and_prefix_remainder_keep_their_allow_coverage() {
    for (arguments, raw, expected) in [
        (json!({"exact":["inspect"]}), "tool inspect", "allow"),
        (json!({"exact":["inspect"]}), "tool inspect /extra", "ask"),
        (
            json!({"prefix":["inspect"],"remainder":{"none":true}}),
            "tool inspect /extra",
            "ask",
        ),
        (
            json!({"prefix":["inspect"],"remainder":{"each":{"regex":"/.*"}}}),
            "tool inspect",
            "allow",
        ),
        (
            json!({"prefix":["inspect"],"remainder":{"each":{"regex":"/.*"}}}),
            "tool inspect /known /other",
            "allow",
        ),
        (
            json!({"prefix":["inspect"],"remainder":{"each":{"regex":"/.*"}}}),
            "tool inspect /known relative",
            "ask",
        ),
    ] {
        let policy = policy(vec![allow(arguments)]);

        let verdict = result(&policy, raw);

        assert_verdict(&verdict, raw, expected);
    }
}
