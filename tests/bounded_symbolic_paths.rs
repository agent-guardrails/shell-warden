//! V4 contract properties complement the real-binary reference battery.
//! No submitted command text is executed.
use serde_json::{Value, json};
use shell_warden::checker::{
    config::load_str,
    letter::Letter,
    matcher::{PartFacts, predicate_holds},
    pipeline::evaluate,
    split,
    verdict::VerdictEnvelope,
};

fn reference() -> Value {
    serde_json::from_str(include_str!(
        "../examples/configs/bounded-symbolic-paths.json"
    ))
    .unwrap()
}

fn result(policy: &Value, raw: &str) -> Value {
    let config = load_str(&policy.to_string()).unwrap();
    let letter = Letter::from_bytes(
        json!({
            "version":1,"invocation":{"id":"bounded","sessionID":"test"},"action":"shell",
            "commands":[{"index":0,"cwd":"/work/project","raw":raw}]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let envelope = VerdictEnvelope::new(evaluate(&config, &letter));
    envelope.validate_against("bounded", 1).unwrap();
    serde_json::from_slice(&envelope.to_wire().unwrap()).unwrap()
}

fn assert_verdict(policy: &Value, raw: &str, expected: &str) {
    let output = result(policy, raw);
    assert_eq!(output["result"]["verdict"], expected, "{raw}: {output}");
    assert_eq!(
        output["result"]["commands"][0]["verdict"], expected,
        "{raw}: {output}"
    );
}

fn entry(coordinate: Value, selector: &Value) -> Value {
    let mut entry = selector.as_object().unwrap().clone();
    entry.insert("coordinate".into(), coordinate);
    Value::Object(entry)
}

fn paths(selector: Value) -> Value {
    json!({
        "version":4,"defaults":{"action":"ask","redirectPolicy":"none"},
        "redirectPolicies":{"none":{"redirects":{"none":true},"paths":{"none":true}}},
        "profiles":[{
            "id":"tool","executables":["tool"],"options":{},"analyzer":"generic-v1",
            "pathSources":[{"argument":{"index":0,"remainder":true}}],
            "rules":[{
                "id":"allow","action":"allow","expansions":{"arguments":["ROOT","OTHER"]},
                "match":{
                    "arguments":{"prefix":[],"remainder":{"each":{"path":selector}}},
                    "options":{"none":true},"environment":{"none":true},
                    "paths":{"all":[{"coordinate":{"argument":{"index":0,"remainder":true}},"any":true}]},
                    "facts":{"none":true},"nestedParts":{"none":true}
                }
            }]
        }]
    })
}

#[test]
fn each_and_by_position_check_every_occurrence_and_ordinal() {
    for by_position in [false, true] {
        let mut policy = reference();
        let profile = &mut policy["profiles"][0];
        profile["options"]["config"] = json!({"aliases":["--config","-c"],"arity":2});
        let source = json!({"optionValue":{"option":"config","occurrence":"all","valueOrdinal":2}});
        profile["pathSources"]
            .as_array_mut()
            .unwrap()
            .push(source.clone());
        profile["rules"].as_array_mut().unwrap().truncate(1);
        let matcher = &mut profile["rules"][0]["match"];
        matcher["paths"]["all"].as_array_mut().unwrap().push(json!({
            "coordinate":source,"within":"$HOME/.config/example-tool"
        }));
        matcher["options"]["allowed"][0]["repeatable"] = json!(true);
        if by_position {
            matcher["options"]["allowed"][0]["values"] = json!({"byPosition":[
                {"oneOf":["$HOME/.config/example-tool/config-a.yaml"]},
                {"oneOf":["${HOME}/.config/example-tool/config-b.yaml"]}
            ]});
        }
        let pair = r#""$HOME/.config/example-tool/config-a.yaml" "${HOME}/.config/example-tool/config-b.yaml""#;
        assert_verdict(&policy, &format!("example-tool -c {pair} inspect"), "allow");
        assert_verdict(
            &policy,
            &format!("example-tool -c {pair} --config {pair} inspect"),
            "allow",
        );
        assert_verdict(
            &policy,
            &format!("example-tool -c {pair} -c {pair} /etc/secret inspect"),
            "ask",
        );
        assert_verdict(
            &policy,
            &format!(
                r#"example-tool -c {pair} --config "$HOME/.config/example-tool/config-a.yaml" "$HOME/other.yaml" inspect"#
            ),
            "ask",
        );
        assert_verdict(
            &policy,
            r#"example-tool -c "$HOME/.config/example-tool/config-a.yaml" inspect"#,
            "ask",
        );
        policy["profiles"][0]["rules"][0]["match"]["paths"]["all"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert_verdict(&policy, &format!("example-tool -c {pair} inspect"), "ask");
    }
}

#[test]
fn matching_values_never_supply_missing_grants_or_path_coverage() {
    let raw = r#"example-tool --config="$HOME/.config/example-tool/config-a.yaml" inspect"#;
    for grants in [
        json!({}),
        json!({"arguments":["HOME"]}),
        json!({"optionValues":["OTHER"]}),
    ] {
        let mut policy = reference();
        policy["profiles"][0]["rules"][0]["expansions"] = grants;
        assert_verdict(&policy, raw, "ask");
    }
    for selector in [
        json!({"within":"/"}),
        json!({"within":"$OTHER"}),
        json!({"within":"$HOME/other"}),
    ] {
        let mut policy = reference();
        policy["profiles"][0]["rules"][0]["match"]["paths"]["all"][0] = entry(
            json!({"optionValue":{"option":"config","valueOrdinal":1}}),
            &selector,
        );
        assert_verdict(&policy, raw, "ask");
    }
    let mut policy = reference();
    policy["profiles"][0]["rules"][0]["match"]["paths"] = json!({"none":true});
    assert_verdict(&policy, raw, "ask");
    let mut split = reference();
    let mut second = split["profiles"][0]["rules"][0].clone();
    split["profiles"][0]["rules"][0]["expansions"] = json!({});
    second["id"] = json!("grant-only");
    second["match"]["arguments"] = json!({"exact":["modify"]});
    split["profiles"][0]["rules"]
        .as_array_mut()
        .unwrap()
        .push(second);
    assert_verdict(&split, raw, "ask");
}

#[test]
fn one_of_compares_identity_and_complete_suffix_without_path_normalization() {
    let mut policy = paths(json!({"within":"$ROOT"}));
    policy["profiles"][0]["rules"][0]["match"]["arguments"]["remainder"]["each"] =
        json!({"oneOf":["literal","$ROOT/配置","${ROOT}-backup"]});
    for raw in [
        r#"tool -- "$ROOT/配置""#,
        r#"tool -- "${ROOT}/配置""#,
        r#"tool -- "${ROOT}-backup""#,
        "tool literal",
    ] {
        assert_verdict(&policy, raw, "allow");
    }
    for raw in [
        r#"tool -- "$OTHER/配置""#,
        r#"tool -- "$ROOT2/配置""#,
        r#"tool -- "$root/配置""#,
        r#"tool -- "$ROOT/a/../配置""#,
        r#"tool -- '$ROOT/配置'"#,
        r#"tool -- "\$ROOT/配置""#,
    ] {
        assert_verdict(&policy, raw, "ask");
    }
}

#[test]
fn token_and_coordinate_paths_share_normalization_and_glob_semantics() {
    let cases = [
        (
            json!({"within":"$ROOT/a"}),
            r#""$ROOT/a/./b/../c""#,
            "allow",
        ),
        (json!({"within":"$ROOT/a"}), r#""$ROOT/ab""#, "ask"),
        (json!({"within":"$ROOT"}), r#""$ROOT/a/..""#, "allow"),
        (json!({"within":"$ROOT"}), r#""$ROOT/../a""#, "ask"),
        (json!({"within":"$ROOT"}), r#""${ROOT}-backup""#, "ask"),
        (json!({"exact":"$ROOT"}), r#""${ROOT}""#, "allow"),
        (json!({"exact":"$ROOT"}), r#""$ROOT/""#, "ask"),
        (json!({"exact":"$ROOT"}), r#""$ROOT/a/..""#, "ask"),
        (json!({"exact":"$ROOT/a"}), r#""$ROOT/b/../a/""#, "allow"),
        (
            json!({"outside":"$ROOT/private"}),
            r#""$ROOT/public""#,
            "allow",
        ),
        (json!({"outside":"$ROOT"}), r#""$OTHER/a""#, "ask"),
        (json!({"outside":"/secret"}), r#""$ROOT/public""#, "ask"),
        (json!({"glob":"$ROOT/*"}), r#""$ROOT/a/b""#, "allow"),
        (json!({"glob":"/tmp/**"}), "/tmp/a/../b", "allow"),
        (json!({"glob":"/tmp/**"}), "/tmp", "ask"),
        (json!({"glob":"/tmp/**"}), "/tmp2/a", "ask"),
        (json!({"glob":"/tmp/**"}), "/tmp/../etc/a", "ask"),
        (json!({"glob":"/tmp/?/a"}), "/tmp/é/a", "allow"),
        (json!({"glob":"/tmp/?"}), "/tmp/ab", "ask"),
        (json!({"glob":"/tmp/a*b"}), "/tmp/ab", "allow"),
        (json!({"glob":"/tmp/a*b"}), "/tmp/a/x/b", "allow"),
        (json!({"glob":"/tmp/a *"}), "/tmp/a", "ask"),
        (json!({"glob":"/tmp/a *"}), "'/tmp/a '", "allow"),
        (json!({"glob":"/tmp/[ab]"}), "/tmp/a", "ask"),
        (json!({"glob":"/tmp/[ab]"}), "'/tmp/[ab]'", "allow"),
        (json!({"glob":"/tmp/*"}), "/tmp/*", "ask"),
        (json!({"glob":"/tmp/*"}), "'/tmp/*'", "allow"),
    ];
    for (selector, value, expected) in cases {
        let mut policy = paths(selector.clone());
        let raw = format!("tool -- {value}");
        assert_verdict(&policy, &raw, expected);
        policy["profiles"][0]["rules"][0]["match"]["arguments"]["remainder"]["each"] =
            json!({"any":true});
        let entry = policy["profiles"][0]["rules"][0]["match"]["paths"]["all"][0]
            .as_object_mut()
            .unwrap();
        entry.remove("any");
        entry.extend(selector.as_object().unwrap().clone());
        assert_verdict(&policy, &raw, expected);
    }
    let policy = paths(json!({"exact":"/work/project/file"}));
    assert_verdict(&policy, "tool ./sub/../file", "allow");
}

#[test]
fn glob_budgets_and_repeated_stars_are_bounded_and_fail_closed() {
    let policy = paths(json!({"glob":"/*"}));
    assert_verdict(&policy, &format!("tool /{}", "a".repeat(4095)), "allow");
    assert_verdict(&policy, &format!("tool /{}", "a".repeat(4096)), "ask");
    assert_verdict(&policy, &format!("tool /{}", "é".repeat(2048)), "ask");
    let repeated = paths(json!({"glob":format!("/{}z", "*a".repeat(2000))}));
    assert_verdict(&repeated, &format!("tool /{}", "a".repeat(4095)), "ask");
    let stars = paths(json!({"glob":format!("/{}", "*".repeat(4095))}));
    assert_verdict(&stars, "tool /a/b", "allow");
}

#[test]
fn exact_length_is_action_independent_and_remainder_does_not_prove_existence() {
    let mut policy = paths(json!({"within":"/"}));
    policy["profiles"][0]["rules"][0]["match"]["arguments"]["remainder"]["each"] =
        json!({"any":true});
    assert_verdict(&policy, "tool", "allow");
    for action in ["ask", "deny"] {
        let mut policy = policy.clone();
        policy["profiles"][0]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id":"restriction","action":action,"message":"Explicit operands required.",
                "match":{"arguments":{"exact":[]}}
            }));
        assert_verdict(&policy, "tool", action);
        assert_verdict(&policy, "tool ''", "allow");
        assert_verdict(&policy, r#"tool -- "$ROOT""#, "allow");
        policy["profiles"][0]["rules"][1]["match"]["arguments"] = json!({"exact":["select"]});
        assert_verdict(&policy, "tool select", action);
        assert_verdict(&policy, "tool select target", "allow");
        policy["profiles"][0]["rules"][1]["match"]["arguments"] = json!({"prefix":["select"]});
        assert_verdict(&policy, "tool select target", action);
    }
    policy["profiles"][0]["rules"][0]["match"]["arguments"] = json!({"exact":["select"]});
    assert_verdict(&policy, "tool select", "allow");
    assert_verdict(&policy, "tool select target", "ask");
}

#[test]
fn fallback_hint_exact_matches_the_whole_list_while_prefix_matches_its_start() {
    for mode in ["exact", "prefix"] {
        let mut policy = paths(json!({"within":"/"}));
        let mut matcher = json!({"arguments":{}});
        matcher["arguments"][mode] = json!(["select"]);
        policy["profiles"][0]["fallbackHints"] = json!([{
            "id":"hint","message":"Choose a target.","match":matcher
        }]);
        let config = load_str(&policy.to_string()).unwrap();
        let profile = &config.profiles()[0];
        for (raw, exact, prefix) in [
            ("tool select", true, true),
            ("tool select target", false, true),
            ("tool select ''", false, true),
            ("tool", false, false),
            ("tool other select", false, false),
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
                cwd: "/work/project",
                regexes: &config.regexes,
            };
            assert_eq!(
                predicate_holds(profile.fallback_hints[0].r#match.as_ref().unwrap(), &facts),
                if mode == "exact" { exact } else { prefix },
                "{mode}: {raw}"
            );
        }
    }
}

#[test]
fn unrelated_roots_keep_restrictive_ask_floor_and_false_conjunct_clears_it() {
    for selector in [
        json!({"outside":"/secret"}),
        json!({"within":"$OTHER"}),
        json!({"glob":"/tmp/*"}),
    ] {
        let mut policy = paths(json!({"within":"$ROOT"}));
        policy["profiles"][0]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id":"restriction","action":"deny","message":"Restricted.",
                "match":{"paths":{"any":[entry(json!({"argument":{"index":0}}), &selector)]}}
            }));
        let output = result(&policy, r#"tool -- "$ROOT/public""#);
        assert_eq!(output["result"]["verdict"], "ask");
        assert_eq!(
            output["result"]["commands"][0]["classification"],
            "parameter"
        );
        assert!(
            output["result"]["commands"][0]["facts"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("predicate-unknown"))
        );
        policy["profiles"][0]["rules"][1]["match"]["arguments"] = json!({"exact":[]});
        assert_verdict(&policy, r#"tool -- "$ROOT/public""#, "allow");
        policy["profiles"][0]["rules"][1]["match"]
            .as_object_mut()
            .unwrap()
            .remove("arguments");
        policy["limits"] = json!({"diagnosticsBytes":1});
        let output = result(&policy, r#"tool -- "$ROOT/public""#);
        assert_eq!(output["result"]["verdict"], "ask");
        assert!(
            output["result"]["commands"][0]["facts"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("predicate-unknown"))
        );
        policy["profiles"][0]["rules"].as_array_mut().unwrap().push(json!({
            "id":"known-deny","action":"deny","message":"Denied.","match":{"arguments":{"prefix":[]}}
        }));
        assert_verdict(&policy, r#"tool -- "$ROOT/public""#, "deny");
    }
}

#[test]
fn assignment_and_redirect_targets_use_shared_selectors_with_separate_contexts() {
    let mut policy = paths(json!({"within":"/"}));
    policy["profiles"][0]["pathSources"] = json!([{"environment":{"occurrence":"all"}}]);
    let rule = &mut policy["profiles"][0]["rules"][0];
    rule["expansions"] = json!({"assignmentValues":["ROOT"],"redirectTargets":["ROOT"]});
    rule["match"]["arguments"] = json!({"exact":[]});
    rule["match"]["environment"] = json!({"all":[{
        "name":"CACHE","prefix":true,"occurrence":"all","value":{"oneOf":["$ROOT/cache"]}
    }]});
    rule["match"]["paths"] = json!({"all":[{
        "coordinate":{"environment":{"occurrence":"all"}},"within":"$ROOT"
    }]});
    policy["redirectPolicies"]["none"] = json!({
        "redirects":{"all":[{"sourceFd":"default","operator":">","occurrence":"all","target":{"kind":"parameterPath"}}]},
        "paths":{"all":[{"coordinate":{"redirect":{"operator":">","sourceFd":"default","occurrence":"all"}},"glob":"$ROOT/reports/*"}]}
    });
    assert_verdict(
        &policy,
        r#"CACHE=$ROOT/cache tool > "$ROOT/reports/out""#,
        "allow",
    );
    for raw in [
        r#"CACHE=$ROOT/other tool > "$ROOT/reports/out""#,
        r#"CACHE=$ROOT/cache tool > "$ROOT/private/out""#,
        r#"CACHE=$ROOT/cache tool > "$ROOT/reports/../private/out""#,
        r#"CACHE=$ROOT/cache tool 2> "$ROOT/reports/out""#,
        r#"CACHE=$ROOT/cache tool < "$ROOT/reports/out""#,
        r#"CACHE=$ROOT/cache tool > "$ROOT/reports/out" > "$ROOT/private/out""#,
    ] {
        assert_verdict(&policy, raw, "ask");
    }
    policy["profiles"][0]["rules"][0]["expansions"] = json!({"assignmentValues":["ROOT"]});
    assert_verdict(
        &policy,
        r#"CACHE=$ROOT/cache tool > "$ROOT/reports/out""#,
        "ask",
    );
}
