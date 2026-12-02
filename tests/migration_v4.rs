use serde_json::{Value, json};
use shell_warden::checker::{
    config::load_str,
    matcher::{PartFacts, predicate_holds},
    migrate, split,
};

fn policy() -> Value {
    json!({
        "version":3,
        "defaults":{"action":"ask","redirectPolicy":"none"},
        "redirectPolicies":{"none":{"redirects":{"none":true},"paths":{"none":true}}},
        "profiles":[{
            "id":"tool","executables":["tool"],"options":{},
            "rules":[
                {"id":"restrict","action":"deny","match":{"arguments":{"exact":["remove"]}}},
                {"id":"ask","action":"ask","match":{"arguments":{"exact":[]}}},
                {"id":"allow","action":"allow","match":{
                    "arguments":{"exact":[]},"options":{"none":true},"environment":{"none":true},
                    "paths":{"none":true},"facts":{"none":true},"nestedParts":{"none":true}
                }}
            ],
            "fallbackHints":[
                {"id":"hint","message":"Choose a target.","match":{"arguments":{"exact":["select"]}}},
                {"id":"unconditional","message":"Review this command."}
            ]
        }]
    })
}

#[test]
fn migration_preserves_action_specific_sequence_meaning_and_metadata() {
    let before = policy();
    let output = migrate::v3("policy.jsonc", &before.to_string()).unwrap();
    assert!(load_str(&output).is_ok());
    let after: Value = serde_json::from_str(&output).unwrap();
    let mut expected = before;
    expected["version"] = json!(4);
    for (pointer, prefix) in [
        ("/profiles/0/rules/0/match/arguments", json!(["remove"])),
        ("/profiles/0/rules/1/match/arguments", json!([])),
        (
            "/profiles/0/fallbackHints/0/match/arguments",
            json!(["select"]),
        ),
    ] {
        *expected.pointer_mut(pointer).unwrap() = json!({"prefix":prefix});
    }
    assert_eq!(after, expected);
}

#[test]
fn migrated_hint_keeps_prefix_matching_while_v4_hint_exact_matches_the_whole_list() {
    let input = policy();
    let migrated = load_str(&migrate::v3("hints.json", &input.to_string()).unwrap()).unwrap();
    let mut native = input;
    native["version"] = json!(4);
    let native = load_str(&native.to_string()).unwrap();
    for (raw, migrated_matches, native_matches) in [
        ("tool select", true, true),
        ("tool select target", true, false),
        ("tool select ''", true, false),
        ("tool", false, false),
        ("tool other select", false, false),
    ] {
        let graph = split::extract(raw);
        let part = &graph.parts[0];
        for (config, expected) in [(&migrated, migrated_matches), (&native, native_matches)] {
            let profile = &config.profiles()[0];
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
                expected,
                "{raw}"
            );
        }
    }
}

#[test]
fn migration_stops_at_precise_ambiguous_selector_and_preserves_metadata_dollars() {
    let mut input = policy();
    input["profiles"][0]["rules"][0]["message"] = json!("Costs $5; '$HOME' is data.");
    input["profiles"][0]["rules"][0]["match"]["arguments"]["exact"] = json!(["$HOME"]);
    assert!(migrate::v3("source.jsonc", &input.to_string()).is_ok());
    input["profiles"][0]["rules"][0]["match"]["environment"] =
        json!({"any":[{"name":"CACHE","value":{"oneOf":["cost$5"]}}]});
    let error = migrate::v3("source.jsonc", &input.to_string()).unwrap_err();
    for expected in [
        "source.jsonc",
        "tool",
        "restrict",
        "/profiles/0/rules/0/match/environment/any/0/value/oneOf/0",
        "\"cost$5\"",
    ] {
        assert!(error.contains(expected), "{error}");
    }
    input["profiles"][0]["rules"][0]["match"]
        .as_object_mut()
        .unwrap()
        .remove("environment");
    input["redirectPolicies"]["io"] = json!({
        "redirects":{"none":true},
        "paths":{"all":[{"coordinate":{"redirect":{"operator":">","sourceFd":"default","occurrence":"all"}},"within":"/tmp/$HOME"}]}
    });
    let error = migrate::v3("source.jsonc", &input.to_string()).unwrap_err();
    assert!(error.contains("redirect bundle \"io\""), "{error}");
    assert!(
        error.contains("/redirectPolicies/io/paths/all/0/within"),
        "{error}"
    );
}

#[test]
fn migration_is_explicit_and_never_weakens_strict_parsing() {
    for input in [
        "{\"version\":3,\"version\":3}",
        "{\"version\":4}",
        "{\"version\":3} trailing",
        "{\"version\":3,\"profiles\":null}",
    ] {
        assert!(migrate::v3("bad.json", input).is_err());
    }
    assert!(load_str(&policy().to_string()).is_err());
}
