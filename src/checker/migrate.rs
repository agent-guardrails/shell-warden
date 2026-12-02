//! Explicit offline migration. The active loader never translates old policies.

use super::config::{load_str, parse_value};
use serde_json::Value;

/// Preserve v3 verdict semantics; reject ambiguous legacy dollar literals.
/// The returned document is complete and v4-validated, or nothing is returned.
pub fn v3(source: &str, text: &str) -> Result<String, String> {
    let migrate = || {
        let mut value = parse_value(text)?;
        if value.get("version").and_then(Value::as_u64) != Some(3) {
            return Err("migration requires configuration version 3".to_owned());
        }
        audit(&value, "", "configuration")?;
        if let Some(profiles) = value.get_mut("profiles").and_then(Value::as_array_mut) {
            for profile in profiles {
                if let Some(rules) = profile.get_mut("rules").and_then(Value::as_array_mut) {
                    for rule in rules {
                        if matches!(rule["action"].as_str(), Some("ask" | "deny"))
                            && let Some(matcher) = rule.get_mut("match")
                        {
                            ordinary(matcher)?;
                        }
                    }
                }
                if let Some(hints) = profile
                    .get_mut("fallbackHints")
                    .and_then(Value::as_array_mut)
                {
                    for hint in hints {
                        if let Some(matcher) = hint.get_mut("match") {
                            ordinary(matcher)?;
                        }
                    }
                }
            }
        }
        value["version"] = Value::from(4);
        // Compact output preserves small configured byte budgets where possible.
        let output = format!(
            "{}\n",
            serde_json::to_string(&value).map_err(|e| e.to_string())?
        );
        load_str(&output)?;
        Ok(output)
    };
    migrate().map_err(|e| format!("{source}: {e}"))
}

fn ordinary(matcher: &mut Value) -> Result<(), String> {
    if let Some(arguments) = matcher.get_mut("arguments").and_then(Value::as_object_mut)
        && let Some(exact) = arguments.remove("exact")
    {
        if arguments.contains_key("prefix") {
            return Err("migration refuses mixed exact/prefix argument selectors".into());
        }
        arguments.insert("prefix".into(), exact);
    }
    Ok(())
}

fn audit(value: &Value, pointer: &str, owner: &str) -> Result<(), String> {
    match value {
        Value::Array(values) => {
            for (i, value) in values.iter().enumerate() {
                audit(value, &format!("{pointer}/{i}"), owner)?;
            }
        }
        Value::Object(object) => {
            let owner = object
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| owner.to_owned(), |id| format!("{owner}, id={id:?}"));
            // Only selector slots whose interpretation changes are audited.
            // Sequence exact/prefix strings and unrelated metadata stay literal.
            let path_selector = pointer.ends_with("/path") || object.contains_key("coordinate");
            for (key, value) in object {
                let at = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                if key == "oneOf" {
                    if let Some(entries) = value.as_array() {
                        for (i, entry) in entries.iter().enumerate() {
                            dollar(entry, &format!("{at}/{i}"), &owner)?;
                        }
                    }
                } else if path_selector && matches!(key.as_str(), "exact" | "within" | "outside") {
                    dollar(value, &at, &owner)?;
                } else if path_selector && key == "glob" {
                    return Err(format!("{owner} {at}: glob is not a v3 path selector"));
                }
                let owner = if pointer == "/redirectPolicies" {
                    format!("redirect bundle {key:?}")
                } else {
                    owner.clone()
                };
                audit(value, &at, &owner)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn dollar(value: &Value, pointer: &str, owner: &str) -> Result<(), String> {
    if value.as_str().is_some_and(|s| s.contains('$')) {
        return Err(format!(
            "{owner} {pointer}: legacy dollar literal {value}; explicit owner migration required"
        ));
    }
    Ok(())
}
