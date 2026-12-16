//! Typed policy expressions and lexical paths. No environment or filesystem I/O.

use super::grammar::MAX_PATH_BYTES;
use super::parameter::{ParameterWord, is_name};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy)]
pub enum ValueRef<'a> {
    Literal(&'a str),
    Parameter(&'a ParameterWord),
    Opaque,
}

impl<'a> ValueRef<'a> {
    pub fn new(text: &'a str, parameter: Option<&'a ParameterWord>, known: bool) -> Self {
        match (known, parameter) {
            (true, None) => Self::Literal(text),
            (false, Some(parameter)) => Self::Parameter(parameter),
            _ => Self::Opaque,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Expression {
    Literal(String),
    Parameter { name: String, suffix: String },
}

/// Compiled when deserializing policy, never reconstructed from displayed argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyValue {
    source: String,
    expression: Expression,
}

impl PolicyValue {
    fn parse(source: String) -> Result<Self, String> {
        let expression = if let Some(rest) = source.strip_prefix('$') {
            let (name, suffix) = if let Some(braced) = rest.strip_prefix('{') {
                braced.split_once('}').ok_or("unclosed policy parameter")?
            } else {
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                (&rest[..end], &rest[end..])
            };
            if !is_name(name) || name.len() > 128 {
                return Err("policy parameter requires one simple variable name".into());
            }
            if suffix.contains(['$', '`']) {
                return Err(
                    "policy parameter suffix must be literal, without dollar or backtick".into(),
                );
            }
            Expression::Parameter {
                name: name.into(),
                suffix: suffix.into(),
            }
        } else {
            Expression::Literal(source.clone())
        };
        Ok(Self { source, expression })
    }

    pub fn equivalent(&self, other: &Self) -> bool {
        self.expression == other.expression
    }

    /// None means an unknown runtime comparison, not a negative match.
    pub fn matches(&self, value: ValueRef<'_>) -> Option<bool> {
        match (&self.expression, value) {
            (Expression::Literal(expected), ValueRef::Literal(actual)) => Some(expected == actual),
            (Expression::Parameter { name, suffix }, ValueRef::Parameter(actual)) => {
                Some(name == &actual.name && suffix == &actual.suffix)
            }
            (Expression::Parameter { .. }, ValueRef::Literal(_)) => Some(false),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for PolicyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl Serialize for PolicyValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

impl std::str::FromStr for PolicyValue {
    type Err = String;
    fn from_str(source: &str) -> Result<Self, Self::Err> {
        Self::parse(source.to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Root {
    Absolute,
    Parameter(String),
}

#[derive(Debug, Clone, Copy)]
pub enum PathMode {
    Exact,
    Within,
    Outside,
    Glob,
}

/// One compiled path root shared by token selectors and coordinate coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPath {
    source: String,
    root: Root,
    components: Vec<String>,
    glob: Vec<char>,
    bare_parameter: bool,
}

impl PolicyPath {
    pub fn parse(source: String) -> Result<Self, String> {
        if source.len() > MAX_PATH_BYTES {
            return Err(format!(
                "path selector exceeds {MAX_PATH_BYTES} UTF-8 bytes"
            ));
        }
        let expression = PolicyValue::parse(source.clone())?;
        let (root, suffix) = match expression.expression {
            Expression::Literal(path) if path.starts_with('/') => (Root::Absolute, path),
            Expression::Parameter { name, suffix }
                if suffix.is_empty() || suffix.starts_with('/') =>
            {
                (Root::Parameter(name), suffix)
            }
            _ => {
                return Err("path root must be an absolute lexical path or a symbolic root".into());
            }
        };
        // Preserve the v3 allowance for one trailing slash on literal roots.
        // Parent/dot components and doubled separators are never silently widened.
        if suffix.contains("//") || suffix.split('/').any(|c| matches!(c, "." | "..")) {
            return Err("path selector root is not a normalized lexical path".into());
        }
        let components = suffix
            .split('/')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect();
        let mut glob = Vec::new();
        for ch in suffix.chars() {
            if ch != '*' || glob.last() != Some(&'*') {
                glob.push(ch);
            }
        }
        let bare_parameter = matches!(root, Root::Parameter(_)) && suffix.is_empty();
        Ok(Self {
            source,
            root,
            components,
            glob,
            bare_parameter,
        })
    }

    pub fn matches(&self, value: ValueRef<'_>, cwd: &str, mode: PathMode) -> Option<bool> {
        let (root, components, empty_suffix) = match value {
            ValueRef::Literal(path) => (Root::Absolute, literal_components(path, cwd), false),
            ValueRef::Parameter(parameter) => {
                if !parameter.suffix.is_empty() && !parameter.suffix.starts_with('/') {
                    return None;
                }
                (
                    Root::Parameter(parameter.name.clone()),
                    normalize_components(&parameter.suffix, true)?,
                    parameter.suffix.is_empty(),
                )
            }
            ValueRef::Opaque => return None,
        };
        if root != self.root {
            return None;
        }
        let within = components.starts_with(&self.components);
        Some(match mode {
            PathMode::Exact => {
                components == self.components && (!self.bare_parameter || empty_suffix)
            }
            PathMode::Within => within,
            PathMode::Outside => !within,
            PathMode::Glob => {
                let text = if components.is_empty() && matches!(root, Root::Parameter(_)) {
                    String::new()
                } else {
                    format!("/{}", components.join("/"))
                };
                if text.len() > MAX_PATH_BYTES {
                    return None;
                }
                glob_matches(&text, &self.glob)
            }
        })
    }
}

impl<'de> Deserialize<'de> for PolicyPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl Serialize for PolicyPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

impl std::str::FromStr for PolicyPath {
    type Err = String;
    fn from_str(source: &str) -> Result<Self, Self::Err> {
        Self::parse(source.to_owned())
    }
}

pub fn literal_components(path: &str, cwd: &str) -> Vec<String> {
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{cwd}/{path}")
    };
    normalize_components(&joined, false).unwrap_or_default()
}

fn normalize_components(path: &str, bounded: bool) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." if out.is_empty() && bounded => return None,
            ".." => {
                out.pop();
            }
            component => out.push(component.to_owned()),
        }
    }
    Some(out)
}

/// Whole-string Unicode-scalar glob, rolling dynamic program: O(P*S), O(P).
fn glob_matches(subject: &str, pattern: &[char]) -> bool {
    let mut row = vec![false; pattern.len() + 1];
    row[0] = true;
    for (i, ch) in pattern.iter().enumerate() {
        row[i + 1] = *ch == '*' && row[i];
    }
    for ch in subject.chars() {
        let mut diagonal = row[0];
        row[0] = false;
        for (i, expected) in pattern.iter().enumerate() {
            let previous = row[i + 1];
            row[i + 1] = if *expected == '*' {
                row[i] || previous
            } else {
                diagonal && (*expected == '?' || *expected == ch)
            };
            diagonal = previous;
        }
    }
    row[pattern.len()]
}
