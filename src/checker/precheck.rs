//! Request and diagnostic handling for restriction-only allow-rule checks.

use super::grammar::{CheckFailureAction, Rule, RuleCheck};
use super::letter::{Command, MAX_LETTER_BYTES};
use super::pipeline::DENY_FALLBACK_MESSAGE;
use super::verdict::MAX_MESSAGE_CHARS;
use serde::Serialize;
use std::iter::Peekable;
use std::str::Chars;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

const MAX_REQUEST_BYTES: usize = MAX_LETTER_BYTES + 1024;
const EXECUTION_BUDGET: Duration = Duration::from_millis(2000);
const MAX_CAPTURE_BYTES: usize = 4096;
const TRUNCATION_MARKER: &str = "\n… [truncated]";

#[derive(Serialize)]
struct Request<'a> {
    cwd: &'a str,
    command: &'a str,
}

fn request(command: &Command) -> Result<Vec<u8>, Reason> {
    let bytes = serde_json::to_vec(&Request {
        cwd: &command.cwd,
        command: &command.raw,
    })
    .map_err(|_| Reason::IoError)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(Reason::IoError);
    }
    Ok(bytes)
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    truncated: bool,
}

impl Capture {
    fn remaining(&self) -> usize {
        MAX_CAPTURE_BYTES - self.bytes.len()
    }

    fn extend(&mut self, data: &[u8]) {
        let keep = self.remaining().min(data.len());
        self.bytes.extend_from_slice(&data[..keep]);
        self.truncated |= keep < data.len();
    }

    fn usable_text(&self) -> Option<String> {
        let text = match std::str::from_utf8(&self.bytes) {
            Ok(text) => text,
            Err(error) if self.truncated && error.error_len().is_none() => {
                std::str::from_utf8(&self.bytes[..error.valid_up_to()]).ok()?
            }
            Err(_) => return None,
        };
        let text = sanitize(text);
        (!text.is_empty()).then_some(text)
    }
}

struct NonzeroExit {
    code: i32,
    capture: Capture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    SpawnFailed,
    Timeout,
    BudgetExhausted,
    SignalExit,
    IoError,
    CleanupFailed,
}

impl Reason {
    fn description(self) -> &'static str {
        match self {
            Self::SpawnFailed => "spawn failed",
            Self::Timeout => "timed out",
            Self::BudgetExhausted => "execution budget exhausted",
            Self::SignalExit => "terminated by signal",
            Self::IoError => "I/O failed",
            Self::CleanupFailed => "cleanup failed",
        }
    }
}

/// Shared by the letter's commands, but started only when the first check runs.
#[derive(Default)]
pub(super) struct CheckBudget {
    deadline: Option<Instant>,
}

impl CheckBudget {
    /// The caller has validated the full configuration and letter and owns
    /// both execution order and the static coverage decision.
    pub(super) fn run(
        &mut self,
        rule: &Rule,
        check: &RuleCheck,
        command: &Command,
    ) -> Result<(), String> {
        let start = Instant::now();
        let shared_deadline = *self.deadline.get_or_insert(start + EXECUTION_BUDGET);
        let deadline = shared_deadline.min(start + Duration::from_millis(check.timeout_ms.into()));
        let outcome = if start >= shared_deadline {
            Err(Reason::BudgetExhausted)
        } else {
            request(command).and_then(|bytes| run_one(check, &bytes, deadline))
        };
        apply_outcome(&rule.id, rule.message.as_deref(), check.on_failure, outcome)
    }
}

fn apply_outcome(
    rule_id: &str,
    rule_message: Option<&str>,
    action: CheckFailureAction,
    outcome: Result<Option<NonzeroExit>, Reason>,
) -> Result<(), String> {
    let (cause, explanation, capture_truncated) = match outcome {
        Ok(None) => return Ok(()),
        Ok(Some(exit)) => (
            format!("exit {}", exit.code),
            exit.capture.usable_text(),
            exit.capture.truncated,
        ),
        Err(reason) => (reason.description().to_owned(), None, false),
    };
    let explanation = explanation.unwrap_or_else(|| fallback(rule_message, action));
    // Keep the identifier recognizable without inserting terminal/control
    // characters or expanding it past the prefix budget.
    let rule_id: String = rule_id
        .chars()
        .map(|c| if nonprinting(c) { '�' } else { c })
        .collect();
    let prefix = format!("Rule {rule_id} check failed ({cause}):\n");
    Err(bounded_message(prefix, &explanation, capture_truncated))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix::run_one;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_one(_: &RuleCheck, _: &[u8], _: Instant) -> Result<Option<NonzeroExit>, Reason> {
    Err(Reason::SpawnFailed)
}

fn fallback(rule_message: Option<&str>, action: CheckFailureAction) -> String {
    rule_message
        .map(sanitize)
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| match action {
            CheckFailureAction::Deny => DENY_FALLBACK_MESSAGE.to_owned(),
            CheckFailureAction::Ask => "confirmation required by shell-warden policy".to_owned(),
        })
}

fn bounded_message(mut prefix: String, explanation: &str, capture_truncated: bool) -> String {
    let budget = MAX_MESSAGE_CHARS - prefix.chars().count();
    if capture_truncated || explanation.chars().count() > budget {
        let available = budget - TRUNCATION_MARKER.chars().count();
        prefix.extend(explanation.chars().take(available));
        prefix.push_str(TRUNCATION_MARKER);
    } else {
        prefix.push_str(explanation);
    }
    prefix
}

// Treat script text only as display data. Preserve useful line breaks, but
// remove terminal instructions (including their parameters) and controls.
fn sanitize(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string(&mut chars);
                }
                _ => {
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    chars.next_if(|c| ('0'..='~').contains(c));
                }
            },
            '\u{9b}' => skip_csi(&mut chars),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => skip_string(&mut chars),
            '\r' => {
                chars.next_if_eq(&'\n');
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push(' '),
            c if !nonprinting(c) => out.push(c),
            _ => {}
        }
    }
    out.trim().to_owned()
}

fn nonprinting(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'
                | '\u{200e}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
}

fn skip_csi(chars: &mut Peekable<Chars<'_>>) {
    while chars.next_if(|c| (' '..='?').contains(c)).is_some() {}
    chars.next_if(|c| ('@'..='~').contains(c));
}

fn skip_string(chars: &mut Peekable<Chars<'_>>) {
    while let Some(c) = chars.next() {
        if matches!(c, '\x07' | '\u{9c}') || (c == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
            break;
        }
    }
}
