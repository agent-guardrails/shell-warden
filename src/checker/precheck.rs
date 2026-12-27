//! Wire and diagnostics for restriction-only checks, separate from ordinary verdicts.

use super::grammar::PreCheck;
use super::letter::{Letter, MAX_LETTER_BYTES};
use serde::Serialize;
use std::iter::Peekable;
use std::str::Chars;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

const PROTOCOL: &str = "shell-warden.precheck.v1";
const FAILURE_PROTOCOL: &str = "shell-warden.precheck-failure.v1";
pub const FAILURE_EXIT: i32 = 3;
const MAX_REQUEST_BYTES: usize = MAX_LETTER_BYTES + 1024;
const MAX_CAPTURE_BYTES: usize = 4096;
const MAX_FAILURE_BYTES: usize = 8192;
const MAX_MESSAGE_CHARS: usize = 512;
const TRUNCATION_MARKER: &str = "\n… [truncated]";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    protocol: &'static str,
    cwd_provenance: &'static str,
    letter: &'a Letter,
}

fn request(letter: &Letter) -> Result<Vec<u8>, Reason> {
    let bytes = serde_json::to_vec(&Request {
        protocol: PROTOCOL,
        cwd_provenance: "caller-supplied",
        letter,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    SpawnFailed,
    Timeout,
    NonzeroExit,
    SignalExit,
    IoError,
    CleanupFailed,
}

impl Reason {
    fn description(self) -> &'static str {
        match self {
            Self::SpawnFailed => "spawn failed",
            Self::Timeout => "timed out",
            Self::NonzeroExit => "nonzero exit",
            Self::SignalExit => "terminated by signal",
            Self::IoError => "I/O failed",
            Self::CleanupFailed => "cleanup failed",
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure<'a> {
    protocol: &'static str,
    invocation_id: &'a str,
    check_id: &'a str,
    reason: Reason,
    message: String,
}

impl<'a> Failure<'a> {
    fn new(check: &'a PreCheck, invocation_id: &'a str, reason: Reason, message: String) -> Self {
        Self {
            protocol: FAILURE_PROTOCOL,
            invocation_id,
            check_id: &check.id,
            reason,
            message,
        }
    }

    fn fault(check: &'a PreCheck, invocation_id: &'a str, reason: Reason) -> Self {
        let prefix = format!("Check {} failed ({}):\n", check.id, reason.description());
        Self::new(
            check,
            invocation_id,
            reason,
            bounded_message(prefix, &fallback(check), false),
        )
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, Reason> {
        let bytes = serde_json::to_vec(self).map_err(|_| Reason::IoError)?;
        if bytes.len() > MAX_FAILURE_BYTES {
            return Err(Reason::IoError);
        }
        Ok(bytes)
    }
}

/// Evaluate in config order, stopping at the first restriction or fault.
/// For the one-shot checker, which owns child reaping. The caller must have
/// validated both the complete configuration and letter.
pub fn run<'a>(checks: &'a [PreCheck], letter: &'a Letter) -> Result<(), Failure<'a>> {
    let Some(first) = checks.first() else {
        return Ok(());
    };
    let invocation = &letter.invocation.id;
    let bytes = request(letter).map_err(|reason| Failure::fault(first, invocation, reason))?;
    for check in checks {
        apply_outcome(check, invocation, run_one(check, &bytes))?;
    }
    Ok(())
}

fn apply_outcome<'a>(
    check: &'a PreCheck,
    invocation: &'a str,
    outcome: Result<Option<NonzeroExit>, Reason>,
) -> Result<(), Failure<'a>> {
    match outcome {
        Ok(None) => Ok(()),
        Ok(Some(exit)) => {
            let explanation = exit
                .capture
                .usable_text()
                .unwrap_or_else(|| fallback(check));
            let prefix = format!("Check {} failed (exit {}):\n", check.id, exit.code);
            let message = bounded_message(prefix, &explanation, exit.capture.truncated);
            Err(Failure::new(
                check,
                invocation,
                Reason::NonzeroExit,
                message,
            ))
        }
        Err(reason) => Err(Failure::fault(check, invocation, reason)),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix::run_one;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_one(_: &PreCheck, _: &[u8]) -> Result<Option<NonzeroExit>, Reason> {
    Err(Reason::SpawnFailed)
}

fn fallback(check: &PreCheck) -> String {
    let text = sanitize(&check.message);
    if text.is_empty() {
        "The check did not pass.".to_owned()
    } else {
        text
    }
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
            '\u{061c}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}' => {}
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out.trim().to_owned()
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
