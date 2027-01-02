// Typed evidence layer (spec/shell-warden/07-command-parsing.md: parsing,
// parts, evidence states, closed evidence catalogs and coordinates).
//
// Every executable part carries exactly one evidence state:
//   complete — supported shell syntax, profile option parsing, analyzer
//              processing and resource limits yielded all typed evidence;
//   opaque   — runtime-dependent content whose words/values are not safely
//              known (active expansion, glob/brace/tilde…);
//   invalid  — malformed or unsupported structure, or a resource/evidence
//              limit overflow.
//
// allow emits only from supported complete/parameter parts after full proof;
// deny/ask may still match the typed classification (e.g. facts) or raw text.

use super::grammar::Relation;
use super::parameter::ParameterWord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceState {
    Complete,
    Parameter,
    Opaque(&'static str),
    Invalid(&'static str),
}

impl EvidenceState {
    pub fn stable_code(self) -> &'static str {
        match self {
            EvidenceState::Complete => "complete",
            EvidenceState::Parameter => "parameter-expansion",
            EvidenceState::Opaque(reason) => reason,
            EvidenceState::Invalid(reason) => reason,
        }
    }

    pub fn can_allow(self) -> bool {
        matches!(self, EvidenceState::Complete | EvidenceState::Parameter)
    }
}

/// Stable reason codes (design §Diagnostics and verdict wire).
pub mod reason {
    pub const OPAQUE_EXPANSION: &str = "opaque-expansion";
    pub const UNKNOWN_OPTION: &str = "unknown-option";
    pub const OPTION_VALUE_MISSING: &str = "option-value-missing";
    pub const INVALID_INLINE_OPTION: &str = "invalid-inline-option";
    pub const EVIDENCE_LIMIT: &str = "evidence-limit";
    pub const UNSUPPORTED_SYNTAX: &str = "unsupported-syntax";
    pub const EMPTY_COMMAND: &str = "empty-command";
    pub const ALLOW_EVIDENCE_NOT_COMPLETE: &str = "allow-evidence-not-complete";
    pub const ALLOW_COVERAGE_MISSING: &str = "allow-coverage-missing";
    pub const REQUIRED_OPTION_MISSING: &str = "required-option-missing";
    pub const OPTION_NOT_REPEATABLE: &str = "option-not-repeatable";
    pub const OPTION_NOT_ALLOWED: &str = "option-not-allowed";
    pub const OPTION_VALUE_UNCOVERED: &str = "option-value-uncovered";
    pub const REMAINDER_UNCOVERED: &str = "remainder-uncovered";
    pub const REDIRECT_POLICY_UNCOVERED: &str = "redirect-policy-uncovered";
}

/// One argv or option-value token (decoded literal; confusion-safe flags).
#[derive(Debug, Clone, PartialEq)]
pub struct ArgToken {
    pub text: String,
    pub parameter: Option<ParameterWord>,
    /// Source-proven `--literal-alias="$NAME/suffix"` candidate. This is
    /// not a leading-parameter word; only declared inline option parsing
    /// can establish its value role.
    pub inline_parameter: Option<ParameterWord>,
    /// Fully known literal value. `false` keeps the effective value unknown,
    /// even when supported parameter evidence is present.
    pub resolvable: bool,
    pub span: (usize, usize),
}

impl ArgToken {
    pub fn value(&self) -> super::value::ValueRef<'_> {
        super::value::ValueRef::new(&self.text, self.parameter.as_ref(), self.resolvable)
    }
}

/// Environment assignment evidence: literal name + literal value.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvAssign {
    pub name: String,
    pub parameter: Option<ParameterWord>,
    /// True for command-prefix assignments, false for declaration operands.
    pub prefix: bool,
    pub text: String,
    pub resolvable: bool,
    pub span: (usize, usize),
    /// 1-based occurrence ordinal in source order within the part.
    pub ordinal: u32,
}

/// Redirect evidence: closed operator, source FD (None = default), typed
/// target (literal path or FD duplication), per occurrence.
#[derive(Debug, Clone, PartialEq)]
pub struct RedirectObs {
    /// None ⇒ unsupported operator form ⇒ invalid evidence (fail-closed).
    pub op: Option<super::grammar::RedirectOp>,
    pub source_fd: Option<u32>,
    pub target: String,
    pub parameter: Option<ParameterWord>,
    pub target_resolvable: bool,
    pub is_fd_target: bool,
    pub span: (usize, usize),
    /// 1-based occurrence ordinal in source order within the part.
    pub ordinal: u32,
}

/// Analyzer fact evidence (closed catalogs; safety-relevant ones need allow
/// coverage).
#[derive(Debug, Clone, PartialEq)]
pub struct FactObs {
    pub analyzer_id: &'static str,
    pub fact_name: String,
    /// Typed (string) fact value.
    pub value: String,
    pub occurrence: u32,
    pub safety_relevant: bool,
}

/// One executable part: the complete recursive part/evidence graph node.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    pub id: usize,
    pub parent: Option<usize>,
    pub relation: Relation,
    /// Occurrence ordinal among same-relation siblings under the parent.
    pub relation_ordinal: u32,
    pub raw: String,
    /// Environment assignments (`FOO=1 cmd` / `export FOO=…` facts), source
    /// order.
    pub assigns: Vec<EnvAssign>,
    /// Decoded argv tokens (raw argument order, pre-option parsing).
    pub argv: Vec<ArgToken>,
    pub redirects: Vec<RedirectObs>,
    /// Analyzer facts (filled by the pipeline stage after profile selection).
    pub facts: Vec<FactObs>,
    pub state: EvidenceState,
    /// Literal Bash syntax-check invocation, opaque only because extraction
    /// does not enable the profile mode. Inherited observations can still
    /// prevent activation.
    pub bash_noexec_candidate: bool,
    /// `--` boundary position: option recognition ends here; every token
    /// after it is a positional argument. None = no `--` seen.
    pub dashdash: Option<usize>,
    /// Script operand index on a recognized Bash interpreter parent. Words
    /// from this index onward are not interpreter options.
    pub(super) bash_script_index: Option<usize>,
}

impl Part {
    pub fn is_complete(&self) -> bool {
        matches!(self.state, EvidenceState::Complete)
    }

    pub(super) fn requires_ordered_argv(&self) -> bool {
        // Candidates are opaque in extraction and can only become complete
        // by activating the invocation mode in the pipeline.
        self.bash_noexec_candidate && self.is_complete()
    }
}

/// Aggregate evidence for one letter command (root parts + nested graph).
#[derive(Debug, Clone)]
pub struct CommandEvidence {
    pub parts: Vec<Part>,
    /// Stable reason codes seen anywhere in the graph.
    pub reasons: Vec<&'static str>,
    /// True when the evidence-item cap blocked further collection.
    pub overflow: bool,
}

impl CommandEvidence {
    #[allow(dead_code)]
    pub fn empty(_raw: &str) -> Self {
        CommandEvidence {
            parts: Vec::new(),
            reasons: Vec::new(),
            overflow: false,
        }
    }
}
