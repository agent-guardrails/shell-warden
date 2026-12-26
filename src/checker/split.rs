// Recursive executable-part extraction (07 §7.2 + design/shell-warden-config-
// v2.md §Parsing). The checker's own split — never trusts the harness: each
// letter command is always scanned from its raw string. Every part retains
// raw text, span/class evidence, parent ID, relation and relation ordinal.
//
// The closed relation enum (grammar::Relation):
//   chain — operator-bounded executable segments;
//   pipeline — segment following `|`;
//   wrapper — retained interpreter and command children (bash/sh -c, Bash
//             script operands, sudo, nohup, nice, timeout, env);
//   commandSubstitution — inner text of `$(…)`, backticks and process
//             substitution, split recursively;
//   analyzerCommand — parts emitted by an analyzer (xargs-v1 operand).

use super::evidence::{
    ArgToken, CommandEvidence, EnvAssign, EvidenceState, Part, RedirectObs, reason,
};
use super::grammar::Relation;
use super::parse::{self, Operator, RawRedirOp, TokKind};

pub const MAX_SPLIT_DEPTH: usize = 32;

/// Extract the complete part/evidence graph for one raw command.
pub fn extract(raw: &str) -> CommandEvidence {
    if raw.trim().is_empty() {
        return CommandEvidence {
            parts: Vec::new(),
            reasons: vec![reason::EMPTY_COMMAND],
            overflow: false,
        };
    }
    let mut graph = CommandEvidence {
        parts: Vec::new(),
        reasons: Vec::new(),
        overflow: false,
    };
    extract_raw(raw, 0, Relation::Chain, None, None, &mut graph);
    graph
}

fn extract_raw(
    raw: &str,
    depth: usize,
    relation: Relation,
    parent: Option<usize>,
    inherited: Option<&Part>,
    graph: &mut CommandEvidence,
) {
    if depth > MAX_SPLIT_DEPTH {
        // 07 §7.2: retain current-level evidence so invalid ask/deny rules
        // can still identify the executable, but never recurse past the cap.
        let scanned = parse::scan(raw);
        for seg in &scanned.segments {
            let (mut assigns, mut argv, mut redirects) = segment_observations(seg);
            retain_overflow_marker(seg, &mut argv, &redirects);
            inherit_observations(inherited, &mut assigns, &mut redirects);
            let part_relation = if scanned.malformed || seg.heredoc {
                relation
            } else {
                segment_relation(seg, relation)
            };
            let ordinal = next_ordinal(graph, part_relation, parent);
            push_part(
                seg.raw.trim().to_string(),
                part_relation,
                ordinal,
                parent,
                assigns,
                argv,
                redirects,
                EvidenceState::Invalid(reason::EVIDENCE_LIMIT),
                None,
                graph,
            );
        }
        return;
    }
    let scanned = parse::scan(raw);
    for seg in &scanned.segments {
        if scanned.malformed || seg.heredoc {
            split_heredoc_like(seg, relation, parent, depth, inherited, graph);
            continue;
        }
        let seg_relation = segment_relation(seg, relation);
        let (mut assigns, argv, mut redirects) = segment_observations(seg);
        inherit_observations(inherited, &mut assigns, &mut redirects);
        let state = observations_state(&assigns, &argv, &redirects);
        let ordinal = next_ordinal(graph, seg_relation, parent);
        // Record the owner first so every executable child has a real parent
        // and a larger ID. Reverse-ID evaluation still reduces children first.
        let (part_id, _) = push_part(
            seg.raw.trim().to_string(),
            seg_relation,
            ordinal,
            parent,
            assigns,
            argv,
            redirects,
            state,
            None,
            graph,
        );
        for (inner, _span) in seg
            .items
            .iter()
            .filter_map(|it| match it {
                parse::Item::Tok(t) if !t.subtexts.is_empty() => Some(t.subtexts.clone()),
                _ => None,
            })
            .flatten()
            .chain(
                seg.redirects
                    .iter()
                    .flat_map(|redirect| redirect.target.subtexts.clone()),
            )
        {
            extract_raw(
                &inner,
                depth + 1,
                Relation::CommandSubstitution,
                Some(part_id),
                inherited,
                graph,
            );
        }

        // Extract command operands while retaining the participating parent.
        let part = graph.parts[part_id].clone();
        unwrap_wrapper(part, part_id, depth, graph);
    }
}

fn segment_relation(seg: &parse::Segment, inherited: Relation) -> Relation {
    if inherited != Relation::Chain {
        return inherited;
    }
    match seg.sep {
        Some(Operator::Pipe) => Relation::Pipeline,
        _ => Relation::Chain,
    }
}

fn segment_observations(seg: &parse::Segment) -> (Vec<EnvAssign>, Vec<ArgToken>, Vec<RedirectObs>) {
    let mut assigns: Vec<EnvAssign> = Vec::new();
    let mut argv: Vec<ArgToken> = Vec::new();
    let mut declaration_head = false;
    for tok in seg.items.iter().filter_map(|it| match it {
        parse::Item::Tok(t) if t.kind == TokKind::Word => Some(t),
        _ => None,
    }) {
        let destination = tok
            .source
            .split_once('=')
            .map(|(name, _)| name)
            .filter(|name| super::parameter::is_name(name))
            .or_else(|| {
                (declaration_head && argv.len() == 1 && tok.resolvable)
                    .then(|| tok.text.split_once('=').map(|(name, _)| name))
                    .flatten()
                    .filter(|name| super::parameter::is_name(name))
            });
        let prefix = argv.is_empty();
        let declaration = argv.len() == 1 && declaration_head;
        if (prefix || declaration)
            && let Some(name) = destination
        {
            assigns.push(EnvAssign {
                name: name.to_string(),
                parameter: tok.assignment_parameter().map(|(_, value)| value),
                prefix,
                text: tok.text.clone(),
                resolvable: tok.resolvable,
                span: tok.span,
                ordinal: (assigns.len() + 1) as u32,
            });
            continue;
        }
        if argv.is_empty() {
            declaration_head = tok.source == "export";
        }
        argv.push(ArgToken {
            text: tok.text.clone(),
            parameter: tok.parameter(),
            inline_parameter: tok.inline_parameter(),
            resolvable: tok.resolvable,
            span: tok.span,
        });
    }

    let redirects: Vec<RedirectObs> = seg
        .redirects
        .iter()
        .enumerate()
        .map(|(index, redirect)| RedirectObs {
            op: match redirect.op {
                RawRedirOp::Supported(op) => Some(op),
                RawRedirOp::Unsupported => None,
            },
            source_fd: redirect.source_fd,
            target: redirect.target.text.clone(),
            parameter: match redirect.op {
                RawRedirOp::Supported(
                    super::grammar::RedirectOp::Out | super::grammar::RedirectOp::AppendOut,
                ) => redirect.target.parameter(),
                _ => None,
            },
            target_resolvable: redirect.target.resolvable,
            is_fd_target: matches!(
                redirect.op,
                RawRedirOp::Supported(
                    super::grammar::RedirectOp::DupOut | super::grammar::RedirectOp::DupIn
                )
            ) && redirect.target.is_fd_operand(),
            span: redirect.span,
            ordinal: index as u32 + 1,
        })
        .collect();
    (assigns, argv, redirects)
}

pub(super) fn observations_state(
    assigns: &[EnvAssign],
    argv: &[ArgToken],
    redirects: &[RedirectObs],
) -> EvidenceState {
    if redirects.iter().any(|r| r.op.is_none()) {
        return EvidenceState::Invalid(reason::UNSUPPORTED_SYNTAX);
    }
    let opaque = argv
        .iter()
        .any(|a| !a.resolvable && a.parameter.is_none() && a.inline_parameter.is_none())
        || assigns
            .iter()
            .any(|a| !a.resolvable && a.parameter.is_none())
        || redirects
            .iter()
            .any(|r| !r.target_resolvable && r.parameter.is_none())
        || argv.first().is_some_and(|a| !a.resolvable);
    let parameter = argv
        .iter()
        .any(|a| a.parameter.is_some() || a.inline_parameter.is_some())
        || assigns.iter().any(|a| a.parameter.is_some())
        || redirects.iter().any(|r| r.parameter.is_some());
    // Unknown wrapper/interpreter operands are not ordinary positional values.
    // Structural names never select profiles or grant parameter permissions.
    let wrapper = parameter
        && argv
            .first()
            .is_some_and(|a| match super::executable::basename(&a.text) {
                Some("bash" | "sh") => argv.iter().skip(1).any(|a| !a.resolvable),
                Some("sudo" | "nohup" | "nice" | "timeout" | "env" | "xargs") => true,
                _ => false,
            });
    let dynamic_code_or_destination = argv.first().is_some_and(|head| {
        let name = super::executable::basename(&head.text);
        matches!(
            name,
            Some(
                "export"
                    | "eval"
                    | "exec"
                    | "command"
                    | "builtin"
                    | "source"
                    | "bash"
                    | "sh"
                    | "node"
                    | "nodejs"
                    | "python"
                    | "python2"
                    | "python3"
                    | "perl"
                    | "awk"
                    | "ruby"
                    | "php"
                    | "lua"
                    | "Rscript"
                    | "deno"
                    | "bun"
            )
        ) && argv.iter().skip(1).any(|a| !a.resolvable)
    });
    // Remaining declaration words containing `=` include append assignments
    // and other unsupported forms. They cannot use ordinary argument grants.
    let unmodeled_declaration = argv.first().is_some_and(|head| head.text == "export")
        && argv.iter().skip(1).any(|arg| arg.text.contains('='));
    if opaque || wrapper || dynamic_code_or_destination || unmodeled_declaration {
        EvidenceState::Opaque(reason::OPAQUE_EXPANSION)
    } else if parameter {
        EvidenceState::Parameter
    } else {
        EvidenceState::Complete
    }
}

fn retain_overflow_marker(
    seg: &parse::Segment,
    argv: &mut Vec<ArgToken>,
    redirects: &[RedirectObs],
) {
    if argv.is_empty() && redirects.is_empty() {
        argv.push(ArgToken {
            parameter: None,
            inline_parameter: None,
            text: seg.raw.trim().to_string(),
            resolvable: false,
            span: seg.span,
        });
    }
}

fn state_at_depth(depth: usize, state: EvidenceState) -> EvidenceState {
    if depth > MAX_SPLIT_DEPTH {
        EvidenceState::Invalid(reason::EVIDENCE_LIMIT)
    } else {
        state
    }
}

// Apply outer shell obligations before recursive wrapper extraction, so a
// nested interpreter sees inherited assignments when determining opacity.
fn inherit_observations(
    inherited: Option<&Part>,
    assigns: &mut Vec<EnvAssign>,
    redirects: &mut Vec<RedirectObs>,
) {
    let Some(parent) = inherited else { return };
    assigns.splice(..0, parent.assigns.iter().cloned());
    redirects.splice(..0, parent.redirects.iter().cloned());
    for (i, assignment) in assigns.iter_mut().enumerate() {
        assignment.ordinal = i as u32 + 1;
    }
    for (i, redirect) in redirects.iter_mut().enumerate() {
        redirect.ordinal = i as u32 + 1;
    }
}

fn split_heredoc_like(
    seg: &parse::Segment,
    relation: Relation,
    parent: Option<usize>,
    depth: usize,
    inherited: Option<&Part>,
    graph: &mut CommandEvidence,
) {
    // heredoc/here-string and malformed structure: invalid, but keep argv so
    // deny/ask still match the typed classification / raw text.
    let mut assigns: Vec<EnvAssign> = Vec::new();
    let mut argv: Vec<ArgToken> = Vec::new();
    for tok in seg.items.iter().filter_map(|it| match it {
        parse::Item::Tok(t) if t.kind == TokKind::Word => Some(t),
        _ => None,
    }) {
        if argv.is_empty()
            && let Some((name, _)) = tok.source.split_once('=')
            && super::parameter::is_name(name)
        {
            assigns.push(EnvAssign {
                name: name.to_string(),
                parameter: None,
                prefix: true,
                text: tok.text.clone(),
                resolvable: tok.resolvable,
                span: tok.span,
                ordinal: (assigns.len() + 1) as u32,
            });
            continue;
        }
        argv.push(ArgToken {
            text: tok.text.clone(),
            parameter: None,
            inline_parameter: None,
            resolvable: tok.resolvable,
            span: tok.span,
        });
    }
    let state = EvidenceState::Invalid(reason::UNSUPPORTED_SYNTAX);
    let mut redirects = Vec::new();
    inherit_observations(inherited, &mut assigns, &mut redirects);
    let ordinal = next_ordinal(graph, relation, parent);
    let (part_id, _) = push_part(
        seg.raw.trim().to_string(),
        relation,
        ordinal,
        parent,
        assigns,
        argv,
        redirects,
        state,
        None,
        graph,
    );
    let part = graph.parts[part_id].clone();
    unwrap_wrapper(part, part_id, depth, graph);
}

#[allow(clippy::too_many_arguments)]
fn push_part(
    raw: String,
    relation: Relation,
    ordinal: u32,
    parent: Option<usize>,
    assigns: Vec<EnvAssign>,
    argv: Vec<ArgToken>,
    redirects: Vec<RedirectObs>,
    state: EvidenceState,
    dashdash: Option<usize>,
    graph: &mut CommandEvidence,
) -> (usize, bool) {
    let id = graph.parts.len();
    let truncated = graph.overflow;
    graph.parts.push(Part {
        id,
        parent,
        relation,
        relation_ordinal: ordinal,
        raw,
        assigns,
        argv: if truncated { Vec::new() } else { argv },
        redirects: if truncated { Vec::new() } else { redirects },
        facts: Vec::new(),
        state,
        bash_noexec_candidate: false,
        dashdash,
        bash_script_index: None,
    });
    if !truncated && !matches!(state, EvidenceState::Opaque(_)) {
        graph.reasons.push(state.stable_code());
    }
    (id, truncated)
}

/// One-based per-relation occurrence ordinal (design §Selector semantics:
/// occurrence ordinals are one-based): the first part emitted with this
/// (relation, parent) pair carries ordinal 1.
fn next_ordinal(graph: &CommandEvidence, relation: Relation, parent: Option<usize>) -> u32 {
    graph
        .parts
        .iter()
        .filter(|p| p.relation == relation && p.parent == parent)
        .count() as u32
        + 1
}

fn is_assignment(w: &str) -> bool {
    match w.find('=') {
        None => false,
        Some(0) => false,
        Some(eq) => {
            let name = &w[..eq];
            name.chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
    }
}

// ── Wrapper unwrapping (07 §7.2 step 2) ─────────────────────────────────────

fn mark_opaque(part_id: usize, cause: &'static str, graph: &mut CommandEvidence) {
    let state = &mut graph.parts[part_id].state;
    if !matches!(*state, EvidenceState::Invalid(_)) {
        *state = EvidenceState::Opaque(cause);
    }
}

/// Wrapper interpretations unwrap into child parts (relation `wrapper`).
/// `xargs` keeps its operand as an opaque child (stdin-appended args are
/// unconstrained); the xargs-v1 analyzer re-exposes it as analyzerCommand.
fn unwrap_wrapper(part: Part, part_id: usize, depth: usize, graph: &mut CommandEvidence) {
    let head = part.argv.first().and_then(|a| {
        a.resolvable
            .then(|| super::executable::basename(&a.text))
            .flatten()
            .map(str::to_owned)
    });
    if matches!(head.as_deref(), Some("bash" | "sh")) {
        if head.as_deref() == Some("bash") && part.state == EvidenceState::Complete {
            graph.parts[part_id].bash_noexec_candidate = is_bash_noexec_argv(&part.argv[1..]);
        }
        unwrap_shell(part, head.as_deref() == Some("bash"), depth, graph);
        return;
    }
    match head.as_deref() {
        Some("sudo") => unwrap_prefix(
            part,
            part_id,
            depth,
            graph,
            reason::OPAQUE_EXPANSION,
            "sudo without command",
        ),
        Some("nohup") => unwrap_prefix(
            part,
            part_id,
            depth,
            graph,
            reason::OPAQUE_EXPANSION,
            "nohup without command",
        ),
        Some("nice") => unwrap_nice(part, part_id, depth, graph),
        Some("timeout") => unwrap_timeout(part, part_id, depth, graph),
        Some("env") => unwrap_env(part, part_id, depth, graph),
        Some("xargs") => unwrap_xargs(part, part_id, depth, graph),
        _ => {}
    }
}

fn emit_wrapped(
    part: &Part,
    part_id: usize,
    rest: Vec<ArgToken>,
    supported: bool,
    depth: usize,
    graph: &mut CommandEvidence,
) {
    if rest
        .first()
        .is_none_or(|head| !head.resolvable || head.text.starts_with('-'))
    {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
        return;
    }
    let child_depth = depth + 1;
    let state = observations_state(&part.assigns, &rest, &part.redirects);
    let child_id = emit_child(
        part_id,
        part.raw.clone(),
        part.assigns.clone(),
        rest,
        part.redirects.clone(),
        state_at_depth(child_depth, state),
        graph,
    );
    if !supported || part.state != EvidenceState::Complete {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
    }
    if child_depth <= MAX_SPLIT_DEPTH {
        let child = graph.parts[child_id].clone();
        unwrap_wrapper(child, child_id, child_depth, graph);
    }
}

/// Children of a wrapper part: fresh parts under the wrapper's ID with the
/// wrapper relation and their own occurrence ordinals.
fn emit_child(
    wrapper_id: usize,
    raw: String,
    assigns: Vec<EnvAssign>,
    argv: Vec<ArgToken>,
    redirects: Vec<RedirectObs>,
    state: EvidenceState,
    graph: &mut CommandEvidence,
) -> usize {
    let relation = Relation::Wrapper;
    let ordinal = next_ordinal(graph, relation, Some(wrapper_id));
    push_part(
        raw,
        relation,
        ordinal,
        Some(wrapper_id),
        assigns,
        argv,
        redirects,
        state,
        None,
        graph,
    )
    .0
}

fn is_bash_noexec_argv(args: &[ArgToken]) -> bool {
    if args.iter().any(|arg| !arg.resolvable) {
        return false;
    }
    let script = match args {
        [option, script] if option.text == "-n" && !script.text.starts_with(['-', '+']) => script,
        [option, delim, script] if option.text == "-n" && delim.text == "--" => script,
        _ => return false,
    };
    !script.text.is_empty() && script.text != "-"
}

fn unwrap_shell(part: Part, bash: bool, depth: usize, graph: &mut CommandEvidence) {
    let part_id = part.id;
    // Interpreter options are parsed in position, never searched for inside
    // script arguments or option values. Unmodeled startup flags stay opaque.
    let first = part
        .argv
        .get(1)
        .filter(|word| word.resolvable)
        .map(|word| word.text.as_str());
    if first != Some("-c") {
        let script_index = if first == Some("--") { 2 } else { 1 };
        if bash
            && part.argv.get(script_index).is_some_and(|word| {
                word.resolvable
                    && word.text.starts_with('/')
                    && super::executable::basename(&word.text).is_some()
            })
        {
            emit_bash_script(&part, script_index, depth + 1, graph);
        } else {
            mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
        }
        return;
    }
    let Some(operand) = part.argv.get(2).filter(|word| word.resolvable) else {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
        return;
    };

    // Visible environment can trigger execution before the operand (BASH_ENV,
    // loader hooks, imported functions, etc.). String coverage cannot prove
    // startup semantics. Keep the parent opaque but expose restrictive children.
    // Trailing words set $0/$1, not child argv. Until bindings are modeled they
    // also make the parent opaque.
    if !part.assigns.is_empty() || part.argv.len() != 3 || !part.state.can_allow() {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
    }
    let start = graph.parts.len();
    extract_raw(
        &operand.text,
        depth + 1,
        Relation::Wrapper,
        Some(part_id),
        Some(&part),
        graph,
    );
    if graph.parts.len() == start {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
    }
}

fn emit_bash_script(part: &Part, script_index: usize, depth: usize, graph: &mut CommandEvidence) {
    let argv = &part.argv[script_index..];
    graph.parts[part.id].bash_script_index = Some(script_index);
    // The script receives its own `--` verbatim, but a generic child profile
    // can consume it as an option boundary. Until that distinction is
    // modeled, do not allow the invocation on a proof that may omit a word.
    if !part.assigns.is_empty()
        || argv[1..]
            .iter()
            .any(|arg| arg.resolvable && arg.text == "--")
    {
        mark_opaque(part.id, reason::OPAQUE_EXPANSION, graph);
    }
    // The literal script path selects its policy. Never unwrap the filename
    // again, even if its basename is itself a supported wrapper name.
    emit_child(
        part.id,
        part.raw.clone(),
        part.assigns.clone(),
        argv.to_vec(),
        part.redirects.clone(),
        state_at_depth(
            depth,
            observations_state(&part.assigns, argv, &part.redirects),
        ),
        graph,
    );
}

fn unwrap_prefix(
    part: Part,
    part_id: usize,
    depth: usize,
    graph: &mut CommandEvidence,
    opt_reason: &'static str,
    empty_reason: &'static str,
) {
    let rest: Vec<ArgToken> = part.argv[1..].to_vec();
    if rest.is_empty() {
        mark_opaque(part_id, empty_reason, graph);
        return;
    }
    if rest[0].text.starts_with('-') {
        mark_opaque(part_id, opt_reason, graph);
        return;
    }
    emit_wrapped(&part, part_id, rest, true, depth, graph);
}

fn unwrap_nice(part: Part, part_id: usize, depth: usize, graph: &mut CommandEvidence) {
    let mut rest: Vec<ArgToken> = part.argv[1..].to_vec();
    let mut supported = true;
    if rest.first().map(|w| w.text.as_str()) == Some("-n") {
        let Some(priority) = rest.get(1) else {
            mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
            return;
        };
        supported = priority.resolvable && priority.text.parse::<i64>().is_ok();
        rest.drain(..2);
    } else if rest
        .first()
        .map(|w| w.text.starts_with('-'))
        .unwrap_or(false)
    {
        mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
        return;
    }
    if rest.is_empty() {
        mark_opaque(part_id, "nice without command", graph);
        return;
    }
    emit_wrapped(&part, part_id, rest, supported, depth, graph);
}

fn unwrap_timeout(part: Part, part_id: usize, depth: usize, graph: &mut CommandEvidence) {
    let mut rest: Vec<ArgToken> = part.argv[1..].to_vec();
    match rest
        .first()
        .filter(|w| w.resolvable)
        .map(|w| w.text.clone())
    {
        None => mark_opaque(part_id, "timeout without duration", graph),
        Some(w) if w.starts_with("--") => mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph),
        Some(w) => {
            if !is_duration(&w) {
                mark_opaque(part_id, "timeout without duration", graph);
                return;
            }
            rest.drain(0..1);
            if matches!(rest.first(), Some(f) if f.text.starts_with('-') && f.text.len() > 1) {
                mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
                return;
            }
            if rest.is_empty() {
                mark_opaque(part_id, "timeout without command", graph);
                return;
            }
            emit_wrapped(&part, part_id, rest, true, depth, graph);
        }
    }
}

fn unwrap_env(part: Part, part_id: usize, depth: usize, graph: &mut CommandEvidence) {
    let mut rest: Vec<ArgToken> = Vec::new();
    let mut idx = 1usize;
    let mut opaque: Option<&'static str> = None;
    while idx < part.argv.len() {
        let w = &part.argv[idx];
        if is_assignment(&w.text) {
            idx += 1;
            continue;
        }
        if !w.resolvable {
            mark_opaque(part_id, reason::OPAQUE_EXPANSION, graph);
            return;
        }
        if w.text.starts_with('-') {
            opaque = Some(reason::OPAQUE_EXPANSION);
            break;
        }
        rest = part.argv[idx..].to_vec();
        break;
    }
    if let Some(reason) = opaque {
        mark_opaque(part_id, reason, graph);
        return;
    }
    if rest.is_empty() {
        mark_opaque(part_id, "env without command", graph);
        return;
    }
    // Utility assignment operands are not direct prefix-assignment evidence.
    // Keep that unsupported wrapper visible instead of dropping destinations.
    emit_wrapped(&part, part_id, rest, idx == 1, depth, graph);
}

fn unwrap_xargs(part: Part, part_id: usize, depth: usize, graph: &mut CommandEvidence) {
    // Executed command = operand + stdin-appended args (unconstrained) ⇒ the
    // whole thing can never allow; the operand still parses as an opaque
    // child so deny rules can see its typed shape.
    let operand: Vec<ArgToken> = part.argv[1..]
        .iter()
        .filter(|w| !w.text.starts_with('-'))
        .cloned()
        .collect();
    if !operand.is_empty() {
        let child_depth = depth + 1;
        emit_child(
            part_id,
            part.raw.clone(),
            Vec::new(),
            operand,
            Vec::new(),
            state_at_depth(
                child_depth,
                EvidenceState::Opaque("xargs operand executed with stdin-appended args"),
            ),
            graph,
        );
    }
    mark_opaque(part_id, "xargs executes from stdin", graph);
}

fn is_duration(w: &str) -> bool {
    let base: String = w
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if base.is_empty() {
        return false;
    }
    matches!(&w[base.len()..], "" | "s" | "m" | "h" | "d") && base.parse::<f64>().is_ok()
}

// re-exported: split() alias for callers that think of the whole graph alike.
#[allow(dead_code)]
pub fn parts_of(raw: &str) -> Vec<Part> {
    extract(raw).parts
}

const _: () = {
    // silence: Quoting is re-exported for callers with match arms on quoting
    // classes only; the evidence layer keeps the flag set at ArgToken level.
};

#[allow(unused_imports)]
use crate::checker::parse::Quoting as _;
