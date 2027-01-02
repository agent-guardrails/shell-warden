# shell-warden

Decision binary of the shell-warden permission system (companion of the
`opencode-shell-warden-hook` shim). Per ADR-0016 the canonical `shell-warden`
binary is the **one-shot letter checker**: a permission letter on stdin, one
verdict JSON on stdout, process exits. Must be spawned per check — no server,
no long-lived process.

- **Parser**: `src/checker/` — shell-structure parser + recursive executable-part
  extraction, closed relation enum
  (`chain`/`pipeline`/`wrapper`/`command-substitution`/`analyzer-command`), and
  typed evidence states (`complete`/`parameter`/`opaque`/`invalid`).
- **Policy**: config **v4** — command profiles (per-executable
  option grammar + typed-evidence rules). An `allow` is a full coverage proof;
  every emitted vote reduces by the fixed lattice `deny > ask > allow`. See the
  normative configuration contract in
  `agent-guardrails/docs/spec/shell-warden/06-engine-config.md`.

- **Examples & policy tooling**: `examples/configs/` —
  `shell-warden.example.jsonc` (reference policy, exercised by the golden
  tests), `policy-builder.cjs` (build a v4 policy from composable helpers —
  run `node policy-builder.cjs policy.jsonc`), `verdict-battery.cjs`
  (`node verdict-battery.cjs --config POLICY --battery BATTERY` — spawn-based
  verdict battery; `SHELL_WARDEN_BIN` selects the checker), and
  `example-battery.json` (the example policy's verdicts, run in CI before
  merges that touch `examples/configs/**`).

## Usage

### Released baseline: 0.9.0

This release requires configuration v4 and retains the verdict v3 wire format.

Download the archive for your platform and `checksums.txt` from
[v0.9.0](https://github.com/agent-guardrails/shell-warden/releases/tag/v0.9.0).
Verify its SHA-256 against that file before extracting the top-level
`shell-warden` binary. Archives cover macOS/Linux, arm64/amd64.

Pair this release with
[@agent-guardrails/opencode-shell-warden-hook 0.4.0](https://github.com/agent-guardrails/opencode-shell-warden-hook/releases/tag/v0.4.0).
Prepare v4 policies with whole-list `arguments.exact` matching.
Validate the complete policy set and verify intended command decisions as
described in [Configuration v4 policies](#configuration-v4-policies) before
activation. A Homebrew tap may still select an older release; verify its version
rather than assuming it installs this pair.

```
shell-warden [--config FILE]...
# letter JSON (schemas/shell-warden.letter.v1.schema.json) on stdin,
# verdict v3 envelope (schemas/shell-warden.verdict.v3.schema.json) on stdout:
# {"protocol":"shell-warden.verdict.v3","result":{...}} — ADR-0026, v3 only
# exit: 0 verdict written; 1 usage failure; 2 config invalid
```

- Default config path: `$XDG_CONFIG_HOME/shell-warden/config.jsonc`
  (fallback `~/.config/shell-warden/config.jsonc`). `--config` also accepts
  `{env:NAME}` substitution toward an absolute path.
- Repeat `--config` to assemble disjoint profiles, for example:
  `shell-warden --config /policies/git.jsonc --config /policies/rust.jsonc`.
  Explicit files suppress the default config path; there is no implicit project
  discovery. Argument order preserves profile order, not override precedence.
  Every file must be a complete, independently valid v4 policy. Duplicate
  canonical paths (including symlinks), profile IDs, or executable spellings
  reject the set. Defaults must match, and shared redirect-policy names require
  identical definitions. Rules and fallback hints stay profile-local; cross-file
  references are not supported.
- Effective limits are the minimum across files. `configBytes` covers the sum
  of original bytes, including comments; profile/rule caps cover the assembled
  policy. Any invalid file or conflict exits 2 before evaluation with empty
  stdout and source paths on stderr. `shell-warden --help` describes the CLI.
  Design: https://github.com/agent-guardrails/docs/issues/39.
  Tracking: https://github.com/agent-guardrails/shell-warden/issues/51.
- Verdicts fail closed: `invalid`/`opaque` evidence and any limit overflow can
  never produce `allow`; the hook mapping stays `allow → once`,
  `deny → reject`, `ask → silence`.

`shell-warden-serve` (binary kept as reference, never shipped) is the retired
JSON-RPC orchestrator; `warden-test-tool.exe`-style helpers are test-only.

## Contextual variable permissions

`expansions` on an allow rule independently permits variable names in `arguments`,
`optionValues`, `redirectTargets`, and `assignmentValues`. Omitted lists grant nothing. Supported
words have one leading simple reference and a literal suffix. Arguments require a
literal `--` boundary and definite symbolic or explicit value-independent coverage.
Assignment destinations,
every redirect occurrence, tracked unresolved paths, facts, and nested parts still
require coverage.

An explicit `expansions: {"optionValues": ["HOME"]}` permits supported wholly
double-quoted option values, for example `--config "$HOME/config.yaml"` or
`--config="${HOME}/config.yaml"`. The profile must declare the option's alias
and fixed arity; inline syntax additionally requires arity one and `inline: true`.
Every parameter value still needs a successful `oneOf`/path expression selector
or explicit `{"any": true}` in `values.each` or its `values.byPosition` slot.
Argument grants do not cover options. Code-bearing
options and unsupported wrapper operands remain outside these grants.

This authorizes the specified expression, not a verified runtime HOME or location.
Unknown applicable ask/deny comparisons establish an ask floor; an unprovable
allow proof does not veto another qualifying allow. The checker never reads HOME.

See [the opt-in example](https://github.com/agent-guardrails/shell-warden/blob/main/examples/configs/contextual-variables.jsonc)
and [the contextual contract](https://github.com/agent-guardrails/docs/blob/main/spec/shell-warden/12-contextual-parameters.md).
The existing reference policy and builder remain literal-only unless explicitly
changed. Retired configuration versions fail closed. V4 retains the existing
verdict v3 consumer. A `complete` classification filter remains literal-only;
omit it or use `parameter` when configuring the new gates and coverage.

## Configuration v4 policies

Tracking: https://github.com/agent-guardrails/shell-warden/issues/84.
Contract: https://github.com/agent-guardrails/docs/issues/67.

The checker accepts configuration v4 only and includes no migration utility.
Create a v4 policy directly, or optionally convert an older policy manually or
with an AI agent. Review the intended v4 behavior; a version-number edit alone
does not establish equivalence.

1. Validate policies against the canonical v4 schema and run
   `shell-warden --validate-config --config /absolute/staged.jsonc ...` on the
   complete set. Never activate a partial or mixed-version set.
2. Verify intended command decisions with the current checker.
3. Add bounded profiles explicitly:
   `node examples/configs/policy-builder.cjs policy.jsonc --bounded-symbolic`,
   or use standalone `examples/configs/bounded-symbolic-paths.json`.

Adoption decision: https://github.com/agent-guardrails/docs/issues/69.

V4 exact matches the whole argument list for every action. Prefix remains a
leading-list predicate; universal remainder coverage does not require an operand.
`oneOf` supports exact variable identity plus complete literal suffix. Path
`exact`/`within`/`outside`/`glob` share symbolic normalization and reject unprovable
above-root traversal. Glob is anchored, `*` spans `/`, `?` is one Unicode scalar,
and `**` equals `*`. It does not enumerate the filesystem or use the raw-matcher
trailing-space shortcut. Bare symbolic exact requires an empty original suffix.

These are lexical expression guarantees, not environment, runtime-location, or
symlink verification. The checker never executes `example-tool`, `mktemp`, or the
sample command text. Reference-policy generation and drift check:
`node examples/configs/bounded-symbolic-paths.cjs --check`.

## Executable spellings and wrappers

Executable lists enroll exact decoded head spellings, for example
`["tool", "/opt/tools/tool"]`, never every path with that basename.
Bare names are optional. Different-name lists must form one complete catalog
group (`node`/`nodejs` or `python`/`python3`). Relative/irregular configured
spellings and incompatible specialized analyzers are configuration errors.
Every executable wrapper now needs its own profile and full coverage as well
as an independently permitted child. Raw predicates retain original source;
review them when adding a spelling rather than assuming typed-deny equivalence.
See [`examples/configs/executable-spellings.jsonc`](examples/configs/executable-spellings.jsonc)
and [`CHANGELOG.md`](CHANGELOG.md) for the breaking contract changes.

### Bash script operands

`bash /absolute/script.sh ARGS...` and `bash -- /absolute/script.sh ARGS...`
require independent allows for the exact Bash executable spelling and the
script's exact normalized absolute path. The Bash rule covers the path and
following words as positionals and the script as a nested wrapper child. The
script rule covers its own arguments, options and redirects. `-c` and `-n`
after the path are not interpreter flags. A `--` after the path remains opaque:
Bash passes it to the script, but a generic script profile could consume it
as an option boundary. See the [two-profile configuration fixture](tests/config_v4/valid/bash-script.json)
for an exact `list-items 123` opt-in.

The separate `bash-noexec-v1` profile mode can recognize `bash -n SCRIPT`
or `bash -n -- SCRIPT` as syntax checks. These forms produce no script child
and require a matching `argv.exact` or `argv.byPosition` in addition to ordinary coverage.

The [strict literal invocation example](examples/configs/strict-literal-invocations.json)
uses `argv.byPosition` to cover exactly two decoded words: `-n` and one
nonempty path for `bash`, or `-v` and one nonempty name for `command`. The
operand must not start with `-` (or `+` for Bash). The example excludes
assignments, redirects, and nested commands. Ordered argv selectors require
literal evidence even in an `any` slot and supply no ordinary coverage.

Before using the Bash rule, establish trusted executable resolution and
startup state separately. The rule does not sanitize inherited state (such
as `BASH_ENV`) or confine file reads. Bash can read arbitrary accessible paths,
diagnostics can expose file contents, and special or large inputs can consume
time and output. Verify the execution limits and review these risks before
activation.

`bash -c STRING` and `sh -c STRING` still expose literal command-string
children. For script-file and command-string execution, a visible prefix
assignment reaching the interpreter makes the parent opaque even if an allow
rule covers the assignment. `env` utility
assignments remain unsupported on the `env` parent. Unsupported startup flags,
stdin mode and trailing `-c` positional bindings also remain opaque.

The checker does not open or audit script contents, verify file identity, or
observe the represented command's ambient environment. These checks cover
observed shell text and wrapper evidence, not unknown inherited shell state.
Tracking: https://github.com/agent-guardrails/shell-warden/issues/74.

## Restriction-only script checks

An `allow` rule can add a check, for example:

```json
{"check":{"command":["/absolute/trusted/check-scope","--strict"],"timeoutMs":500,"onFailure":"ask"}}
```

The checker runs selected checks once per rule per letter command before static
rule matching. They read one JSON object with the original `command` text and
caller-supplied `cwd`, which is not an attested execution directory. The checker
executes the literal argv in `/` with an empty environment. Install and protect
the program and its dependencies as trusted user policy.

A check cannot authorize anything by itself. After coverage passes, exit zero
leaves the normal allow vote unchanged; nonzero exit or execution failure makes
that rule emit the `onFailure` vote with the same rule ID. `onFailure` accepts
`"ask"` or `"deny"` and defaults to `"deny"` when omitted. Ask leaves the native
permission prompt in place; deny rejects it through the existing hook behavior.
Usable nonzero stdout supplies the explanation, falling back to the rule's
message or action-specific policy text.
Checks share a 2000 ms execution budget per letter. Validation-only calls never
spawn scripts. Native permissions and cached authorization can bypass the
checker; disable hook caching when checks must be fresh.

See the
[script-check contract](https://github.com/agent-guardrails/docs/blob/9c8d8bae6d9d97b0fc1d7592a3f90f3e61ad0c92/spec/shell-warden/14-prechecks.md).

## Tests

`cargo test` runs unit + scenario-golden suites; `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings` gate PRs (see `ci/pr-tests-linters`).
