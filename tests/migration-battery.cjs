#!/usr/bin/env node
// Differential replay against source pinned to v0.7.0. Command text is never run.
const assert = require("node:assert/strict")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")
const { execFileSync, spawnSync } = require("node:child_process")
const root = path.resolve(__dirname, "..")
const oldRoot = path.resolve(process.env.SHELL_WARDEN_BASELINE_SOURCE || "baseline-v0.7.0")
const oldBin = process.env.SHELL_WARDEN_BASELINE_BIN
const newBin = process.env.SHELL_WARDEN_BIN || path.join(root, "target/debug/shell-warden")
if (!oldBin) throw new Error("SHELL_WARDEN_BASELINE_BIN is required")
assert.equal(execFileSync("git", ["-C", oldRoot, "rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
  "b3acaa5967ac78f1b65e9b6278fa992850dd8cf8", "baseline must be pinned 0.7.0")
assert.equal(execFileSync(oldBin, ["--version"], { encoding: "utf8" }).trim(), "shell-warden 0.7.0")
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sw-migration-"))
const run = (bin, configs, letter) => {
  const envelope = JSON.parse(execFileSync(bin, configs.flatMap(p => ["--config", p]), {
    encoding: "utf8", input: JSON.stringify(letter), timeout: 15_000,
  }))
  assert.equal(envelope.protocol, "shell-warden.verdict.v3")
  return envelope.result
}
let letters = 0, commands = 0
try {
  const pairs = [
    ["shell-warden.example.jsonc", "example-battery.json"],
    ["contextual-variables.jsonc", "contextual-variables-battery.json"],
    ["executable-spellings.jsonc", "executable-spellings-battery.json"],
  ].map(([config, battery]) => ({
    old: path.join(oldRoot, "examples/configs", config),
    current: path.join(root, "examples/configs", config),
    cases: JSON.parse(fs.readFileSync(path.join(oldRoot, "examples/configs", battery))).cases,
  }))
  const oldBuilt = path.join(tmp, "built-v3.json"), newBuilt = path.join(tmp, "built-v4.json")
  execFileSync(process.execPath, [path.join(oldRoot, "examples/configs/policy-builder.cjs"), oldBuilt])
  execFileSync(process.execPath, [path.join(root, "examples/configs/policy-builder.cjs"), newBuilt])
  pairs.push({ old: oldBuilt, current: newBuilt, cases: pairs.flatMap(p => p.cases) })
  const ordinary = {
    version: 3, defaults: { action: "ask", redirectPolicy: "none" },
    redirectPolicies: { none: { redirects: { none: true }, paths: { none: true } } },
    profiles: [{
      id: "tool", executables: ["example-tool"], options: {}, analyzer: "generic-v1",
      rules: [
        { id: "deny", action: "deny", message: "Restricted.", match: { arguments: { exact: ["remove"] } } },
        { id: "allow", action: "allow", expansions: { arguments: ["HOME"] }, match: {
          arguments: { prefix: [], remainder: { each: { any: true } } },
          options: { none: true }, environment: { none: true }, paths: { none: true },
          facts: { none: true }, nestedParts: { none: true },
        } },
      ],
      fallbackHints: [{ id: "hint", message: "Supply a target.", match: { arguments: { exact: ["select"] } } }],
    }],
  }
  for (const mode of ["normal", "ask-empty", "hint-only"]) {
    const policy = structuredClone(ordinary)
    if (mode === "ask-empty") policy.profiles[0].rules.unshift({
      id: "ask-empty", action: "ask", message: "Confirmation.", match: { arguments: { exact: [] } },
    })
    if (mode === "hint-only") policy.profiles[0].rules = []
    const source = path.join(tmp, `ordinary-${mode}.json`)
    fs.writeFileSync(source, JSON.stringify(policy))
    pairs.push({ old: source, hints: mode === "hint-only", cases: ["", "remove", "remove target", "select target", "''", '-- "$HOME"']
      .map(args => ({ raw: `example-tool ${args}` })) })
  }
  for (const [i, pair] of pairs.entries()) {
    const migrated = path.join(tmp, `migrated-${i}.json`)
    const output = execFileSync(newBin, ["--migrate-v3", pair.old], { encoding: "utf8", timeout: 15_000 })
    fs.writeFileSync(migrated, output)
    execFileSync(newBin, ["--validate-config", "--config", migrated])
    for (let start = 0; start < pair.cases.length; start += 8) {
      const batch = pair.cases.slice(start, start + 8)
      const letter = {
        version: 1, invocation: { id: `migration:${i}:${start}`, sessionID: "migration" }, action: "shell",
        commands: batch.map((c, index) => ({ index, cwd: c.cwd || "/work/project", raw: c.raw })),
      }
      const old = run(oldBin, [pair.old], letter)
      for (const file of [migrated, ...(pair.current ? [pair.current] : [])]) {
        const next = run(newBin, [file], letter)
        assert.equal(next.verdict, old.verdict, `aggregate: ${pair.old}, batch ${start}`)
        assert.deepEqual(next.commands.map(c => c.verdict), old.commands.map(c => c.verdict),
          `commands: ${pair.old}, batch ${start}`)
        if (pair.hints) {
          // 0.7.0's command reducer drops hint-only messages. Keep wire parity;
          // migration_v4.rs separately proves the hint predicate still matches.
          assert.equal(Object.hasOwn(old, "message"), false)
          assert.equal(next.message, old.message)
        }
      }
      letters++; commands += batch.length
    }
  }
  // Disjoint assembly and mixed-version rejection use the real loader.
  const a = structuredClone(ordinary), b = structuredClone(ordinary)
  b.profiles[0].id = "other"; b.profiles[0].executables = ["other-tool"]
  const sources = [a, b].map((p, i) => {
    const source = path.join(tmp, `assembly-${i}-v3.json`)
    fs.writeFileSync(source, JSON.stringify(p))
    return source
  })
  const migrated = sources.map((source, i) => {
    const target = path.join(tmp, `assembly-${i}-v4.json`)
    fs.writeFileSync(target, execFileSync(newBin, ["--migrate-v3", source]))
    return target
  })
  execFileSync(newBin, ["--validate-config", ...migrated.flatMap(p => ["--config", p])])
  const letter = { version: 1, invocation: { id: "assembly", sessionID: "migration" }, action: "shell",
    commands: ["example-tool remove target", 'other-tool -- "$HOME"'].map((raw, index) => ({ index, raw, cwd: "/work/project" })) }
  const old = run(oldBin, sources, letter), next = run(newBin, migrated, letter)
  assert.equal(next.verdict, old.verdict)
  assert.deepEqual(next.commands.map(c => c.verdict), old.commands.map(c => c.verdict))
  const mixed = spawnSync(newBin, ["--validate-config", "--config", sources[0], "--config", migrated[1]], { encoding: "utf8" })
  assert.equal(mixed.status, 2)
  assert.equal(mixed.stdout, "")
  const ambiguous = structuredClone(ordinary)
  ambiguous.profiles[0].rules[1].match.arguments.remainder.each = { oneOf: ["$HOME"] }
  const ambiguousPath = path.join(tmp, "ambiguous-v3.json")
  fs.writeFileSync(ambiguousPath, JSON.stringify(ambiguous))
  const rejected = spawnSync(newBin, ["--migrate-v3", ambiguousPath], { encoding: "utf8" })
  assert.equal(rejected.status, 2)
  assert.equal(rejected.stdout, "")
  for (const part of [ambiguousPath, "tool", "allow", "/profiles/0/rules/1/match/arguments/remainder/each/oneOf/0", '"$HOME"'])
    assert.ok(rejected.stderr.includes(part), rejected.stderr)
  letters++; commands += 2
  console.log(`Migration parity: ${letters} identical letters, ${commands} command verdicts; 0 differences`)
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
