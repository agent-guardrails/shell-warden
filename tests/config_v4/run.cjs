#!/usr/bin/env node
// Release-binary acceptance of the canonical configuration v4 vectors.
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { spawnSync } = require("node:child_process")

function assertResult(output, fixture, invocationId) {
  // An invalid config can make the checker exit before Node finishes writing
  // the letter. EPIPE is acceptable only with independent proof of that rejection.
  const rejectedConfig = !fixture.valid && output.status === 2
    && output.signal === null && output.stdout === ""
    && typeof output.stderr === "string" && /config invalid/.test(output.stderr)
  if (!(rejectedConfig && output.error?.code === "EPIPE")) assert.ifError(output.error)
  assert.equal(output.signal, null, fixture.path)
  assert.equal(output.status, fixture.valid ? 0 : 2, `${fixture.path}: ${output.stderr}`)
  if (fixture.valid) {
    if (fixture.validateOnly) {
      assert.equal(output.stdout, "", fixture.path)
      assert.equal(output.stderr, "", fixture.path)
      return
    }
    const envelope = JSON.parse(output.stdout)
    assert.equal(envelope.protocol, "shell-warden.verdict.v3")
    assert.equal(envelope.result.invocationId, invocationId)
  } else {
    assert.equal(output.stdout, "", fixture.path)
    assert.match(output.stderr, /config invalid/)
  }
}

function main() {
  const at = process.argv.indexOf("--fixtures")
  assert.ok(at >= 0 && process.argv[at + 1], "--fixtures is required")
  const root = path.resolve(process.argv[at + 1])
  const binary = process.env.SHELL_WARDEN_BIN
  assert.ok(binary && path.isAbsolute(binary), "SHELL_WARDEN_BIN must be absolute")
  const { fixtures } = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"))
  const letter = {
    version: 1, invocation: { id: "config:conformance", sessionID: "test" }, action: "shell",
    commands: [{ index: 0, raw: 'ls -- "$HOME"', cwd: "/repo" }],
  }
  for (const fixture of fixtures) {
    const args = [...(fixture.validateOnly ? ["--validate-config"] : []),
      "--config", path.join(root, fixture.path)]
    const output = spawnSync(binary, args, {
      encoding: "utf8", input: fixture.validateOnly ? "" : JSON.stringify(letter), timeout: 5000,
    })
    assertResult(output, fixture, letter.invocation.id)
  }
  console.log(`${fixtures.length} full policies verified with the real checker.`)
}

module.exports = { assertResult }
if (require.main === module) main()
