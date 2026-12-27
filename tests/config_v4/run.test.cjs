const assert = require("node:assert/strict")
const test = require("node:test")
const { spawnSync } = require("node:child_process")
const { assertResult } = require("./run.cjs")

const invalid = { path: "invalid/wildcard.json", valid: false }
const valid = { path: "valid/argument-home.json", valid: true }
const invocationId = "config:conformance"
const error = (code) => Object.assign(new Error(code), { code })
const rejection = () => ({
  status: 2, signal: null, stdout: "", stderr: "config invalid: unsupported grant\n",
})
const acceptance = () => ({
  status: 0, signal: null, stderr: "",
  stdout: JSON.stringify({
    protocol: "shell-warden.verdict.v3", result: { invocationId },
  }),
})

test("normal configuration acceptance and rejection remain checked", () => {
  assert.doesNotThrow(() => assertResult(acceptance(), valid, invocationId))
  assert.doesNotThrow(() => assertResult(rejection(), invalid, invocationId))
})

test("validation-only fixtures require silence, not a policy verdict", () => {
  const validation = { ...valid, validateOnly: true }
  const output = { ...acceptance(), stdout: "" }

  assert.doesNotThrow(() => assertResult(output, validation, invocationId))
  assert.throws(() => assertResult(acceptance(), validation, invocationId))
  assert.throws(() => assertResult({ ...output, stderr: "unexpected script output" }, validation, invocationId))
  assert.throws(() => assertResult(output, valid, invocationId))
})

test("EPIPE requires independent evidence of the expected configuration rejection", () => {
  const output = { ...rejection(), error: error("EPIPE") }
  assert.doesNotThrow(() => assertResult(output, invalid, invocationId))
  for (const change of [
    { status: null }, { status: 0 }, { status: 1 },
    { signal: "SIGTERM" }, { stdout: "unexpected verdict" },
    { stderr: "" }, { stderr: "letter unreadable" }, { stderr: null },
  ]) {
    assert.throws(() => assertResult({ ...output, ...change }, invalid, invocationId))
  }
})

test("unrelated process failures and valid-case EPIPE are never accepted", () => {
  for (const code of ["ENOENT", "ETIMEDOUT", "ENOBUFS"]) {
    assert.throws(() => assertResult({ ...rejection(), error: error(code) }, invalid, invocationId))
  }
  assert.throws(() => assertResult({ ...acceptance(), error: error("EPIPE") }, valid, invocationId))
  assert.throws(() => assertResult({ ...rejection(), error: error("EPIPE") }, valid, invocationId))
})

test("status, signal, diagnostics, stdout, and valid envelopes remain mandatory without EPIPE", () => {
  for (const change of [
    { status: null }, { status: 0 }, { status: 1 }, { signal: "SIGTERM" },
    { stdout: "{}" }, { stderr: "" }, { stderr: "letter unreadable" },
  ]) {
    assert.throws(() => assertResult({ ...rejection(), ...change }, invalid, invocationId))
  }
  for (const change of [
    { signal: "SIGTERM" }, { status: 2 }, { stdout: "not JSON" },
    { stdout: JSON.stringify({ protocol: "wrong", result: { invocationId } }) },
    { stdout: JSON.stringify({ protocol: "shell-warden.verdict.v3", result: { invocationId: "wrong" } }) },
  ]) {
    assert.throws(() => assertResult({ ...acceptance(), ...change }, valid, invocationId))
  }
})

test("an actual early-exit child retains its exit status and configuration diagnostics", () => {
  const output = spawnSync(process.execPath, [
    "-e", 'process.stderr.write("config invalid: test fixture\\n"); process.exit(2)',
  ], { encoding: "utf8", input: " ".repeat(2 * 1024 * 1024), timeout: 5000 })
  assertResult(output, invalid, invocationId)
})
