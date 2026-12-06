const assert = require("node:assert/strict")
const test = require("node:test")
const { spawnSync } = require("node:child_process")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")

const builder = path.resolve(__dirname, "../examples/configs/policy-builder.cjs")

for (const { name, args, output, boundedProfiles } of [
  {
    name: "no arguments writes the default policy to policy.jsonc",
    args: [], output: "policy.jsonc", boundedProfiles: [],
  },
  {
    name: "an output filename alone writes the default policy to that file",
    args: ["custom.jsonc"], output: "custom.jsonc", boundedProfiles: [],
  },
  {
    name: "bounded flag alone writes the opt-in policy to policy.jsonc",
    args: ["--bounded-symbolic"], output: "policy.jsonc",
    boundedProfiles: ["example-tool", "mktemp"],
  },
  {
    name: "bounded flag before the filename writes the opt-in policy to that file",
    args: ["--bounded-symbolic", "custom.jsonc"], output: "custom.jsonc",
    boundedProfiles: ["example-tool", "mktemp"],
  },
  {
    name: "bounded flag after the filename writes the opt-in policy to that file",
    args: ["custom.jsonc", "--bounded-symbolic"], output: "custom.jsonc",
    boundedProfiles: ["example-tool", "mktemp"],
  },
]) {
  test(`policy builder: ${name}`, t => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "policy-builder-"))
    t.after(() => fs.rmSync(cwd, { recursive: true, force: true }))

    const result = spawnSync(process.execPath, [builder, ...args], {
      cwd, encoding: "utf8", timeout: 5000,
    })

    assert.ifError(result.error)
    assert.equal(result.signal, null)
    assert.equal(result.status, 0, result.stderr)
    assert.deepEqual(fs.readdirSync(cwd), [output])
    const policy = JSON.parse(fs.readFileSync(path.join(cwd, output), "utf8"))
    assert.deepEqual(
      policy.profiles.map(profile => profile.id)
        .filter(id => id === "example-tool" || id === "mktemp"),
      boundedProfiles,
    )
  })
}
