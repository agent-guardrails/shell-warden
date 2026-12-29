#!/usr/bin/env node
// Exercise the existing hook consumer against real checker v3 output.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";
import reference from "../examples/configs/bounded-symbolic-paths.cjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const checker = process.env.SHELL_WARDEN_BIN || path.join(root, "target/debug/shell-warden");
const hook = process.env.SHELL_WARDEN_HOOK_SOURCE;
assert.ok(hook, "SHELL_WARDEN_HOOK_SOURCE is required");
const { parseV3Envelope } = await import(pathToFileURL(path.resolve(hook, "src/verdict-v3.ts")));
const { replyDecision } = await import(pathToFileURL(path.resolve(hook, "src/apply.ts")));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sw-bounded-consumer-"));
let count = 0;
try {
  const check = (config, commands, expected) => {
    const file = path.join(tmp, "policy.json");
    fs.writeFileSync(file, JSON.stringify(config));
    const letter = {
      version: 1, invocation: { id: `consumer:${count}`, sessionID: "test" }, action: "shell",
      commands: commands.map((c, index) => ({ index, cwd: c.cwd || "/work/project", raw: c.raw })),
    };
    const wire = execFileSync(checker, ["--config", file], { encoding: "utf8", input: JSON.stringify(letter), timeout: 15_000 });
    const parsed = parseV3Envelope(letter, wire);
    assert.equal(parsed.ok, true, JSON.stringify(parsed));
    const result = JSON.parse(wire).result;
    assert.deepEqual(result.commands.map(c => c.verdict), expected);
    const rank = { allow: 0, ask: 1, deny: 2 };
    assert.equal(result.verdict, expected.reduce((a, b) => rank[a] > rank[b] ? a : b, "allow"));
    count += commands.length;
    return parsed;
  };
  const cases = reference.cases();
  for (let i = 0; i < cases.length; i += 8) {
    const batch = cases.slice(i, i + 8);
    check(reference.policy(), batch, batch.map(c => c.expect));
  }
  for (const truncated of [false, true]) {
    const policy = reference.policy();
    if (truncated) policy.limits = { diagnosticsBytes: 1 };
    policy.profiles[0].rules.push({
      id: "restriction", action: "deny", message: "Restricted location.",
      match: { options: { values: { config: { path: { within: "/secret" } } } } },
    });
    check(policy, [{ raw: 'example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect' }], ["ask"]);
  }
  for (const [onFailure, exit, expected, reply] of [
    [undefined, 1, "deny", "reject"],
    ["deny", 1, "deny", "reject"],
    ["ask", 1, "ask", null],
    ["ask", 0, "allow", "once"],
  ]) {
    const policy = {
      version: 4,
      defaults: { action: "ask", redirectPolicy: "none" },
      redirectPolicies: { none: { redirects: { none: true }, paths: { none: true } } },
      profiles: [{ id: "tool", executables: ["tool"], options: {}, rules: [{
        id: "scope", action: "allow",
        check: { command: ["/bin/sh", "-c", `printf 'Bound the search'; exit ${exit}`], timeoutMs: 500, onFailure },
        match: {
          classification: "complete", arguments: { exact: [] }, options: { none: true },
          environment: { none: true }, paths: { none: true }, facts: { none: true }, nestedParts: { none: true },
        },
      }] }],
    };

    const parsed = check(policy, [{ raw: "tool" }], [expected]);

    assert.equal(replyDecision(parsed.value.verdict), reply, `${onFailure}: exit ${exit}`);
    assert.equal(parsed.value.commands[0].ruleId, "scope");
  }
  console.log(`Existing verdict v3 consumer accepted ${count} real command results`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
