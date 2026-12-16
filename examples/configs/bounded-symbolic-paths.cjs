#!/usr/bin/env node
// Reference v4 profiles and acceptance vectors. Command strings are data only.
const fs = require("node:fs")
const path = require("node:path")
const tail = { environment: { none: true }, facts: { none: true }, nestedParts: { none: true } }
const argument = { argument: { index: 0, remainder: true } }
const option = name => ({ optionValue: { option: name, occurrence: "all", valueOrdinal: 1 } })
const coverage = (name, selector, required = true) => ({
  option: name, required, repeatable: false, ...(selector ? { values: { each: selector } } : {}),
})
const allow = (id, args, options, paths, expansions) => ({
  id, action: "allow", ...(expansions ? { expansions } : {}),
  redirectPolicy: { mode: "replace", policies: ["no-redirects"] },
  match: { arguments: args, options: { allowed: options }, paths: { all: paths }, ...tail },
})
const pathEntry = (coordinate, selector) => ({ coordinate, ...selector })
function policy() {
  const configPaths = root => ["a", "b"].map(s => `${root}/config-${s}.yaml`)
  return {
    version: 4, defaults: { action: "ask", redirectPolicy: "no-redirects" },
    redirectPolicies: { "no-redirects": { redirects: { none: true }, paths: { none: true } } },
    profiles: [
      {
        id: "example-tool", executables: ["example-tool"], analyzer: "generic-v1",
        options: { config: { aliases: ["--config"], arity: 1, inline: true } },
        pathSources: [option("config")],
        rules: [
          allow("example-tool/symbolic", { exact: ["inspect"] },
            [coverage("config", { oneOf: configPaths("$HOME/.config/example-tool") })],
            [pathEntry(option("config"), { within: "$HOME/.config/example-tool" })],
            { optionValues: ["HOME"] }),
          allow("example-tool/literal", { exact: ["inspect"] },
            [coverage("config", { oneOf: configPaths("/etc/example-tool") })],
            [pathEntry(option("config"), { within: "/etc/example-tool" })]),
        ],
      },
      {
        id: "mktemp", executables: ["mktemp"], analyzer: "generic-v1",
        options: { directory: { aliases: ["-d"], arity: 0 }, parent: { aliases: ["-p"], arity: 1, inline: false } },
        pathSources: [argument, option("parent")],
        rules: [
          { id: "mktemp/explicit-template", action: "ask", message: "Supply an explicit task.XXXXXX template.",
            match: { arguments: { exact: [] } } },
          ...["/tmp/**", "/private/var/folders/*/*/T/*"].map((glob, i) =>
            allow(`mktemp/absolute-${i}`, { prefix: [], remainder: { each: { regex: "/.*/task[.]X{6}" } } },
              [coverage("directory")], [pathEntry(argument, { glob })])),
          allow("mktemp/symbolic-template", { prefix: [], remainder: { each: { oneOf: ["$TMPDIR/task.XXXXXX"] } } },
            [coverage("directory")], [pathEntry(argument, { within: "$TMPDIR" })], { arguments: ["TMPDIR"] }),
          ...[{ exact: "$TMPDIR" }, { exact: "/tmp" }, { glob: "/tmp/**" }, { glob: "/private/var/folders/*/*/T/*" }]
            .map((selector, i) => allow(`mktemp/parent-${i}`, { exact: ["task.XXXXXX"] },
              [coverage("directory"), coverage("parent", { path: selector })],
              [pathEntry(argument, { any: true }), pathEntry(option("parent"), selector)],
              i === 0 ? { optionValues: ["TMPDIR"] } : undefined)),
        ],
      },
    ],
  }
}

function cases() {
  const out = []
  const add = (expect, raw, extra = {}) => out.push({ raw, expect, cwd: "/work/project", ...extra })
  for (const root of ["$HOME", "${HOME}"]) for (const suffix of ["a", "b"]) for (const inline of [false, true]) {
    add("allow", `example-tool --config${inline ? "=" : " "}"${root}/.config/example-tool/config-${suffix}.yaml" inspect`,
      { classification: "parameter", match: "expression" })
  }
  for (const suffix of ["a", "b"]) for (const inline of [false, true])
    add("allow", `example-tool --config${inline ? "=" : " "}/etc/example-tool/config-${suffix}.yaml inspect`,
      { classification: "static", match: "argv" })
  for (const raw of [
    'example-tool --config "$HOME/other.yaml" inspect',
    'example-tool --config "$HOME/.config/example-tool/../../../other.yaml" inspect',
    'example-tool --config "$OTHER/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$HOME_BACKUP/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$home/.config/example-tool/config-a.yaml" inspect',
    "example-tool --config '$HOME/.config/example-tool/config-a.yaml' inspect",
    'example-tool --config "\\$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" modify',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect extra',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" --config "$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" --config /etc/secret inspect',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" --verbose inspect',
    'example-tool --config "${HOME:-/tmp}/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$HOME/.config/$OTHER/config-a.yaml" inspect',
    'example-tool --config "$HOME"/.config/example-tool/config-a.yaml inspect',
    'example-tool --config $HOME/.config/example-tool/config-a.yaml inspect',
    'example-tool --config "$(pwd)/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$((1+2))/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config <(pwd) inspect',
    'example-tool "$OPTION=$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool "--config=$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool -- --config="$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config -- "$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool inspect', 'example-tool --config', 'example-tool --config="" inspect',
    'CACHE=x example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect > /tmp/report',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect | other-tool',
    'example-tool --config "$HOME/.config/example-tool/config-a.yaml" inspect && other-tool',
  ]) add("ask", raw)
  for (const raw of [
    "mktemp -d /private/var/folders/ab/user/T/example/task.XXXXXX",
    "mktemp -d /tmp/task.XXXXXX", "mktemp -d /tmp/example/task.XXXXXX",
    "mktemp -d /tmp/配置/task.XXXXXX", "mktemp -d /tmp/a/../task.XXXXXX",
    'mktemp -d -- "$TMPDIR/task.XXXXXX"', 'mktemp -d -- "${TMPDIR}/task.XXXXXX"',
    'mktemp -d -p "$TMPDIR" task.XXXXXX', 'mktemp -d -p "${TMPDIR}" task.XXXXXX',
    "mktemp -d -p /tmp task.XXXXXX", "mktemp -d -p /tmp/a/../b task.XXXXXX",
    "mktemp -d -p /private/var/folders/ab/user/T/example task.XXXXXX",
  ]) add("allow", raw)
  for (const raw of [
    "mktemp", "mktemp -d", 'mktemp -d ""', "mktemp -d task.XXXXXX",
    "mktemp -d /tmp2/task.XXXXXX", "mktemp -d /tmp/../etc/task.XXXXXX",
    "mktemp -d /tmp/other.XXXXXX", "mktemp -d /tmp/task.XXXXX", "mktemp -d /tmp/task.XXXXXXX",
    "mktemp -d /tmp/task.XXXXXX/extra", "mktemp -d /tmp/task.XXXXXX /etc/task.XXXXXX",
    "mktemp -d /tmp/*/task.XXXXXX", "mktemp /tmp/task.XXXXXX",
    'mktemp -d "$TMPDIR/task.XXXXXX"', 'mktemp -d -- "$PWD/task.XXXXXX"',
    'mktemp -d -- "$TMPDIR/../task.XXXXXX"', 'mktemp -d -- "$TMPDIR/a/../task.XXXXXX"',
    'mktemp -d -p "$TMPDIR/" task.XXXXXX', 'mktemp -d -p "$TMPDIR/." task.XXXXXX',
    'mktemp -d -p "$TMPDIR/a/.." task.XXXXXX', 'mktemp -d -p "$TMPDIR/../../etc" task.XXXXXX',
    'mktemp -d -p "$TMPDIR" ../task.XXXXXX', 'mktemp -d -p "$TMPDIR" /tmp/task.XXXXXX',
    'mktemp -d -p "$TMPDIR" task.XXXXXX task.XXXXXX', 'mktemp -d -p "$TMPDIR"',
    "mktemp -d -p /etc task.XXXXXX", "mktemp -d -p /tmp/../etc task.XXXXXX",
    "mktemp -d -p /tmp -p /tmp task.XXXXXX", "mktemp -d -d /tmp/task.XXXXXX",
    "mktemp -d -p=/tmp task.XXXXXX", "mktemp -d -p",
    "mktemp -u -d /tmp/task.XXXXXX", "mktemp -t task -d /tmp/task.XXXXXX",
    "TMPDIR=/etc mktemp -d -p /tmp task.XXXXXX",
    'TMPDIR=/etc mktemp -d -p "$TMPDIR" task.XXXXXX',
    'env mktemp -d -p "$TMPDIR" task.XXXXXX',
    'sh -c \'mktemp -d /tmp/task.XXXXXX\'',
    'echo "$(mktemp -d /tmp/task.XXXXXX)"',
  ]) add("ask", raw)
  add("ask", "mktemp -d task.XXXXXX", { cwd: "/tmp/implicit" })
  add("allow", "mktemp -d -p /tmp task.XXXXXX", { cwd: "/etc" })
  add("allow", "mktemp -d /tmp/a/task.XXXXXX /tmp/b/task.XXXXXX")
  return out
}

if (require.main === module) {
  const check = process.argv.includes("--check")
  for (const [file, value] of [
    ["bounded-symbolic-paths.json", policy()],
    ["bounded-symbolic-paths-battery.json", { cases: cases() }],
  ]) {
    const target = path.join(__dirname, file), text = JSON.stringify(value, null, 2) + "\n"
    if (check) {
      if (fs.readFileSync(target, "utf8") !== text) throw new Error(`generated artifact differs: ${file}`)
    } else fs.writeFileSync(target, text)
  }
  console.log(`${check ? "Verified" : "Generated"} bounded profiles and ${cases().length} cases`)
}
module.exports = { policy, cases }
