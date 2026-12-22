// Только оценка решений на временной сборке. Команды и инструмент не исполняются.
import assert from "node:assert/strict"
import path from "node:path"
import childProcess from "node:child_process"
import {promisify} from "node:util"
import {syncBuiltinESMExports} from "node:module"

let launches = 0
childProcess.execFile = () => assert.fail("Ожидался асинхронный запуск")
childProcess.execFile[promisify.custom] = () => {
  launches++
  throw new Error("stub")
}
syncBuiltinESMExports()
const {default: profile} = await import("./entry.js")
import spec from "./binding.js"
import {resource} from "./revision_resource.js"

const root = spec.root
const hooks = {}
const hook = (key, fn) => { hooks[key] = fn }
const ctx = {
  app: {version: "2.4.6"}, options: {root, agent: "build"},
  location: {directory: root, project: {directory: root}},
  tool: {hook, transform: fn => fn({get: () => undefined, add: tool => {
    assert.equal(tool.name, "git_revision")
    hooks.tool = tool
  }})},
  permission: {hook, assert: async e => assert.equal(e.action, "read")},
}
const other = path.join(root, "untrusted")
await profile.setup({...ctx, location: {directory: other, project: {directory: root}}})
assert.deepEqual(hooks, {})
await profile.setup(ctx)

const id = {agent: "build", sessionID: "test", messageID: "m", id: "c"}
const event = {...id, action: "shell", source: {messageID: "m", id: "c"}}
let count = 0
async function test(call, resources, before, expected, changes = {}) {
  await hooks["execute.before"]({...id, ...call})
  const row = {...event, effect: before, resources, ...changes}
  await hooks.evaluate(row)
  assert.equal(row.effect, expected)
  await hooks["execute.after"](id)
  count++
}

const effects = ["allow", "ask", "deny"]
for (const action of ["edit", "grep"]) {
  const input = {path: "sample.txt", pattern: "sample"}
  for (const effect of effects)
    await test({tool: action, input}, [action === "edit" ? input.path : input.pattern],
      effect, effect, {action, metadata: {path: input.path}})
  await test({tool: action, input: {...input, path: "secret.txt"}}, ["sample"],
    "allow", "deny", {action})
}
for (const command of ["git status --short", "git status --short --branch"]) {
  const direct = {tool: "shell", input: {command}}
  for (const effect of effects) await test(direct, [command], effect, effect)
  for (const extra of [{background: true}, {workdir: ".."}, {other: true}])
    await test({...direct, input: {command, ...extra}}, [command], "allow", "ask")
  await test(direct, [command, "extra"], "allow", "ask")
  await test(direct, [command], "allow", "ask", {source: undefined})
}
for (const command of ["git reset --hard", "echo workspace-trust.json"])
  await test({tool: "shell", input: {command}}, [command], "allow", "deny")
await test({tool: "shell", input: {command: "git status --short"}}, ["../*"],
  "allow", "ask", {action: "external_directory"})

// Настоящий обработчик, подставные решения и счётчик вместо запуска Python.
const matrix = [
  ["allow", "allow", [], true], ["allow", "ask", ["shell"], true], ["allow", "deny", [], false],
  ["ask", "allow", ["git_revision"], true], ["ask", "ask", ["git_revision", "shell"], true],
  ["ask", "deny", ["git_revision"], false], ["deny", "allow", [], false],
  ["deny", "ask", [], false], ["deny", "deny", [], false],
]
async function exercise(input, tool, shell, rejectAt) {
  const questions = [], checks = []
  const denied = new Error("blocked")
  launches = 0
  ctx.permission.assert = async e => {
    checks.push(e.action)
    assert.deepEqual(e.save, [])
    assert.deepEqual(e.resources, [e.action === "shell" ? resource(input) : input.mode])
    const row = {...e, effect: e.action === "shell" ? shell : tool}
    await hooks.evaluate(row)
    if (row.effect === "deny") throw denied
    if (row.effect === "ask") {
      questions.push(e.action)
      if (questions.length === rejectAt) throw denied
    }
  }
  await hooks["execute.before"]({...id, tool: "git_revision", input})
  try {
    await hooks.tool.execute(input, {...id, signal: new AbortController().signal})
    assert.fail("Неожиданный запуск")
  } catch (error) {
    if (!launches) assert.equal(error, denied)
  } finally {
    await hooks["execute.after"](id)
  }
  assert.deepEqual(checks, tool === "deny" || (tool === "ask" && rejectAt === 1)
    ? ["git_revision"] : ["git_revision", "shell"])
  return {questions, launches}
}

for (const input of [{mode: "verify", oid: "a".repeat(40)}, {mode: "refs"}]) {
  for (const [tool, shell, questions, allowed] of matrix) {
    assert.deepEqual(await exercise(input, tool, shell), {questions, launches: Number(allowed)})
    for (let i = 1; i <= questions.length; i++)
      assert.deepEqual(await exercise(input, tool, shell, i), {questions: questions.slice(0, i), launches: 0})
  }
  const cmd = resource(input)
  assert.ok(cmd)
  const call = {tool: "git_revision", input}
  for (const effect of ["deny", "ask", "allow"]) await test(call, [cmd], effect, effect)
  for (const bad of [{...input, workdir: ".."}, {...input, background: true},
                     {...input, args: []}, {...input, mode: "other"}, {mode: "verify", oid: "HEAD"}]) {
    assert.equal(resource(bad), undefined)
    await test({...call, input: bad}, [cmd], "allow", "ask")
  }
  for (const extra of [{source: undefined}, {sessionID: "other"}, {metadata: {reason: "review"}}])
    await test(call, [cmd], "allow", "ask", extra)
  for (const extra of [{codemode: true}, {automation: true}, {agent: "plan"}])
    await test({...call, ...extra}, [cmd], "allow", "ask")
  await test(call, [cmd, "echo fixture"], "allow", "ask")
  await test(call, [cmd + " --short"], "allow", "ask")
  await test(call, [cmd.replace("repo", "other")], "allow", "ask")
  for (const text of [cmd, cmd + " > file", cmd + " && echo fixture",
                      cmd + " $(echo fixture)", cmd.replace("repo", "../other"),
                      "git --no-optional-locks reset --hard"]) {
    const direct = {tool: "shell", input: {command: text}}
    await test(direct, [text], "allow", "ask")
    await test(direct, [text], "deny", "deny")
  }
  const stale = {...event, resources: [cmd], effect: "allow"}
  await hooks.evaluate(stale)
  assert.equal(stale.effect, "ask")
}
console.log(JSON.stringify({revision_checks: count, expired: 2, decision_pairs: matrix.length,
  status_extra_asks: 0, direct_revision_extra_asks: 2, execution: false}))
