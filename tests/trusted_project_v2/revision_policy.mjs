// Только оценка решений на временной сборке. Команды и инструмент не исполняются.
import assert from "node:assert/strict"
import profile from "./entry.js"
import spec from "./binding.js"
import {resource} from "./revision_resource.js"

const root = spec.root
const hooks = {}
const hook = (key, fn) => { hooks[key] = fn }
await profile.setup({
  app: {version: "2.4.6"}, options: {root, agent: "build"},
  location: {directory: root, project: {directory: root}},
  tool: {hook, transform: fn => fn({get: () => undefined, add: tool => {
    assert.equal(tool.name, "git_revision")
  }})},
  permission: {hook},
})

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

for (const input of [{mode: "verify", oid: "a".repeat(40)}, {mode: "refs"}]) {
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
console.log(JSON.stringify({revision_checks: count, expired: 2, execution: false}))
