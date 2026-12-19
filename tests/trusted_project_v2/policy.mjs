import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import policy, {createProfile} from "../../policy/trusted-project-v2/profile.js"

const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "project-permissions-")))
try {
  fs.writeFileSync(path.join(root, "example.py"), "pass\n")
  const hooks = {}
  const checks = []
  let deniedRead = false
  const context = {
    app: {version: "2.4.2"}, options: {root, agent: "build"},
    location: {directory: root, project: {directory: root}},
    tool: {hook: (key, fn) => { hooks[key] = fn }},
    permission: {hook: (key, fn) => { hooks[key] = fn }, assert: e => {
      checks.push(e)
      if (deniedRead) throw Error("denied by native authority")
    }},
  }
  await policy.setup(context)
  const base = {agent: "build", sessionID: "test", messageID: "msg", id: "call"}
  async function decision(tool, input, resources, effect = "ask") {
    await hooks["execute.before"]({...base, tool, input, codemode: false})
    const e = {...base, action: tool, resources, effect, metadata: {path: input.path},
      source: {messageID: base.messageID, id: base.id}}
    await hooks.evaluate(e)
    await hooks["execute.after"](base)
    return e.effect
  }
  assert.equal(await decision("grep", {pattern: "pass", path: "example.py"}, ["pass"]), "allow")
  assert.deepEqual(checks.at(-1).resources, ["example.py"])
  deniedRead = true
  assert.equal(await decision("grep", {pattern: "pass", path: "example.py"}, ["pass"]), "deny")
  assert.equal(await decision("edit", {path: "example.py"}, ["example.py"]), "deny")
  assert.equal(await decision("grep", {pattern: "pass", path: "example.env"}, ["pass"]), "deny")
  assert.equal(await decision("grep", {pattern: "pass"}, ["pass"], "allow"), "ask")
  assert.equal(await decision("shell", {command: "git status --short && echo fixture"}, ["git status --short"], "allow"), "ask")
  assert.equal(await decision("shell", {command: "git status --short", workdir: ".."}, ["git status --short"], "allow"), "ask")
  assert.equal(await decision("shell", {command: "git status --short"}, ["git status --short"], "deny"), "deny")

  // Форма командной строки не даёт разрешения в режиме отдельного инструмента.
  let installs = 0
  const candidate = createProfile(async () => { installs++ })
  await assert.rejects(() => candidate.setup(context))
  assert.equal(installs, 0)
  context.app.version = "2.4.6"
  await candidate.setup(context)
  assert.equal(installs, 1)
  const registry = "workspace-trust.json"
  for (const action of ["edit", "write", "apply_patch", "apply-patch"]) {
    for (const name of [registry, "/home/user/state/" + registry, "C:\\State\\WORKSPACE-TRUST.JSON",
                        registry + ".lock", registry + ":stream", registry + ". "]) {
      assert.equal(await decision(action, {}, ["example.py", name], "allow"), "deny")
      assert.equal(await decision(action, {filePath: name}, ["example.py"]), "deny")
      assert.equal(await decision(action, {path: name}, ["example.py"], "allow"), "deny")
    }
    assert.equal(await decision(action, {}, [], "allow"), "ask")
    assert.equal(await decision(action, {}, [registry], "deny"), "deny")
  }
  for (const agent of ["build", "plan"]) {
    for (const verb of ["add", "update", "remove", "list"]) {
      const cmd = "toolchainctl workspace-trust " + verb
      for (const effect of ["allow", "ask", "deny"]) {
        const event = {...base, agent, action: "shell", resources: [cmd], effect}
        await hooks.evaluate(event)
        assert.equal(event.effect, effect === "deny" ? "deny" : "ask")
      }
    }
    const mixed = {...base, agent, action: "edit", resources: ["x", registry], effect: "allow"}
    await hooks.evaluate(mixed)
    assert.equal(mixed.effect, "deny")
  }
  assert.equal(await decision("shell", {command: "echo fixture > " + registry}, ["echo fixture"], "allow"), "deny")
  assert.equal(await decision("shell", {}, ["git reset --hard", ""], "allow"), "deny")
  assert.equal(await decision("edit", {}, ["sample.env", ""], "allow"), "deny")
  assert.equal(await decision("write", {}, ["workspace-trust.json.example"], "ask"), "ask")
  deniedRead = false
  assert.equal(await decision("edit", {path: "example.py"}, ["example.py"]), "allow")
  for (const mode of ["short", "branch"]) {
    const cmd = mode === "short" ? "git status --short" : "git status --short --branch"
    assert.equal(await decision("shell", {command: cmd}, [cmd], "allow"), "ask")
    const event = {...base, action: "shell", resources: [cmd], source: {messageID: base.messageID, id: base.id}}
    const call = {...base, tool: "git_status", codemode: false, input: {mode}}
    async function check(effect, expected, changes = {}) {
      const row = {...event, effect, ...changes}
      await hooks.evaluate(row)
      assert.equal(row.effect, expected)
    }
    await hooks["execute.before"](call)
    for (const effect of ["allow", "ask", "deny"]) await check(effect, effect)
    await check("allow", "ask", {source: undefined})
    await check("allow", "ask", {metadata: {reason: "review"}})
    await check("allow", "ask", {resources: [cmd, "echo fixture"]})
    await check("allow", "ask", {resources: [cmd + " --ignored"]})
    await check("allow", "deny", {resources: ["git reset --hard"]})
    await hooks["execute.after"](call)
    await check("allow", "ask")
    for (const changes of [{input: {mode, workdir: ".."}}, {codemode: true}, {agent: "plan"}]) {
      await hooks["execute.before"]({...call, ...changes})
      await check("allow", "ask")
      await hooks["execute.after"](call)
    }
  }
} finally {
  fs.rmSync(root, {recursive: true})
}
