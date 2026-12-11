import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import policy from "../../policy/trusted-project-v2/profile.js"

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
} finally {
  fs.rmSync(root, {recursive: true})
}
