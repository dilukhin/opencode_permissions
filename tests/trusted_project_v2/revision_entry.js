// Только для одноразового стенда №88. Доверенный запускатель фиксирует две цели.
import { createHash } from "node:crypto"
import { execFile } from "node:child_process"
import fs from "node:fs"
import { promisify } from "node:util"
import { guardTrust, key, protectedName, writeActions } from "./profile.js"
import spec from "./binding.js"
import { resource } from "./revision_resource.js"

const execute = promisify(execFile)
const refused = "Проверка ревизий недоступна. Не повторяйте через оболочку."

function verified() {
  for (const [file, digest] of [[spec.python, spec.pythonDigest], [spec.reader, spec.digest],
                                [spec.dependency, spec.dependencyDigest]]) {
    if (fs.realpathSync.native(file) !== file ||
        createHash("sha256").update(fs.readFileSync(file)).digest("hex") !== digest)
      throw Error(refused)
  }
}

async function install(ctx, root) {
  if (root !== spec.root || ctx.location.directory !== root) throw Error(refused)
  verified()
  const env = {}
  for (const key of ["SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "XDG_STATE_HOME",
                     "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR"]) {
    if (process.env[key]) env[key] = process.env[key]
  }
  await ctx.tool.transform(tools => {
    if (tools.get("git_revision")) throw Error(refused)
    tools.add({
      name: "git_revision",
      description: "Вложенный учебный репозиторий. refs — HEAD и origin/main. verify — проверка полного идентификатора коммита.",
      options: {codemode: false},
      input: {type: "object", properties: {mode: {type: "string", enum: ["verify", "refs"]},
        oid: {type: "string", pattern: "^[a-f0-9]{40}$"}}, required: ["mode"], additionalProperties: false},
      async execute(input, call) {
        const request = structuredClone(input)
        const command = resource(request)
        if (!command || ctx.location.directory !== root || call.agent !== "build" ||
            call.codemode || call.automation || call.signal.aborted)
          throw Error(refused)
        const base = {agent: call.agent, sessionID: call.sessionID, save: [],
          source: {type: "tool", messageID: call.messageID, id: call.id}}
        await ctx.permission.assert({...base, action: "git_revision", resources: [request.mode]})
        await ctx.permission.assert({...base, action: "shell", resources: [command]})
        try {
          verified()
          if (call.signal.aborted || ctx.location.directory !== root) throw Error()
          const child = execute(spec.python, ["-I", "-B", "-S", spec.reader],
            {cwd: root, env, shell: false, windowsHide: true, timeout: 15000,
             signal: call.signal, maxBuffer: 4096, encoding: "utf8"})
          child.child.stdin.on("error", () => {})
          child.child.stdin.end(JSON.stringify({request, binding: spec.binding}))
          const {stdout, stderr} = await child
          const values = JSON.parse(stdout)
          if (stderr || call.signal.aborted || ctx.location.directory !== root) throw Error()
          if (request.mode === "verify" && values?.status === "unconfirmed" &&
              values.git_exit === 1 && Object.keys(values).length === 2)
            return {content: "Коммит не подтверждён локально (код Git 1). Причина не установлена."}
          if (!Array.isArray(values) ||
              !values.every(v => typeof v === "string" && /^[a-f0-9]{40}$/.test(v)) ||
              (request.mode === "refs" ? values.length !== 2 :
                values.length !== 1 || values[0] !== request.oid)) throw Error()
          return {content: values.join("\n")}
        } catch {
          throw Error(refused)
        }
      },
    })
  })
}

// Один испытательный профиль для обеих схем. Из общей политики берём запреты,
// но не подключаем автоматические решения для файлов или инструмента статуса.
async function setup(ctx) {
  const {root, agent, preview} = ctx.options
  if (root !== spec.root || ctx.location.directory !== root) return
  if (ctx.app.version !== "2.4.6" || agent !== "build" || preview ||
      !["linux", "win32"].includes(process.platform) ||
      (spec.binding.parent_git !== null && ctx.location.project.directory !== root))
    throw Error(refused)
  await install(ctx, root)
  const calls = new Map()
  await ctx.tool.hook("execute.before", e => {
    if (e.agent !== agent || e.codemode || e.automation) return
    if (!["git_revision", "shell", "grep"].includes(e.tool) && !writeActions.has(e.tool)) return
    const input = writeActions.has(e.tool) ? {path: e.input?.path, filePath: e.input?.filePath} :
      structuredClone(e.input)
    calls.set(key(e.sessionID, e.messageID, e.id), {tool: e.tool, input})
  })
  await ctx.tool.hook("execute.after", e => { calls.delete(key(e.sessionID, e.messageID, e.id)) })
  await ctx.permission.hook("evaluate", e => {
    if (e.effect === "deny") return
    const call = e.source && calls.get(key(e.sessionID, e.source.messageID, e.source.id))
    if (guardTrust(e, call) || e.agent !== agent) return
    if (e.action === "external_directory") { e.effect = "ask"; return }
    const protectedPath = s => typeof s === "string" && s.split(/[\\/]/).some(p => protectedName.test(p))
    if ((["read", "edit"].includes(e.action) && e.resources.some(protectedPath)) ||
        (["edit", "grep"].includes(e.action) && protectedPath(call?.input?.path))) {
      e.effect = "deny"; return
    }
    if (e.action !== "shell") return
    const only = e.resources.length === 1 && e.resources[0]
    if (only && !e.metadata?.reason) {
      if (call?.tool === "git_revision" && only === resource(call.input)) return
      // Сохраняем только исходное решение для двух точных команд статуса.
      if (call?.tool === "shell" && only === call.input?.command &&
          Object.keys(call.input).length === 1 &&
          ["git status --short", "git status --short --branch"].includes(only)) return
    }
    e.effect = "ask"
  })
}

export default {id: "agent-toolchain.trusted-project-v2", setup}
