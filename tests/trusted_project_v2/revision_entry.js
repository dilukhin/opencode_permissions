// Только для одноразового стенда №88. Доверенный запускатель фиксирует две цели.
import { createHash } from "node:crypto"
import { execFile } from "node:child_process"
import fs from "node:fs"
import { promisify } from "node:util"
import { createProfile } from "./profile.js"
import spec from "./binding.js"
import { resource } from "./revision_resource.js"

const execute = promisify(execFile)
const refused = "Проверка ревизий недоступна. Не повторяйте через оболочку."

function verified() {
  for (const [file, digest] of [[spec.python, spec.pythonDigest], [spec.reader, spec.digest]]) {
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

export default createProfile(install)
