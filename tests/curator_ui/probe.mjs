// Test-only observer. Never writes the event, never replies and never grants.
import fs from "node:fs"
import path from "node:path"
import { setTimeout as sleep } from "node:timers/promises"

export default {
  id: "fixture.curator-ui",
  async setup(ctx) {
    const { directory, version } = ctx.options
    if (ctx.app.version !== version) throw Error("version mismatch")
    const mark = name => fs.appendFileSync(path.join(directory, "trace"), name + "\n")
    let call
    await ctx.tool.hook("execute.before", e => {
      if (e.tool === "read" && e.input?.path === "sample.txt") {
        call = {session: e.sessionID, message: e.messageID, id: e.id}
        mark("read-call")
      } else {
        mark("unexpected-tool")
      }
    })
    await ctx.permission.hook("evaluate", async e => {
      if (e.action !== "read") return
      if (e.resources.includes("protected.env")) {
        mark("deny-reached-hook")
        return
      }
      if (!call) {
        mark("probe-" + e.effect)
        return
      }
      if (e.source?.id !== call.id || e.source?.messageID !== call.message ||
          e.sessionID !== call.session || e.agent !== "build" || !call.message || !call.id ||
          e.resources.length !== 1 || e.resources[0] !== "sample.txt" || e.effect !== "ask") {
        mark("unbound")
        return
      }
      mark("evaluating")
      const end = Date.now() + 12000
      while (!fs.existsSync(path.join(directory, "release"))) {
        if (Date.now() >= end) {
          mark("timeout")
          return
        }
        await sleep(20)
      }
      mark("returned-ask")
    })
    mark("ready")
  }
}
