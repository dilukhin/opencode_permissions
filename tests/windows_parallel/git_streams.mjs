/** Disposable single-instance probe, no shell, no package imports. */
import { spawn } from "node:child_process"
import { writeSync } from "node:fs"
import { isAbsolute, basename } from "node:path"

const [, , git, mode] = process.argv
if (process.platform !== "win32" || process.versions.bun !== "1.4.4" ||
    !isAbsolute(git) || basename(git).toLowerCase() !== "git.exe" ||
    !["files", "stdout", "stderr", "both"].includes(mode)) process.exit(40)

function channel(name) {
  return mode === "both" || name === mode ? "pipe" : "inherit"
}

let started = false
function failed(error) {
  if (started || error.code !== "EPERM") process.exit(42)
  if (!error.syscall?.startsWith("spawn") && error.path !== git) process.exit(43)
  writeSync(2, "EPERM:spawn")
  process.exit(41)
}

let child
try {
  child = spawn(git, ["rev-parse", "--git-dir", "--git-common-dir", "--show-toplevel"], {
    windowsHide: true,
    shell: false,
    stdio: ["ignore", channel("stdout"), channel("stderr")],
  })
} catch (error) {
  failed(error)
}
child.once("error", failed)
child.once("spawn", () => { started = true })
for (const [stream, fd] of [[child.stdout, 1], [child.stderr, 2]]) {
  stream?.on("data", data => {
    if (writeSync(fd, data) !== data.length) process.exit(44)
  })
}
child.once("close", (code, signal) => {
  process.exitCode = started && code === 0 && !signal ? 0 : 45
})
