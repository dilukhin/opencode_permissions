// Только для стенда. Программа Git не получает строку оболочки.
import spec from "./binding.js"

export function resource(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype) return
  const keys = Object.keys(input).sort().join(",")
  const name = spec.binding.repository
  if (typeof name !== "string" || !/^[a-z]{4,24}$/.test(name)) return
  const dir = (process.platform === "win32" ? ".\\" : "./") + name
  if (keys === "mode" && input.mode === "refs")
    return "git --no-optional-locks -C " + dir + " rev-parse HEAD origin/main"
  if (keys === "mode,oid" && input.mode === "verify" && typeof input.oid === "string" &&
      /^[a-f0-9]{40}$/.test(input.oid))
    return "git --no-optional-locks --no-lazy-fetch -C " + dir +
      " rev-parse --verify '" + input.oid + "^{commit}'"
}

// Не разбираем язык оболочки. Требуем побайтового совпадения с обратной сборкой.
export function exactRequest(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype ||
      Object.keys(input).length !== 1 || !Object.hasOwn(input, "command") ||
      typeof input.command !== "string" || input.command.length > 200) return
  const oid = input.command.match(/'([0-9a-f]{40})\^\{commit\}'$/)?.[1]
  const request = oid ? {mode: "verify", oid} : {mode: "refs"}
  if (input.command === resource(request)) return request
}
