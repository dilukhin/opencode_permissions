// Строка служит только для запроса исходного решения OpenCode. Исполнитель её не получает.
export function resource(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype) return
  const keys = Object.keys(input).sort().join(",")
  const dir = process.platform === "win32" ? ".\\repo" : "./repo"
  if (keys === "mode" && input.mode === "refs")
    return "git --no-optional-locks -C " + dir + " rev-parse HEAD origin/main"
  if (keys === "mode,oid" && input.mode === "verify" && typeof input.oid === "string" &&
      /^[a-f0-9]{40}$/.test(input.oid))
    return "git --no-optional-locks --no-lazy-fetch -C " + dir +
      " rev-parse --verify '" + input.oid + "^{commit}'"
}
