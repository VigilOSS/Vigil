// Native plugin protocol. Never depend on Finder inheriting a terminal's env.
import {readFileSync, realpathSync, lstatSync, existsSync, writeFileSync, renameSync, mkdirSync, openSync, closeSync, unlinkSync, appendFileSync} from "node:fs"
import {dirname, join} from "node:path"
import {fileURLToPath} from "node:url"
import {createHash, randomUUID} from "node:crypto"
import {execFileSync, spawn} from "node:child_process"

const hash = value => createHash("sha256").update(value).digest("hex")
const plugin = dirname(dirname(fileURLToPath(import.meta.url)))
let nativeEvent
let nativeSpecialist = false
const atomic = (path, object) => {
  if (existsSync(path) && lstatSync(path).isSymbolicLink()) throw new Error("Unsafe native receipt path")
  const temporary = path + "." + process.pid + "." + randomUUID() + ".tmp"
  let fd
  let created = false
  try {
    fd = openSync(temporary, "wx", 0o600)
    created = true
    writeFileSync(fd, JSON.stringify(object))
    closeSync(fd)
    fd = undefined
    renameSync(temporary, path)
  } finally {
    if (fd !== undefined) closeSync(fd)
    if (created) {
      try { unlinkSync(temporary) } catch (error) {
        if (error.code !== "ENOENT") process.stderr.write(`[vigil] Native temporary cleanup failed: ${error.message}\n`)
      }
    }
  }
}
const shellWord = value => /^[A-Za-z0-9_./:=@%+,-]+$/.test(String(value)) ? String(value)
  : `'${String(value).replace(/'/g, `'\\''`)}'`
// A row of an engagement's unrecorded-activity spool names its call as post-tool-log.sh
// does (its Identity section): a native call (a non-empty string tool_use_id) by the
// SHA-256 of jq's compact JSON of [client_name // client, session_id // "legacy",
// tool_use_id], else by the exact payload bytes. For string fields JSON.stringify prints
// what jq prints, except DEL, which jq escapes. `client` is the hook's $VIGIL_CLIENT_NAME.
// The OpenCode plugins carry the same function.
const spoolIdentity = (payload, body, client) => {
  const or = (value, fallback) => value === undefined || value === null || value === false ? fallback : value
  return hash(typeof payload.tool_use_id === "string" && payload.tool_use_id
    ? JSON.stringify([or(payload.client_name, client), or(payload.session_id, "legacy"), payload.tool_use_id])
      .replace(/\x7f/g, "\\u007f")
    : body)
}
// A row the logger could not take is kept for `vigil assess log --replay`: one
// {recorded_at, error, identity_digest, payload} line, the payload exactly as the
// logger would have read it. Readers report counts and paths only.
const spoolUnrecorded = (context, env, payload, body, error) => {
  const path = join(context.engagement_dir, ".vigil-activity-unrecorded.jsonl")
  let kept = `kept in ${path}; replay it with `
    + `\`${shellWord(context.vigil_cli)} assess --engagement-dir ${shellWord(context.engagement_dir)} log --replay\``
  try {
    if (existsSync(path) && lstatSync(path).isSymbolicLink()) throw new Error("Unsafe activity spool path")
    appendFileSync(path, JSON.stringify({recorded_at: new Date().toISOString(), error: error.message,
      identity_digest: spoolIdentity(payload, body, env.VIGIL_CLIENT_NAME)}).slice(0, -1) + `,"payload":${body}}\n`,
    {mode: 0o600})
  } catch (spool) { kept = `not kept (${spool.message})` }
  process.stderr.write(`[vigil] Native activity for ${payload.tool_name} was not recorded: ${error.message}; ${kept}\n`)
}
// The logger runs detached, off the tool's path: the dispatcher kills this hook at
// 4.5 s, and a slow backend write is a logging matter, never a context failure.
const startLogger = (shell, hook, env, context, payload) => new Promise(resolve => {
  const body = JSON.stringify(payload)
  let child
  try {
    child = spawn(shell, [hook], {env, detached: true, stdio: ["pipe", "ignore", "ignore"]})
  } catch (error) { spoolUnrecorded(context, env, payload, body, error); return resolve() }
  child.once("error", error => { spoolUnrecorded(context, env, payload, body, error); resolve() })
  child.once("spawn", () => {
    child.stdin.on("error", () => {})
    child.stdin.end(body)
    child.unref()
    resolve()
  })
})
const restore = async () => {
  let raw = ""
  for await (const chunk of process.stdin) raw += chunk
  const input = JSON.parse(raw)
  const event = input.hook_event_name || input.hookEventName
  if (!["SessionStart", "PostToolUse", "PostToolUseFailure"].includes(event)) return
  nativeEvent = event
  const nativeActor = input.agent_type || input.agentType
  nativeSpecialist = typeof nativeActor === "string" && nativeActor !== "" && nativeActor !== "operator"
  const session = input.session_id || input.sessionId
  if (typeof session !== "string" || !session) throw new Error("Native session identity is unavailable")
  const release = JSON.parse(readFileSync(join(plugin, "vigil-release.json"), "utf8")).release_id
  const registry = process.env.ZCODE_PLUGIN_DATA
  const receiptName = "session-" + hash(session) + ".json"
  let bindingPath = process.env.VIGIL_NATIVE_DISPATCH_CONTEXT
  if (!bindingPath && registry && existsSync(join(registry, receiptName))) {
    if (lstatSync(join(registry, receiptName)).isSymbolicLink()) throw new Error("Unsafe native binding receipt")
    const row = JSON.parse(readFileSync(join(registry, receiptName), "utf8"))
    if (row.session_id === session && row.release_id === release) bindingPath = row.binding_path
  }
  if (!bindingPath && typeof input.cwd === "string") {
    const candidate = join(input.cwd, ".vigil-client-context.json")
    if (existsSync(candidate) && !lstatSync(candidate).isSymbolicLink()) bindingPath = candidate
  }
  // Globally enabled plugins must stay silent in unrelated workspaces.
  if (!bindingPath) return
  if (lstatSync(bindingPath).isSymbolicLink()) throw new Error("Unsafe client binding")
  const binding = readFileSync(bindingPath)
  const context = JSON.parse(binding.toString("utf8"))
  const bindingDigest = createHash("sha256").update(binding).digest("hex")
  if (context.schema_version !== 1 || context.client !== "zcode" || context.release_id !== release) return
  if (!["web", "code"].includes(context.mode)) throw new Error("Invalid client mode")
  for (const key of ["workspace", "engagement_dir", "install_root", "agent_root", "vigil_cli"])
    if (typeof context[key] !== "string" || !context[key]) throw new Error(`Missing context ${key}`)
  if (realpathSync(dirname(bindingPath)) !== realpathSync(context.workspace)) throw new Error("Workspace binding mismatch")
  const scope = JSON.parse(readFileSync(join(context.engagement_dir, "scope.json"), "utf8"))
  if (scope.status !== "in_progress") return
  if (registry) {
    if (existsSync(registry) && lstatSync(registry).isSymbolicLink()) throw new Error("Unsafe plugin data directory")
    mkdirSync(registry, {recursive: true, mode: 0o700})
    atomic(join(registry, receiptName), {session_id: session, release_id: release, binding_path: bindingPath})
  }
  const env = {...process.env, ENGAGEMENT_DIR: context.engagement_dir,
    VIGIL_SESSION_ENGAGEMENT_DIR: context.engagement_dir, VIGIL_AGENT_ROOT: context.agent_root,
    VIGIL_INSTALL_DIR: context.install_root, VIGIL_OPERATOR_MODE: context.mode,
    VIGIL_CLIENT_NAME: "zcode", VIGIL_REQUESTED_CLIENT: "zcode",
    VIGIL_CLIENT_CONTEXT: bindingPath, VIGIL_APPLICATION_DIR: dirname(context.agent_root),
    ENGAGEMENT_KEY: context.engagement_key || context.engagement_dir.split("/").at(-1),
    ORCHESTRATOR_BASE_URL: context.backend_url, VIGIL_CLI: context.vigil_cli,
    PATH: [join(context.workspace, "bin"), ...Object.values(context.tools || {}).map(value => dirname(value)), "/usr/bin", "/bin"].join(":")}
  const shell = context.tools?.bash || "bash"
  const hook = name => join(context.agent_root, "scripts/hooks", name)
  if (event !== "SessionStart") {
    // Mode admission is a SessionStart matter; a tool result only records activity.
    const failed = event === "PostToolUseFailure"
    await startLogger(shell, hook("post-tool-log.sh"), env, context, {hook_event_name: "PostToolUse",
      client_name: "zcode", session_id: session, tool_use_id: input.tool_use_id || input.toolUseId,
      agent_type: input.agent_type || input.agentType || "unknown",
      tool_name: input.tool_name || input.toolName, tool_input: input.tool_input || input.toolInput || {},
      tool_response: failed ? {stderr: input.error || "Native tool failed", exit_code: 1}
        : input.tool_response ?? input.toolResponse ?? {},
      occurred_at: new Date().toISOString(), cwd: context.engagement_dir})
    return
  }
  if (!["startup", "clear", "compact"].includes(input.source)) return
  // Legacy scalar scopes are admitted by Vigil's canonical mode owner too. Ask the
  // bound helper instead of growing a second legacy-track schema here. After a
  // compaction the recovery hook runs that same check within its own bound.
  if (scope.tracks == null) {
    if (input.source !== "compact") {
      const modes = JSON.parse(execFileSync(context.vigil_cli, ["engagement", "mode", "--json"],
        {env, timeout: 3500, encoding: "utf8", maxBuffer: 1024 * 1024, stdio: ["pipe", "pipe", "pipe"]}))
      if (modes.mode !== context.mode || !modes.enabled_tracks?.includes(context.mode))
        throw new Error("Bound mode is not enabled by the canonical engagement contract")
    }
  } else if (!scope.tracks?.[context.mode]) {
    throw new Error("Bound mode is not enabled for this engagement")
  }
  const actor = input.agent_type || input.agentType
  const specialist = typeof actor === "string" && actor && actor !== "operator"
  const cli = JSON.stringify(context.vigil_cli)
  const pointers = [
    `Restore the session-selected ${context.mode} Vigil operator. Engagement: ${JSON.stringify(context.engagement_dir)}.`,
    `Use ${cli} instead of bare vigil for every command.`,
    `Read client context ${JSON.stringify(bindingPath)} for literal artifact paths; do not rely on GUI environment variables.`,
    `Read ${JSON.stringify(join(context.workspace, "AGENTS.md"))} for this task's immutable workflow router. Resolve every agent/... path against ${JSON.stringify(context.agent_root)}.`,
  ]
  const specialists = "Every specialist assignment includes this client-context path, absolute helper, literal artifact paths, and its normal Runtime Identity. Specialists load their role/constraints, not the operator core."
  let text = specialist ? [
    "Restore only this specialist's assigned role, mandatory constraints, active ownership, and Runtime Identity; never load an operator core.",
    `Use ${cli} for every Vigil command and read client context ${JSON.stringify(bindingPath)} for literal artifact paths.`,
  ].join("\n") : [...pointers,
    `Run ${cli} engagement mode and read only its selected canonical prompt.`,
    `Read the engagement's ENGAGEMENT.md when present and apply agent/rules/resume.md before dependent work.`,
    specialists,
  ].join("\n")
  if (input.source === "compact" && !specialist) {
    // The recovery hook verifies the mode and states current engagement files. It
    // fails open: within the dispatcher's 4.5 s budget, never into STOP.
    let recovery = ""
    try {
      recovery = execFileSync(shell, [hook("post-compact-resume.sh")], {input: JSON.stringify({hook_event_name: "SessionStart",
        source: "compact", cwd: context.engagement_dir}), env, timeout: 3500, encoding: "utf8", maxBuffer: 1024 * 1024,
        stdio: ["pipe", "pipe", "pipe"]})
      if (!recovery.trim()) throw new Error("it printed nothing")
    } catch (error) {
      process.stderr.write(`[vigil] Compaction recovery hook failed: ${error.message}\n`)
      recovery = [`Vigil compaction recovery could not run (${error.code === "ETIMEDOUT" ? "timed out" : error.message.split("\n")[0]}).`,
        `The summary is a lossy index; the backend is canonical. Before any target-facing work, run ${cli} engagement mode, `
        + `re-read the canonical prompt it names to its end, apply agent/rules/resume.md and run ${cli} assess resume-brief.`].join("\n")
    }
    text = [...pointers, specialists, recovery].join("\n")
  }
  // This records delivery of context, never completion of the model's hydration.
  const health = join(context.workspace, ".vigil-health-" + hash(session) + ".json")
  let previous = {}
  if (existsSync(health) && !lstatSync(health).isSymbolicLink()) {
    const row = JSON.parse(readFileSync(health, "utf8"))
    if (row.schema_version === 1 && row.client === "zcode" && row.session_id === session
        && row.release_id === release && row.binding_sha256 === bindingDigest) previous = row
  }
  atomic(health, {...previous, schema_version: 1, client: "zcode", session_id: session,
    release_id: release, binding_sha256: bindingDigest, [input.source + "_observed"]: true, context_injected: true})
  process.stdout.write(JSON.stringify({hookSpecificOutput: {hookEventName: "SessionStart", additionalContext: text}}) + "\n")
}
try { await restore() } catch (error) {
  // Native compaction must never be wedged by an unavailable backend/helper. Only a
  // session start that cannot bind its context stops dependent work; after a tool
  // result the failure is a diagnostic, since the call itself already succeeded.
  process.stderr.write(`[vigil] Native context unavailable: ${error.message}\n`)
  // A specialist is pointed back at its own dispatch packet, never at the operator router.
  if (nativeEvent === "SessionStart") process.stdout.write(JSON.stringify({hookSpecificOutput: {hookEventName: nativeEvent,
    additionalContext: nativeSpecialist
      ? "Vigil context could not be verified. STOP dependent work and re-read your dispatch packet and its Runtime Identity; never load an operator core or this workspace's operator router."
      : "Vigil context could not be verified. STOP dependent work, read this workspace AGENTS.md, check the enabled plugin, and restore the selected workflow through its bound helper."}}) + "\n")
}
