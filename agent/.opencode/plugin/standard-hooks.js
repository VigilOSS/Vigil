// GENERATED-EQUIVALENT source-of-truth — edited here, copied verbatim into each
// engagement by `vigil engagement create` (_write_opencode_config). Do not add
// engagement-specific values; the CLI ships this file unchanged.
//
// Vigil standard OpenCode hooks for blue, remediation and android sessions. They run
// the shared hook scripts the Claude `.claude/settings.json` and Codex
// `.codex/config.toml` standard hooks run, for the OpenCode 2 runtime, which reads
// neither of those — it loads plugins from `.opencode/plugin/` and calls the
// default export's `setup` with its plugin context.
//   - tool execute.after  -> scripts/hooks/post-tool-log.sh (PostToolUse logger).
//       Records shell (Bash), write/edit (Write/Edit), patch (apply_patch),
//       subagent (Agent) and catalog-verified MCP (mcp__<tool>) calls with their
//       native result, the tool set every client logs. Read-only tools are not
//       logged. Off the tool's path: a logging failure never fails or delays the
//       call (see the logger queue below), and a row the logger did not finish is
//       kept in the engagement's `.vigil-activity-unrecorded.jsonl`.
//   - session compaction  -> scripts/hooks/pre-compact.sh steers the native summary;
//       a specialist or child session's summary gets the specialist contract.
//   - session context     -> scripts/hooks/post-compact-resume.sh, run once per
//       visible native summary for the operator session; its text is repeated on
//       later requests for that summary.
//
// There is deliberately NO execute.before hook here. Vigil does not filter
// its own operator's shell commands (ADR 0019): a command-string filter cannot
// see through the shell, and the only party it acted against was the operator.
import { execFile, spawn } from "node:child_process"
import { appendFileSync, existsSync, lstatSync, mkdtempSync, renameSync, unlinkSync, writeFileSync } from "node:fs"
import { createHash } from "node:crypto"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

// Resolve a hook script under the agent root. start_opencode.sh exports
// $VIGIL_AGENT_ROOT; without it, fall back to a relative path so a
// launcher-less run still finds the hooks when cwd is under the agent root.
// A copied project plugin runs with the engagement as cwd, normally
// <agent-root>/engagements/<key>, so ../../scripts/hooks is the standard bare
// session fallback. The other candidates cover running from agent/ or the repo
// root. If none exists, say so: silently dropping the activity trail makes the
// operator believe evidence was recorded when it was not.
function resolveHook(name) {
  const root = process.env.VIGIL_AGENT_ROOT
  if (root) return root.replace(/\/+$/, "") + "/scripts/hooks/" + name
  const candidates = [
    resolve(process.cwd(), "../../scripts/hooks", name),
    resolve(process.cwd(), "scripts/hooks", name),
    resolve(process.cwd(), "agent/scripts/hooks", name),
  ]
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  console.error(`[vigil] OpenCode could not resolve ${name} from cwd ${process.cwd()}`)
  return ""
}

// The engagement the hooks act on: the launcher's, else this session's cwd.
const engagementDir = () => process.env.ENGAGEMENT_DIR || process.cwd()

// The logger runs off the tool's path. One OpenCode process serves every session
// (each subagent child included), so a synchronous logger would stall them all for
// each call. Each session's rows are written one at a time in call order, and
// sessions are written side by side, at most LOGGERS loggers at once, so many
// lanes neither fall behind one logger nor fan out into many. A row names its
// native call, which the logger claims exactly, and when the call finished, which
// dates it. A row without a native identity falls back to the logger's
// command-text duplicate window, so such rows never run together. Past BACKLOG
// queued rows a call waits for room rather than dropping its row.
//
// A queued row is a private spool file from the moment it is queued, so no row
// depends on OpenCode running code as it ends: SIGHUP (which `opencode serve`
// without a terminal leaves to its default action), any other signal OpenCode
// does not handle, and SIGKILL end the process without an exit event. A logger
// claims its row as it starts, with an exclusive marker naming its pid, and
// reads the file itself, so a started logger has its whole input. One detached
// drainer per spool holds a pipe from this process, which
// closes however the process ends; the drainer then waits for the running loggers
// and writes every unclaimed row in call order. The claim lets exactly one of
// them write each row. A row whose logger failed, timed out or never started, and
// rows still queued when an exit event does fire, are kept as unrecorded.
const LOGGERS = 4
const BACKLOG = 256
const LOGGER_TIMEOUT_MS = 60000
const lanes = new Map()
const ready = []
const running = new Map()
const room = []
const spools = new Map()
let queued = 0
let sequence = 0
let unrecorded = 0

// The same two shell programs, and UNSPOOLED, are in assessment-hooks.js.
// CLAIM <bash> <row file> <hook>: runs the hook on the row unless it is already claimed;
// exits UNSPOOLED when the row's file is gone, before or after its claim.
const UNSPOOLED = 75
const CLAIM = 'set -C; { printf %s "$$" > "$2.claim"; } 2>/dev/null || { [ -e "$2.claim" ] && exit 0; exit 75; }; '
  + '{ exec 3< "$2"; } 2>/dev/null || exit 75; exec "$1" "$3" <&3 3<&-'
// DRAIN <spool> <bash> <hook>: once this process ends, waits for each claimed row's
// logger (as long as a logger may run), then writes the unclaimed rows in order.
const DRAIN = 'w() { p=; read -r p < "$1"; [ -n "$p" ] || { sleep 0.05; read -r p < "$1"; }; n=0; '
  + 'while [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ "$n" -lt 1200 ]; do sleep 0.05; n=$((n + 1)); done; }; '
  + 'while read -r line; do :; done; set -C; for c in "$1"/*.claim; do [ -e "$c" ] && w "$c"; done; '
  + 'for f in "$1"/*.json; do [ -e "$f" ] || continue; if { printf %s "$$" > "$f.claim"; } 2>/dev/null; '
  + 'then "$2" "$3" < "$f" >/dev/null 2>&1; else w "$f.claim"; fi; rm -f "$f" "$f.claim"; done; '
  + 'rm -f "$1"/*; rmdir "$1"'

// The same two functions are in assessment-hooks.js and the ZCode context.mjs.
// A row of an engagement's unrecorded-activity spool names its call as post-tool-log.sh
// does (its Identity section): a native call (a non-empty string tool_use_id) by the
// SHA-256 of jq's compact JSON of [client_name // client, session_id // "legacy",
// tool_use_id], else by the exact payload bytes. For string fields JSON.stringify prints
// what jq prints, except DEL, which jq escapes. `client` is the hook's $VIGIL_CLIENT_NAME.
const spoolIdentity = (payload, body, client) => {
  const or = (value, fallback) => value === undefined || value === null || value === false ? fallback : value
  return createHash("sha256").update(typeof payload.tool_use_id === "string" && payload.tool_use_id
    ? JSON.stringify([or(payload.client_name, client), or(payload.session_id, "legacy"), payload.tool_use_id])
      .replace(/\x7f/g, "\\u007f")
    : body).digest("hex")
}
// Appends {recorded_at, error, identity_digest, payload} as one line; `body` is the hook's exact input.
const appendSpoolRow = (path, body, payload, error, client) => {
  try { if (lstatSync(path).isSymbolicLink()) throw new Error("Unsafe activity spool path") } catch (problem) {
    if (problem.code !== "ENOENT") throw problem
  }
  appendFileSync(path, JSON.stringify({recorded_at: new Date().toISOString(), error,
    identity_digest: spoolIdentity(payload, body, client)}).slice(0, -1) + `,"payload":${body}}\n`, {mode: 0o600})
}

// Keeps a row the logger did not finish in its engagement's spool. Only an engagement
// directory (one with scope.json) receives the file; the diagnostic names counts and
// paths, never the payload.
function keepUnrecorded(write, error) {
  unrecorded += 1
  const directory = process.env.ENGAGEMENT_DIR || write.payload.cwd
  const path = join(directory, ".vigil-activity-unrecorded.jsonl")
  let kept = `its hook payload is kept in ${path}; replay it with `
    + `\`${shellWord(process.env.VIGIL_CLI || "vigil")} assess --engagement-dir ${shellWord(directory)} log --replay\``
  try {
    if (!existsSync(join(directory, "scope.json"))) throw new Error(`${directory} is not an engagement directory`)
    appendSpoolRow(path, write.body, write.payload, error.message, process.env.VIGIL_CLIENT_NAME || "legacy")
  } catch (spool) { kept = `its hook payload could not be kept (${spool.message})` }
  console.error(`[vigil] OpenCode activity for ${write.payload.tool_name} call ${write.payload.tool_use_id ?? "(unnamed)"} `
    + `was not confirmed recorded: ${error.message}. ${unrecorded} unrecorded this process; ${kept}.`)
}

// The spool rows for `hook` are queued in, with a drainer answering for it. A spool
// whose directory is gone starts over: its drainer, which can no longer write
// anything, is let go, and the rows still queued in it are spooled again.
function spoolFor(hook) {
  let spool = spools.get(hook)
  const lost = spool && !existsSync(spool.dir)
  if (!spool || lost) {
    try { spool?.drainer?.stdin.destroy() } catch (e) { /* already ended */ }
    spool = {dir: mkdtempSync(join(tmpdir(), "vigil-activity-")), drainer: null}
    spools.set(hook, spool)
  }
  if (!spool.drainer) {
    try {
      const drainer = spawn("bash", ["-c", DRAIN, "vigil-activity", spool.dir, "bash", hook],
        {env: process.env, stdio: ["pipe", "ignore", "ignore"], detached: true})
      spool.drainer = drainer
      // A drainer that ends while OpenCode runs is replaced by the next row.
      drainer.once("exit", () => { if (spool.drainer === drainer) spool.drainer = null })
      drainer.once("error", () => { if (spool.drainer === drainer) spool.drainer = null })
      drainer.stdin.on("error", () => {})
      drainer.unref()
      drainer.stdin.unref?.()
    } catch (e) {
      console.error(`[vigil] OpenCode activity still queued when OpenCode ends may not be written: ${e.message}`)
    }
  }
  if (lost) for (const write of [...lanes.values()].flat().sort((left, right) => left.sequence - right.sequence))
    if (write.hook === hook && write.file && !existsSync(write.file)) try { place(write) } catch (e) { /* kept when it runs */ }
  return spool
}

// Writes the row into its hook's spool.
function place(write) {
  write.file = join(spoolFor(write.hook).dir, String(write.sequence).padStart(12, "0") + ".json")
  writeFileSync(write.file, write.body, { mode: 0o600, flag: "wx" })
}

// The spooled row takes its final payload; a rename, so the file is never half written.
function respool(write) {
  if (!existsSync(write.file)) return place(write)
  const next = write.file + ".next"
  writeFileSync(next, write.body, { mode: 0o600 })
  renameSync(next, write.file)
}

function startLogger(write) {
  return spawn("bash", ["-c", CLAIM, "vigil-activity", "bash", write.file, write.hook],
    {env: process.env, stdio: "ignore", detached: true})
}

// A written (or abandoned) row leaves the spool.
function unspool(write) {
  for (const path of [write.file, write.file + ".claim"]) try { unlinkSync(path) } catch (e) { /* already gone */ }
}

// Rows still queued when an exit event fires: a detached drainer still writes them,
// but nothing here confirms it.
process.once("exit", () => {
  const left = [...[...lanes.values()].flat(), ...[...running.values()].map((entry) => entry.write)]
  for (const write of left.sort((one, other) => one.sequence - other.sequence))
    if (!write.skip && logged(write.payload.tool_name))
      keepUnrecorded(write, new Error("OpenCode exited before the queued write was confirmed; a detached logger still writes it"))
})

function pump() {
  const anonymousRunning = () => [...running.values()].some((entry) => !entry.write.named)
  for (let index = 0; index < ready.length && running.size < LOGGERS;) {
    const lane = ready[index]
    const write = lanes.get(lane)[0]
    if (!write.named && anonymousRunning()) {
      index += 1
      continue
    }
    ready.splice(index, 1)
    lanes.get(lane).shift()
    queued -= 1
    const entry = { write, child: null, timer: null }
    running.set(lane, entry)
    // A row whose MCP identity is still being read starts once it is known.
    Promise.resolve(write.ready).then(() => launch(lane, entry))
  }
  while (room.length && queued < BACKLOG) room.shift()()
}

function launch(lane, entry) {
  const { write } = entry
  let settled = false
  const finish = (failure, code) => {
    if (settled) return
    settled = true
    clearTimeout(entry.timer)
    running.delete(lane)
    // A row whose file went before its logger read it is queued again (its claim cleared), at its place.
    let again = false
    try { again = code === UNSPOOLED && !write.replaced && !existsSync(write.file) && (unspool(write), place(write), write.replaced = true) }
    catch (e) { failure = e }
    if (again) {
      if (!lanes.has(lane)) lanes.set(lane, [])
      lanes.get(lane).unshift(write)
      queued += 1
    } else {
      unspool(write)
      if (failure) keepUnrecorded(write, failure)
    }
    settle(lane)
    pump()
  }
  // Not a logged tool after all (its catalog read found no MCP server): nothing to write.
  if (write.skip) return finish(null)
  let child
  try {
    if (!existsSync(write.file)) place(write)
    child = startLogger(write)
  } catch (e) {
    return finish(new Error(`post-tool-log.sh could not start: ${e.message}`))
  }
  entry.child = child
  entry.timer = setTimeout(() => {
    entry.timedOut = true
    try { process.kill(-child.pid, "SIGKILL") } catch (e) {
      finish(new Error(`post-tool-log.sh did not finish within ${LOGGER_TIMEOUT_MS} ms`))
    }
  }, LOGGER_TIMEOUT_MS)
  child.once("error", (e) => finish(new Error(`post-tool-log.sh could not start: ${e.message}`)))
  child.once("exit", (code, signal) => finish(entry.timedOut
    ? new Error(`post-tool-log.sh did not finish within ${LOGGER_TIMEOUT_MS} ms`)
    : code === 0 || (code === UNSPOOLED && !write.replaced && !existsSync(write.file)) ? null
      : new Error(`post-tool-log.sh exited ${signal ? "on " + signal : code}`), code))
}

// A lane whose logger ended (or never started) is ready again while it holds rows.
function settle(lane) {
  if (lanes.get(lane)?.length) ready.push(lane)
  else lanes.delete(lane)
}

const text = (value) => typeof value === "string" && value !== ""
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value)

// Native tools the shared logger records, under the names every client logs them by.
// READ_ONLY built-ins are skipped at once; any other tool is logged only when the
// catalog names it an MCP tool.
const TOOL_NAMES = { shell: "Bash", write: "Write", edit: "Edit", patch: "apply_patch", subagent: "Agent" }
const READ_ONLY = new Set(["read", "webfetch", "websearch", "skill"])
const logged = (name) => Object.values(TOOL_NAMES).includes(name) || String(name).startsWith("mcp__")

// The native tool catalog, read through the plugin context, names MCP tools.
let host = null
let catalog = null
let prefetched = false
// Rows whose own catalog read has not answered, each spooled under the latest catalog's name.
const resolving = new Set()
async function readCatalog() {
  let timer
  try {
    const [servers, tools] = await Promise.race([
      Promise.all([host.mcp.list(), host.tool.list()]),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("Native tool catalog timeout")), 1000) }),
    ])
    if (!Array.isArray(servers?.data) || !Array.isArray(tools)) throw new Error("Native tool catalog unavailable")
    catalog = { servers: servers.data, tools }
    for (const write of resolving) {
      const value = write.guess()
      if (!value) continue
      write.payload = value
      write.body = JSON.stringify(value)
      try { respool(write) } catch (e) { /* the final payload is spooled once known */ }
    }
    return catalog
  } finally { clearTimeout(timer) }
}
// An MCP tool is registered under its server's normalized name as namespace.
const classify = (tool, { servers, tools }) => {
  const namespace = tools.find((entry) => entry?.id === tool)?.options?.namespace
  return namespace && servers.some((server) => server?.status?.status === "connected"
    && String(server.name).replace(/[^a-zA-Z0-9_-]/g, "_") === namespace) ? "mcp__" + tool : tool
}
// An MCP row keeps all original native data available to the logger's bounded projection.
const withToolName = (payload, name) => ({ ...payload, tool_name: name, ...(name.startsWith("mcp__")
  ? { tool_response: { ...payload.tool_response, output: JSON.stringify(payload.tool_response) } } : {}) })
const toolInput = (tool, input) => ["write", "edit"].includes(tool) ? { ...input, file_path: input.file_path ?? input.path }
  : tool === "subagent" ? { ...input, subagent_type: input.agent }
    : tool === "patch" ? { ...input, command: input.patchText } : input
const resultText = (result) => typeof result.output === "string" ? result.output
  : typeof result.output?.output === "string" ? result.output.output
    : (Array.isArray(result.content) ? result.content : []).filter((part) => part?.type === "text")
      .map((part) => String(part.text)).join("\n")
function toolResponse(event) {
  if (event.status === "error") {
    const error = isObject(event.error) ? { ...event.error, message: event.error.message } : event.error
    return { error, stderr: String(event.error?.message || event.error || "Native tool failed"), exit_code: 1 }
  }
  const result = isObject(event.result) ? event.result : {}
  const structured = isObject(result.output) ? result.output : {}
  const response = { ...result, ...structured, ...(isObject(result.metadata) ? result.metadata : {}), output: resultText(result) }
  const exit = structured.exitCode ?? result.metadata?.exit
  if (event.tool === "shell" && exit !== undefined && exit !== null) response.exit_code = exit
  return response
}

// PostToolUse-equivalent. Best-effort; never fails the call on a logging failure.
async function logCall(event) {
  const tool = event.tool
  if (typeof tool !== "string" || READ_ONLY.has(tool)) return
  const known = TOOL_NAMES[tool]
  const occurredAt = new Date().toISOString()
  const logHook = resolveHook("post-tool-log.sh")
  if (!logHook) return
  // The first call reads the catalog, so a later MCP row has one to fall back on.
  if (!prefetched && known) readCatalog().catch(() => {})
  prefetched = true
  // A call id is unique within its message, so the message names the call too.
  const call = text(event.messageID) && text(event.id) ? `${event.messageID}/${event.id}` : event.id
  const named = text(event.sessionID) && text(call)
  const payload = {
    hook_event_name: "PostToolUse",
    ...(named ? { client_name: "opencode", session_id: event.sessionID, tool_use_id: call } : {}),
    tool_name: known || tool,
    native_tool_name: tool,
    tool_input: toolInput(tool, isObject(event.input) ? event.input : {}),
    tool_response: toolResponse(event),
    agent_type: text(event.agent) ? event.agent : "operator",
    cwd: engagementDir(),
    occurred_at: occurredAt,
  }
  const guess = () => { const name = catalog && classify(tool, catalog); return name && name.startsWith("mcp__") && withToolName(payload, name) }
  const first = (!known && guess()) || payload
  const write = { hook: logHook, named, sequence: sequence += 1, payload: first, body: JSON.stringify(first), guess }
  // An unknown tool is logged only once the catalog names it an MCP tool; the row keeps its
  // place in its session's queue meanwhile, so the tool result is not held for it.
  if (!known) {
    resolving.add(write)
    write.ready = readCatalog().then((read) => classify(tool, read), (e) => {
      console.error(`[vigil] OpenCode MCP identity could not be verified: ${e.message}`)
      return null
    }).then((name) => {
      resolving.delete(write)
      if (!name || !name.startsWith("mcp__")) return void (write.skip = true)
      write.payload = withToolName(payload, name)
      write.body = JSON.stringify(write.payload)
      try { respool(write) } catch (e) { /* placed again when it runs */ }
    })
  }
  try { place(write) } catch (e) {
    resolving.delete(write)
    return keepUnrecorded(write, new Error(`its row could not be queued: ${e.message}`))
  }
  const lane = text(event.sessionID) ? event.sessionID : ""
  if (!lanes.has(lane)) lanes.set(lane, [])
  lanes.get(lane).push(write)
  queued += 1
  if (lanes.get(lane).length === 1 && !running.has(lane)) ready.push(lane)
  pump()
  while (queued >= BACKLOG) await new Promise((resolve) => room.push(resolve))
}

// Shared hook scripts that add context run off the event loop, bounded.
const HOOK_TIMEOUT_MS = 5000
// Recovery runs for one native summary: the first try and one retry, then the recovery note stays.
const RECOVERY_ATTEMPTS = 2
const shellWord = (value) => /^[A-Za-z0-9_./:=@%+,-]+$/.test(String(value)) ? String(value)
  : `'${String(value).replace(/'/g, `'\\''`)}'`
function contextHook(path, payload) {
  return new Promise((resolve, reject) => {
    const child = execFile("bash", [path], { env: process.env, encoding: "utf8", timeout: HOOK_TIMEOUT_MS, maxBuffer: 1024 * 1024 },
      (error, stdout) => error ? reject(error) : resolve(stdout))
    child.stdin.on("error", () => {})
    child.stdin.end(JSON.stringify({ ...payload, cwd: engagementDir() }))
  })
}
const hookFailure = (error) => error.killed ? `did not finish within ${HOOK_TIMEOUT_MS} ms`
  : Number.isInteger(error.code) ? `exited ${error.code}` : error.signal ? `ended on ${error.signal}` : error.message

// The operator entrypoints the renderer ships as OpenCode primaries: `operator` and its
// opposite-tier sibling (render-operator-prompts.sh opencode_variant_name_suffix). Every other
// agent is a specialist.
const operatorAgent = (name) => /^operator(?:-pro|-flash)?$/.test(String(name ?? ""))

// The native agent a summary belongs to when it is not the operator's root session
// ("" for the operator), so pre-compact.sh steers a specialist's summary as its own.
async function specialistAgent(event) {
  if (!operatorAgent(event.agent)) return text(event.agent) ? event.agent : "specialist"
  try {
    const info = await host.session.get({ sessionID: event.sessionID })
    return info?.id === event.sessionID && info.parentID ? "subagent" : ""
  } catch (error) {
    console.error(`[vigil] compaction of ${event.sessionID} could not read its session; steering it as the operator's: ${error.message}`)
    return ""
  }
}

// Extends a native summary request with the preservation contract. Empty output means
// no live engagement; an unresolvable hook is already reported by resolveHook.
async function compacting(event) {
  const path = resolveHook("pre-compact.sh")
  if (!path) return
  try {
    const agentType = await specialistAgent(event)
    const contract = await contextHook(path, { hook_event_name: "PreCompact", trigger: "native",
      ...(agentType ? { agent_type: agentType } : {}) })
    if (contract.trim()) event.system.push({ type: "text", text: contract })
  } catch (error) {
    console.error(`[vigil] pre-compact.sh failed: ${String(error.stderr || error.message).trim()}`)
    event.system.push({ type: "text", text: `Vigil preservation unavailable: pre-compact.sh ${hookFailure(error)}. `
      + "Restore canonical backend state before continuing." })
  }
}

// Per operator session: the latest visible summary, its recovery text once a run
// printed it ("" when the run printed nothing: no live engagement), and failed runs.
const recoveries = new Map()
const standing = (summary) => `Standing recovery contract for native summary ${summary}: apply the following once if hydration for this exact summary is not already completed in the current native tool history. Do not restart hydration already completed in this continuation.\n`
function recoveryNote(summary, reason) {
  const helper = shellWord(process.env.VIGIL_CLI || "vigil")
  const rule = process.env.VIGIL_AGENT_ROOT ? JSON.stringify(process.env.VIGIL_AGENT_ROOT.replace(/\/+$/, "") + "/rules/resume.md")
    : "`agent/rules/resume.md`"
  return `Vigil recovery context for native summary ${summary} is unavailable: post-compact-resume.sh ${reason}. `
    + `Recover once before dependent work: run \`${helper} engagement mode\` and load only the prompt it names, then follow ${rule}.`
}
async function runRecovery(entry, path) {
  try {
    entry.text = await contextHook(path, { hook_event_name: "SessionStart", source: "compact" })
  } catch (error) {
    entry.attempts += 1
    entry.reason = hookFailure(error)
    console.error(`[vigil] post-compact-resume.sh for native summary ${entry.summary} failed: ${String(error.stderr || error.message).trim()}`)
  }
}
// Operator recovery after a native summary. A specialist or child session gets none.
async function restoring(event) {
  if (!operatorAgent(event.agent)) return
  const info = await host.session.get({ sessionID: event.sessionID })
  if (info?.id !== event.sessionID || info.parentID) return
  let messages = await host.session.context({ sessionID: event.sessionID })
  if (!Array.isArray(messages)) return
  // A staged revert hides its boundary and everything after it.
  const boundary = info.revert?.messageID
  if (boundary) {
    const index = messages.findIndex((message) => message?.id === boundary)
    messages = index < 0 ? [] : messages.slice(0, index)
  }
  const summary = messages.filter((message) => message?.type === "compaction" && message.status === "completed").at(-1)?.id
  if (!summary) return
  let entry = recoveries.get(event.sessionID)
  if (entry?.summary !== summary) recoveries.set(event.sessionID, entry = { summary, attempts: 0 })
  if (typeof entry.text !== "string" && entry.attempts < RECOVERY_ATTEMPTS) {
    const path = resolveHook("post-compact-resume.sh")
    if (!path) return
    await (entry.running ||= runRecovery(entry, path).finally(() => { entry.running = null }))
  }
  if (typeof entry.text === "string") {
    if (entry.text.trim()) event.system.push({ type: "text", text: standing(summary) + entry.text })
  } else event.system.push({ type: "text", text: recoveryNote(summary, entry.reason) })
}

export default {
  id: "vigil-standard-hooks",
  // OpenCode runs execute.after for child sessions too, so the event names the agent.
  // Every callback contains its own failure: a rejected hook fails the native operation.
  setup: async (ctx) => {
    host = ctx
    await ctx.tool.hook("execute.after", async (event) => {
      try {
        if (event) await logCall(event)
      } catch (e) {
        console.error(`[vigil] OpenCode activity was not logged: ${e.message}`)
      }
    })
    // An OpenCode 2 plugin context always has session hooks; a bare host that has none still logs.
    if (typeof ctx.session?.hook !== "function") return
    await ctx.session.hook("compaction", async (event) => {
      try { await compacting(event) } catch (e) { console.error(`[vigil] session.compaction hook failed: ${e.message}`) }
    })
    await ctx.session.hook("context", async (event) => {
      try { await restoring(event) } catch (e) { console.error(`[vigil] session.context hook failed: ${e.message}`) }
    })
  },
}
