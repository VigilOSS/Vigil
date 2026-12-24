# ADR 0010 — Fail-closed attribution for required-header engagements

- Status: Accepted — implemented in `agent/scripts/assess/lib/kali_output.py`
  (`_apply_required_headers` and its tool sets), `agent/scripts/assess/lib/kali.py`
  (`prepare_execution_command`, `_require_attribution`) and the shared proxy's `request`
  hook (`agent/scripts/proxy_addon.py`)
- Date: 2026-06-30

## Context

Some programs (notably federal and managed bug-bounty programs) mandate a request
attribution header on every probe, such as `X-Bug-Bounty: <handle>`, so the defender can
tell authorized research traffic from an attack. On those programs a request to a target
without the marker is a ban risk: an unattributed scan can get the researcher, or the
platform's egress, blocked and removed from the program.

Tools spell headers differently, wrap requests in shells and scripts, or build their
targets at run time. A best-effort injector that warns when it cannot add the marker lets
exactly those requests leave unattributed.

## Decision

An engagement whose `scope.json` declares `required_headers` sends every target request
with those headers, or the run is refused before it starts. Every audited execution
(`vigil assess kali exec`, `kali job start` and `host-exec`, which share
`prepare_execution_command`) records which case applied as `required_header_status`
(vocabulary: `REQUIRED_HEADER_STATUSES` in `kali_output.py`), on the result and on the
audit row.

### Vigil adds the headers where it can

- **`-H` tools** (`_REQUIRED_HEADER_INJECTABLE`: curl, httpx, nuclei, ffuf, sqlmap,
  katana, dalfox) get one `-H "Name: Value"` per missing header.
- **Tools with their own flag** (`_REQUIRED_HEADER_FLAG_SPECS`): whatweb `--header` and
  nikto `-Add-header`, one header per flag; arjun `--headers`, a single store-once flag,
  so the headers are newline-joined into one value and merged into an operator-supplied
  block rather than appended as a second flag that would clobber it. These flags were
  verified in the container (nikto's `-H` is `-Help`).
- **wafw00f**, whose `-H` reads a file path, gets a generated headers file that also
  carries wafw00f's default header set.
- **`sh -c` / `bash -c` bodies**: the headers are injected into the recognized curl and
  wget sub-commands inside the script text, never appended to the shell argv. A shell
  script file that reaches a declared target, or builds its targets at run time, runs as
  an attributed copy.
- **The `kali browser` driver** applies the headers itself (`self_attributed`).
- A header the command already sends, in any spelling, is not duplicated
  (`already_present`).

The recon host-dispatch wrappers (`web_discovery`, `dns_discovery`) apply the same
injector to the fixed tools they run.

### Tools that send no HTTP to the target are left alone

Passive, archive, DNS and L3/L4 tools (`_REQUIRED_HEADER_SKIP`: gau, waybackurls,
subfinder, amass, dnsx, nmap, naabu, masscan, puredns, tlsx) record `skipped` and never
receive the handle, which must not leak to public archives or resolvers. A run whose
every executable is declared to make no target traffic records `not_applicable_offline`.

### Program text is read, and what cannot be shown attributed is refused

When Vigil cannot fill the headers itself, it reads the program the run executes (a
script file, or an inline `-c`/`-e` program):

- text that names every required header, or the exported `$VIGIL_REQUIRED_HEADERS` /
  `$VIGIL_REQUIRED_HEADER_<NAME>` variables, proceeds as `referenced_in_script`, a text
  check rather than proof that each request carries them;
- a literal request to a host the scope declares, without the headers, is refused;
- text whose every literal request names a host outside the declared hosts, with no
  run-time target, proceeds as `not_applicable_no_in_scope_url` and is not rewritten, so
  the handle never reaches a third party.

Every remaining shape is refused with a message that names the fix: an unknown tool with
no header option and no program text to read, a program that builds its targets at run
time without referencing the headers, or a script that is not readable beneath the
engagement. A run that genuinely sends no target request says so with
`--no-target-requests '<why>'`; the statement is recorded on the audit row as
`no_target_requests_reason`, and it is refused when the argv itself names a request URL
or a target-facing tool.

Declared hosts decide only whether a literal request in program text owes the headers.
They are a narrow lexical predicate for this attribution rule, not an outbound firewall:
`scope.json` does not admit or refuse destinations (ADR 0019).

### Proxied traffic

The shared proxy is the path browser and manually proxied traffic takes. Its `request`
hook adds a matched engagement's required headers to requests for hosts that engagement
claims, never overwrites a header the client set, and leaves other hosts untouched.

## Consequences

- On a required-headers program, an unattributed request to a declared target cannot
  leave through `vigil assess kali`. The common case, an injectable tool, is attributed
  transparently and never sees a refusal.
- A refused run starts no process. It is recorded as a failed command run whose `notes`
  JSON carries the refusal as `policy_refusal`, which says how to send the request
  attributed or how to declare that it sends none.
- Passive recon keeps working and never carries the handle.
- `referenced_in_script` and `--no-target-requests` are recorded statements the operator
  can read on the audit row, not proofs.

## Alternatives considered

- **Best-effort injection with a warning.** Rejected: on a ban-risk program the warning
  arrives after the unattributed request has left.
- **A prompt instruction to add the header.** Rejected as the only control: a prompt is
  advisory, and the enforcement has to bite where the command is executed. The two are
  complementary.
- **Refuse every unattributed command, including local and passive tools.** Rejected:
  passive recon must not carry the handle, and local tooling sends no target request.
- **Append `-H` to every HTTP tool.** Rejected: whatweb, nikto, arjun and wafw00f would
  receive a malformed command; each tool keeps its real flag.
