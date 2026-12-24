# Installation

Install detail behind the README [Quick start](../README.md#quick-start).

## Install

Install the versioned wheel from the
[GitHub release](https://github.com/VigilOSS/Vigil/releases/tag/v2.18.0), then initialize your
workspace:

```bash
uv tool install --from https://github.com/VigilOSS/Vigil/releases/download/v2.18.0/vigil-2.18.0-py3-none-any.whl vigil
vigil install
```

The release includes the CLI, backend, prompts, schemas, Docker definitions, documentation,
legal files, and prebuilt frontend and report. It needs neither Git nor Node. The selected engagement starts the managed backend as needed, with its UI at
`http://127.0.0.1:18000`. Source intake, indexing, and source investigation run on the host without Docker.
Compiling or running target code, runtime reproduction, and fuzzing need Docker. The first
audited command that needs Kali asks Vigil to prepare its image and start the container;
start Docker first. If the release includes a matching image pin, Vigil pulls it; otherwise it builds locally.
The initial pull or build can take time and prints progress. Capture is optional: use
`vigil mitmproxy start`, or `vigil up` to start the full stack explicitly.

Backend startup allows up to 600 seconds for health and readiness together. Upgrades can
back up and migrate a large engagement database before the HTTP server starts. The CLI
reports its remaining wait every 15 seconds; inspect `vigil logs orchestrator` for errors.
The managed backend rotates its combined stdout and stderr at 16 MiB and retains three
rotated files. Use `vigil logs orchestrator --follow` to follow the current file across
rotation. An exited backend fails immediately. For a larger database or slower disk, set a finite,
positive deadline in seconds before starting:

```bash
VIGIL_ORCHESTRATOR_START_TIMEOUT_SECONDS=1200 vigil orchestrator start
```

An HTTP request still active after 30 seconds captures all backend thread stacks in
the orchestrator log, once for that request. This diagnostic runs independently of the
request workers and event loop; it does not cancel or restart work. Set
`VIGIL_SLOW_REQUEST_SECONDS` before startup to adjust the threshold, or `0` to disable it.

Engagement-wide reads (code and web readiness, coverage, the depth ledger and the resume brief)
run at most three at a time so writes always have a request worker; identical reads that arrive
while one is running share the next computation. Set `VIGIL_BACKEND_AGGREGATE_READS` before
startup to change the limit; it is capped one below the backend's worker pool.

`VIGIL_ORCHESTRATOR_START_TIMEOUT_SECONDS` also applies when engagement startup recovers the managed backend.

- **From the repository:** `uv tool install git+https://github.com/VigilOSS/Vigil vigil` builds
  the frontend and report locally, so it needs Git, Node.js, and npm on `PATH`.
- **For development:** run `uv tool install --editable .` in a source checkout; the checkout
  supplies the application assets. `vigil install` renders the checkout's generated client prompt
  files; run it again after updating the checkout.

Start your first engagement with the three commands in the README:
`vigil install`, `vigil engagement create`, and `vigil engagement start`.
Sign in to your selected native client first; API keys are only needed for a provider path
that uses them. `vigil doctor` checks workspace health, reports missing tools, and
flags local engagement records whose folders are missing.
To preview optional host recon installation, run `vigil doctor --dry-run`; to install the
missing tools, run `vigil doctor --install-host-tools`. `--json` emits a machine-readable
report, and combining `--dry-run` with `--install-host-tools` never runs installers.

## Runtime delivery

Matched release artifacts can carry an exact multi-platform runtime image reference. Startup
checks the release's build-input digest, pulls the image by SHA256, validates its label, then
updates the local image tag. It does not restart an already running container. The image index
covers Linux AMD64 and ARM64. Source checkouts and changed runtime inputs build locally;
`vigil runtime build` is the explicit local-build path.

The runtime-release workflow builds both platforms, publishes the image, embeds its immutable
pin into the matched application wheel/sdist, and attaches those files to a draft GitHub release.
The checked-out source has no fabricated release digest; availability starts when that workflow
has successfully built and published a matched release. A failed pull reports recovery instead
of silently replacing the release image with a different build.

## Upgrade

`vigil update` upgrades in one step. It downloads the latest release wheel, checks it against the
SHA256 digest GitHub publishes for it, installs it with `uv tool install --force`, and runs the new
CLI. That CLI reconciles the workspace as `vigil install` does, then restarts each running service
that is stale: the backend, the Kali runtime (in-flight `vigil assess kali` jobs stop), and the
mitmproxy container. Stopped services pick up the release when they next start. The closing summary
lists anything left to do, such as open client sessions.

- `--release <version>` installs that release instead of the latest, including an older one.
- `--no-restart` installs and reconciles, then lists stale services instead of restarting them.
- `vigil --root <path> update` reconciles that workspace.

A CLI installed with `--editable` from a checkout is never replaced: update the checkout with your
VCS, then `vigil update` reconciles the workspace and restarts stale services from it.

To upgrade by hand:

1. Install the next release wheel: `uv tool install --force --from <wheel-url> vigil`.
2. Run `vigil install` to reconcile workspace metadata. Generated client files are preserved;
   explicit maintenance flags repair them.
3. Restart what `vigil status` or `vigil doctor` reports as stale.

Running services and client sessions keep their loaded release until restarted. You can
finish work in an open client while updating Vigil, and start concurrent sessions in the
same engagement. Startup warns about live official client processes. Shared-config clients
reuse the engagement's retained release without refreshing its client files while those
clients remain running. To adopt updated prompts and helpers, save handoffs, exit those
clients, then start again. OpenCode and ZCode assessment projects have separate release-bound
contexts; opening a GUI project is not proof of a live conversation.
Pausing a client during a backend restart avoids requests during downtime, but does not
replace its inherited helper paths or instructions already in the conversation.
`vigil up` starts the full stack and can reuse an already-running backend.
`vigil orchestrator restart` reloads only the backend with the selected application release.
Recovery advice includes `--root <path>` only when needed to select the affected private
workspace instead of your implicit default; it is not the application source directory.
Freshness compares content digests, never timestamps; see
[`install-integrity.md`](install-integrity.md).

The frontend and report ship prebuilt. `vigil orchestrator build` reports their installed state;
to replace them, upgrade or reinstall the release.

## Workspace

Each release is materialized once in a persistent cache keyed by version and content digest;
changing directory does not switch releases.
Your private workspace holds only operator data and defaults to `~/vigil`; choose another with
`vigil --root <path>` or `vigil install <path>`. `vigil up` initializes it, and `vigil install`
initializes or adopts one explicitly. The first workspace you install becomes the default that
commands without `--root` select. Installing another one leaves that default in place and says so;
add `--make-default` to `vigil install <path>` to make the new workspace the default instead:

```text
workspace.json       # registered private paths and application provenance
.env                 # operator configuration
engagements/         # engagement files and evidence
state/               # orchestrator database and backups
tenant-references/   # private tenant references
logs/                # service logs
cache/               # dependency environments and disposable build inputs
```

Existing workspaces are adopted in place: `workspace.json` registers their engagement, database,
and tenant-reference locations, and evidence, `.env`, and custom client files stay where they
are.

### Backend port and side-by-side workspaces

Each workspace's backend binds the loopback port its resolved `ORCHESTRATOR_BASE_URL` names,
and 18000 otherwise. The URL resolves from the environment, then the engagement's
`.orchestrator.env`, then `vigil config get orchestrator_base_url`, then the workspace's own
`.orchestrator.env` or `.env`. The `orchestrator_base_url` setting belongs to the default
workspace: any other workspace's own file ranks above it. An engagement's `.orchestrator.env`
names a URL only when the engagement was created under a non-default one; an empty file is
normal and falls through to the next source. To run a second workspace beside the first, give
it its own port:

```bash
echo 'ORCHESTRATOR_BASE_URL=http://127.0.0.1:18030' >> ~/vigil-next/.orchestrator.env
vigil --root ~/vigil-next orchestrator start
```

`vigil orchestrator start --port <n>` and `vigil orchestrator restart --port <n>` bind a port
for that run and warn when the workspace's clients resolve a different URL, naming the setting
to change. `restart` without `--port` reuses the port the running backend started on, and checks
that a new port is free before it stops anything. `status`, `stop`, and `open` follow the running
backend, else the resolved URL. `vigil up` and engagement startup start a stopped backend on its
resolved loopback port; a remote URL is never started locally.

## Browser access to the backend

The backend accepts a loopback `Host` or the authority configured in `VIGIL_PUBLIC_URL`.
Browser requests carrying an `Origin` must match the Vigil UI they are addressing.
WebSockets require that origin, and native HTTP clients can omit it. This policy applies
to incoming backend requests. Keep the backend on loopback for a local install.

For a reverse proxy, set `VIGIL_PUBLIC_URL` to the browser-facing URL, including the scheme
and any non-default port. Preserve the browser's original `Host` (with that port) and
`Origin` when forwarding HTTP and WebSocket requests. For example, an HTTPS UI served at
`https://vigil.acme.example` uses that URL for `VIGIL_PUBLIC_URL` even when the proxy
connects to Vigil over local HTTP. Configure access control at the proxy if other machines
can reach it.

## Protected proof approval

Enable this mode when every live web proof item should require a confirmation from your
registered passkey or security key.

1. From a trusted operator terminal, run `vigil orchestrator enroll-approval` and open the
   localhost setup link it prints. Register the authenticator you intend to use.
2. Put the three printed `VIGIL_PROOF_WEBAUTHN_*` settings in the backend service environment.
   Set `VIGIL_PUBLIC_URL=http://localhost:18000`, using your backend's port.
3. Restart the backend with that environment and open the configured URL in the operator's
   browser. To approve an item, review its plan and use **Proof work → Approve this live proof**.

The enrollment helper registers the `localhost` relying party. For an HTTPS deployment, pin an
independently enrolled WebAuthn credential for that deployment's exact hostname. Store the credential
ID and COSE public key as unpadded base64url. The public URL must match the browser's origin.

Protect the service and its configuration and database from agent writes. A separate service
account and file permissions are needed if the agent has local filesystem access. For key
rotation, repeat enrollment and replace the service's credential configuration. The new pin
requires fresh confirmations for web proof work. [Approval design](adr/0048-webauthn-confirms-exact-live-proof-approvals.md)

## Host recon tools on Docker Desktop

Most target-facing tools run inside the shared `vigil` container. On macOS and Windows Docker
Desktop, DNS-heavy and bulk-liveness recon runs on the host instead: Docker Desktop routes
container traffic through a userspace proxy (`com.docker.backend`) that tracks state per
destination IP, and a DNS brute or bulk `httpx` pass over thousands of hosts fills that table
and wedges the VM.

| Stage / tool | Runs | Why |
|---|---|---|
| `subfinder`, `dnsx`, `puredns` (+`massdns`), `shuffledns`, `alterx`, bulk `httpx` liveness | Host on Docker Desktop | DNS-heavy or bulk traffic would wedge the proxy in-container |
| `katana` crawl, `nuclei`, `ffuf`, exploit and authenticated HTTP | Container (always) | Authenticated and exploit traffic stays in the sandbox |

On native Linux or a remote Docker host everything runs in-container and the host tools are
optional. On Docker Desktop, `vigil assess recon` and `--runtime host` require them: a missing
binary fails the preflight instead of silently degrading. `vigil doctor --install-host-tools`
installs them, `vigil doctor` reports what is missing in its `host-recon-tools` row, and
`$(go env GOPATH)/bin` must be on your `PATH`.

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0
go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.3
go install github.com/projectdiscovery/httpx/cmd/httpx@v1.9.0
go install github.com/d3mondev/puredns/v2@v2.1.1
brew install massdns      # macOS; Linux: build from github.com/blechschmidt/massdns

# Optional: wider brute and permutations
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.1.0
go install github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0
```

## ripgrep for code engagements

Install ripgrep (`rg`) before a code engagement. It is the code track's main search tool after
the ctags index. The runtime image has its own copy, but host-side source investigation
needs a host copy. Claude and opencode bundle their own search, but Codex and goose specialists have only a shell: without
`rg`, their searches exit 127 and read as "no results". `vigil doctor` reports it and
`vigil engagement start` warns; neither blocks.

Runtime sizing, kernel limits, and orchestrator backups: [`operations.md`](operations.md).

## Moving a workspace

Fresh workspace metadata stores default private paths relative to its root. Explicit external
storage remains absolute. Stop clients and owned services before moving a workspace, then run
installation/preflight from the intended root to refresh managed pointers and restart services.
Historical evidence paths and original source origins remain recorded as they ran.

Recognized moved layouts can migrate coherently. If the earlier workspace still exists, or
metadata mixes roots such that defaults cannot be distinguished from explicit overrides, Vigil
refuses ambiguous adoption and names the required path decision. A copied process receipt does
not authorize stopping the original workspace's process. A copy of a running workspace is not
an independent live installation.

Source manifests retain the original source binding. Moving a workspace does not rewrite
historical evidence or source manifests. If validation reports an invalid sealed source
binding after a move, restore access to the original source and explicitly confirm a source
refresh before continuing source work.
