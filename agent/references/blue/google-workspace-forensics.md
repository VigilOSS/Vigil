---
description: Google Workspace IR on demand — operator GAM/DWD/ADC setup (tenant-wide configuration the investigator never performs) and browser/endpoint forensics for Windows and macOS when artifacts from the user's device are in hand
skill: google-workspaces
---

# Google Workspace IR: operator setup and endpoint forensics

The `google-workspaces` skill covers the tenant-API investigation an L2 dispatch runs through
`vigil assess host-exec`. This reference holds the two bodies of material that skill points to on
demand:

- **Operator setup.** Creating the GAM project, authorizing Domain-Wide Delegation scopes, trusting
  the GAM OAuth client, enabling APIs on the GCP project and choosing `admin_email` change what any
  holder of those credentials can do in the customer's tenant. They are tenant-wide configuration
  writes, so the operator (or the customer's admin) performs them before the engagement or after a
  `blocked` handoff names the missing piece. A dispatched specialist does not run them, and does not
  widen a scope mid-incident to get past an error.
- **Endpoint forensics.** Load this part when artifacts from the user's device are in hand: a triage
  collection, browser profile copy, memory image or EDR live-response output that the customer's
  responders collected and that is registered in the engagement's artifact index. Vigil reaches the
  tenant's APIs, not the victim's endpoint: the live-response and acquisition commands below run on
  that endpoint by the customer's responders (requested through the operator), and the investigator
  analyzes the registered output. Cite artifacts by id, as for any other evidence.

Entra ID, Microsoft 365 and UAL telemetry belong to `agent/skills/m365-signin-investigation/SKILL.md`.

## Operator setup

### Path A — Adopting an existing GAM project

Applies when a GAM GCP project and its service account already exist (`gcloud projects list | grep -i gam` returns a hit). Running `gam create project` again conflicts on the service-account name; the path below adopts the existing infrastructure instead.

Prerequisites: GAM 7 installed, a GCP project with a service account, Super Admin credentials.

```bash
# 1. Domain + admin email (the user the SA will impersonate)
gam config domain <your-domain>.tld save
gam config admin_email <superadmin@your-domain.tld> save

# 2. OAuth client_secrets.json (from GCP Console → APIs & Services → Credentials → OAuth 2.0 Client IDs)
cp ~/Downloads/client_secret_*.json ~/.gam/client_secrets.json

# 3. User-OAuth token — opens browser; sign in as the Super Admin above
gam oauth create

# 4. Service account key JSON (from GCP Console → IAM & Admin → Service Accounts → Keys → Add Key → JSON)
cp ~/Downloads/<project>-<keyid>.json ~/.gam/oauth2service.json

# 5. Service account numeric client ID (needed for DWD)
gam info currentprojectid   # prints GCP project ID
gam info instance           # prints customer ID, primary domain — SA client_id is in oauth2service.json
# SA numeric client_id is the client_id field in ~/.gam/oauth2service.json

# 6. Authorize DWD — https://admin.google.com/ac/owl/domainwidedelegation
#    Add new → paste the numeric client ID from step 5 → paste scopes comma-separated, no spaces:
#      https://www.googleapis.com/auth/admin.reports.audit.readonly,https://www.googleapis.com/auth/admin.reports.usage.readonly,https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/admin.directory.user.security,https://www.googleapis.com/auth/admin.directory.group.readonly,https://www.googleapis.com/auth/apps.alerts,https://www.googleapis.com/auth/gmail.settings.basic,https://www.googleapis.com/auth/gmail.settings.sharing,https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/cloud-platform

# 7. Trust the GAM OAuth client (once per tenant) — https://admin.google.com/ac/owl/list?tab=configuredApps
#    Configure new app → paste GAM's OAuth client ID → Trusted

# 8. Enable Gmail API + Alert Center API on the GCP project (silent no-op if already enabled)
gcloud services enable gmail.googleapis.com alertcenter.googleapis.com admin.googleapis.com \
  --project=<existing-project-id>

# 9. Verify every scope authorizes end-to-end
gam user <superadmin@your-domain.tld> check serviceaccount

# 10. Smoke test
gam print alerts
```

Propagation for Admin Console changes takes 1–2 minutes.

### Path B — Fresh GAM install (no GAM project in GCP yet)

```bash
# 1. Install GAM 7
bash <(curl -s -S -L https://git.io/install-gam) -l

# 2. gam create project walks through: new GCP project, service account, client secret, user OAuth
gam create project

# 3. Set admin_email
gam config admin_email <superadmin@your-domain.tld> save

# 4. create project prints the GAM OAuth client ID and SA numeric client ID.
#    Authorize both in Admin Console: trust the OAuth client, add DWD entry for the SA.

# 5. Verify
gam user <superadmin@your-domain.tld> check serviceaccount
gam print alerts
```

### Path C — gcloud ADC for Admin Reports only (no GAM)

Sufficient when the engagement only needs the audit feeds. Cannot pull Alert Center or message content.

```bash
SCOPES="openid,email,profile,\
https://www.googleapis.com/auth/admin.reports.audit.readonly,\
https://www.googleapis.com/auth/admin.reports.usage.readonly,\
https://www.googleapis.com/auth/admin.directory.user.readonly,\
https://www.googleapis.com/auth/admin.directory.user.security,\
https://www.googleapis.com/auth/admin.directory.user.alias.readonly,\
https://www.googleapis.com/auth/admin.directory.group.readonly,\
https://www.googleapis.com/auth/cloud-platform"

gcloud auth application-default login --scopes="$SCOPES"

TOKEN=$(gcloud auth application-default print-access-token)
curl -q -s "https://oauth2.googleapis.com/tokeninfo?access_token=$TOKEN" | python3 -m json.tool
curl -q -s -o /dev/null -w "Reports probe: HTTP %{http_code}\n" \
  -H "Authorization: Bearer $TOKEN" \
  -H "x-goog-user-project: <quota-project-id>" \
  "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login?maxResults=1"
```

ADC user credentials need a quota project when calling `admin.googleapis.com` directly: a GCP
project with the Admin SDK API enabled that the caller may bill against. Record it in the tenant
reference (investigators send it as `x-goog-user-project` on every raw REST request), or set it
once with `gcloud auth application-default set-quota-project <quota-project-id>`. Without it the
call returns 403 with a message that the API requires a quota project.

`apps.alerts` does not belong in this list — the gcloud ADC client is not on Google's allowlist for that scope, and including it causes the interactive login to fail with `Error 400: invalid_scope`.

### Fixes for setup errors

The skill's read-path troubleshooting tells the investigator which error means which missing piece;
these are the operator's fixes.

- `oauth2.txt Not Found` → `gam oauth create` has not completed; the flow exits early if the trust
  step in Admin Console wasn't confirmed.
- `oauth2service.json Not Found` → place the service-account key JSON at `~/.gam/oauth2service.json`.
- `Alerts Service/App not enabled` → `admin_email` impersonates a user without Alert Center access;
  set it to a Super Admin with `gam config admin_email <superadmin> save`.
- `Gmail API Service/App not enabled` with the API disabled on the project →
  `gcloud services enable gmail.googleapis.com --project=<gam-project-id>` and wait 60 seconds.
  When the API is enabled and the DWD entry grants only `gmail.readonly`, GAM's Gmail verbs keep
  failing by design; the investigator uses the skill's direct Gmail API fallback instead of a wider
  DWD grant.
- `check serviceaccount` reports scope failures → append the missing scopes at
  `https://admin.google.com/ac/owl/domainwidedelegation` and wait for propagation. Without
  arguments it tests a fixed list that includes `gmail.modify` but not `gmail.readonly`; test
  `gmail.readonly` with `gam user <target> check serviceaccount scopes
  "https://www.googleapis.com/auth/gmail.readonly"`.
- After rotating the OAuth client secret in GCP, delete `~/.gam/oauth2.txt` and re-run
  `gam oauth create`: the old token is bound to the previous secret.
- A Super Admin OU with Gmail service suspended makes impersonation fail against those admins.
  Pick a Super Admin in an OU with Gmail on and set `gam config admin_email <that-admin> save`.

Record the result (GAM binary path, `admin_email`, service-account client id, granted scopes,
quota project) in the tenant reference so investigators read it instead of rediscovering it.

## Endpoint forensics

The Workspace audit log tells you what the attacker did with the account; the endpoint tells you how
they got the credentials. Either half alone is misleading.

### Chrome artifacts on any platform

Profile root:
- macOS: `~/Library/Application Support/Google/Chrome/`
- Windows: `%LOCALAPPDATA%\Google\Chrome\User Data\`
- Linux: `~/.config/google-chrome/`

`Local State` (JSON) lists every profile in `profile.info_cache` with `gaia_id`, `user_name`, `hosted_domain`, `is_managed`. A profile whose `user_name` and `gaia_id` are empty but whose label claims a tenant domain is either dormant or anomalous — read `Preferences`, `Cookies`, and `History` timestamps to decide.

`Default/History` (SQLite). The single highest-value endpoint artifact for AiTM investigations because the phishing landing page, the OAuth redirect chain, and the post-submit bounce all land in `urls` + `visits`:

```sql
SELECT datetime(v.visit_time/1000000 - 11644473600, 'unixepoch') AS t,
       u.url, u.title, v.transition
FROM visits v JOIN urls u ON u.id = v.url
WHERE t BETWEEN '2026-04-07 00:00' AND '2026-04-08 00:00'
ORDER BY v.visit_time;
```

`transition` field decoding (low byte): `0x00` link, `0x01` typed, `0x05` generated, `0x07` form_submit, `0x08` reload. A `form_submit` to an unexpected origin immediately before a `login.microsoftonline.com` or `accounts.google.com` visit is the AiTM fingerprint.

`Default/Cookies` (SQLite, encrypted).
- macOS: encryption key lives in the login keychain under `Chrome Safe Storage`; extraction needs the user's password.
- Windows 11 Chrome 127+: App-Bound Encryption wraps the key via an `IElevator` COM call running as SYSTEM; offline extraction from a mounted image is impossible. Decrypt live on the running host (or in a booted VM clone of the image).

`Default/Login Data` (SQLite) holds saved autofill logins — enumerate `origin_url`, `username_value`, `date_created`, `date_last_used`, `times_used`. Passwords are keychain/DPAPI-encrypted; leave them alone without the user's password. The list of sites a user had autofill for is the shortlist of credentials to rotate as a secondary blast-radius action.

`Default/Preferences` + `Default/Secure Preferences`. Extension install audit: per-extension `install_time`, `from_webstore`, `was_installed_by_default`, `active_permissions`, `granted_permissions`. An extension with `from_webstore=false` + `install_time` inside the incident window is a sideload and gets static-analyzed first. An extension with `<all_urls>` + `webRequest` + `cookies` permissions gets scrutinized regardless of install time.

### Extension static analysis

For a suspect extension under `Default/Extensions/<id>/<version>/`:

```bash
shasum -a 256 "Default/Extensions/<id>/<version>/"{manifest.json,background*,*.js,*.html}
python3 -m json.tool "Default/Extensions/<id>/<version>/manifest.json"
grep -rEo '(fetch\(|XMLHttpRequest|sendBeacon|WebSocket\(|https?://[A-Za-z0-9._~:/?#@!$&+,;=%-]+|chrome\.(cookies|webRequest|tabs|scripting|debugger|identity))' \
  "Default/Extensions/<id>/<version>/"
```

An extension that permits only a specific vendor origin in `host_permissions`, contains zero outbound network primitives, and never touches Google domains is not the attack vector however unfashionable its purpose (adware, search hijacker). Move on and look at History.

### Windows

#### 1. Live-Response Acquisition (Incident Still Active)

Volatile state dies at shutdown and degrades with every minute an attacker stays resident. Capture order follows volatility: RAM, then network and process state, then on-disk transient artifacts, then everything else. Rebooting a live-infected host destroys injected shellcode, unlinked processes, and in-memory-only C2 agents that disk forensics cannot recover.

**Memory acquisition.** Pick by environment, not preference.
- `DumpIt` (Comae/Magnet) — one-file exe, works on Secure Boot / VBS / HVCI hosts, produces `.dmp` or `.raw`. Default when the analyst is at the console with USB.
- `WinPmem` (Velociraptor fork, current build `winpmem_mini_x64_rc2`) — scriptable, right pick when pushing via EDR live-response console or PsExec. Older 3.x builds fail on Win11 22H2+ VBS kernels; the Velociraptor build works.
- `Magnet RAM Capture` — free, GUI, artifact-signed output that plays cleanly with AXIOM downstream.
- `Belkasoft Live RAM Capturer` — fallback when anti-forensics drivers block the others; uses a kernel-mode technique that usually wins against userland tampering.
- `Velociraptor` live memory via `Windows.Memory.Acquisition` artifact — right pick when a Velociraptor agent is already deployed.

On BitLocker-enabled hosts with no suspend-to-disk, grab the BitLocker recovery key from Entra (`Get-BitLockerRecoveryKey`) before any power event.

**Process, network, session snapshot (single PowerShell session so timestamps correlate):**
```powershell
Get-Process -IncludeUserName | Export-Csv proc.csv
Get-NetTCPConnection | Select LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | Export-Csv net.csv
tasklist /v /fo csv > tasklist.csv
netstat -anob > netstat.txt
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,CommandLine,ExecutablePath | Export-Csv cmdline.csv
query user ; logonsessions.exe -p -c
```

**Persistence triad.**
```powershell
Get-ScheduledTask | Get-ScheduledTaskInfo | Export-Csv tasks.csv
Get-CimInstance Win32_Service | Select Name,State,StartMode,PathName,StartName | Export-Csv svc.csv
Get-CimInstance -Namespace root\subscription -Class __EventFilter
Get-CimInstance -Namespace root\subscription -Class __EventConsumer
Get-CimInstance -Namespace root\subscription -Class __FilterToConsumerBinding
```
WMI event subscriptions are the persistence mechanism attackers most reliably forget to clean, and Autoruns misses filter-to-consumer bindings unless the specific checkbox is ticked.

**Browser state (live).** Chrome/Edge cookies are App-Bound Encrypted — offline copy yields ciphertext. Capture live via Velociraptor's `Windows.Applications.Chrome.Cookies` (IElevator COM call as SYSTEM) or a DPAPI helper attached to the browser process. Also capture `History`, `Login Data`, `Web Data`, `Sessions\*`, `Current Tabs`, `Current Session` per profile.

**KAPE live target.** When dwell time is unknown, multi-host, or repeatable chain-of-custody is required, `kape.exe --target !BasicCollection,!SANS_Triage,RegistryHives,EventLogs,WebBrowsers --tsource C: --tdest \\share\%ComputerName%` captures the artifacts below in 8–15 minutes.

#### 2. Dead-Disk / Image-Based Forensics

Full `dd` images of endpoints are overkill for most intrusions. KAPE or Velociraptor triage collections cover the top-10 artifact list in under 20 minutes over a network share. Reserve full images for destructive malware, insider-threat with civil-litigation exposure, or unallocated-space carving.

| Artifact | Path | What it answers |
|---|---|---|
| Event Logs | `C:\Windows\System32\winevt\Logs\*.evtx` | Logon, process, PowerShell, RDP, WMI, Tasks (see §3) |
| AmCache | `C:\Windows\AppCompat\Programs\Amcache.hve` | First-executed binaries + SHA1 |
| ShimCache | `SYSTEM\ControlSet00x\Control\Session Manager\AppCompatCache` | Executed/stat'd binaries, flushed on clean shutdown |
| Prefetch | `C:\Windows\Prefetch\*.pf` | Last 8 execution times, loaded DLLs, files touched |
| UserAssist | `NTUSER.DAT\...\Explorer\UserAssist` | Explorer-launched executions (ROT13-encoded) |
| ShellBags | `UsrClass.dat\Local Settings\...\Shell\BagMRU` | Folders browsed (including deleted/removable) |
| Jumplists | `%APPDATA%\Microsoft\Windows\Recent\{Automatic,Custom}Destinations` | Recently opened per-app |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | 30-day per-process network bytes, app usage |
| BAM/DAM | `SYSTEM\ControlSet00x\Services\bam\State\UserSettings\<SID>` | Last-run times per exe |
| `$Recycle.Bin` | `C:\$Recycle.Bin\<SID>\` | `$I` metadata + `$R` contents |

**Further artifacts.**
- **DeliveryOptimization** — `C:\Windows\SoftwareDistribution\DeliveryOptimization\Logs\*.etl`. Peer-to-peer LAN transfers; tool-staging signal.
- **BITS** — `%ALLUSERSPROFILE%\Microsoft\Network\Downloader\qmgr.db`. Parse with `BitsParser.py`. `bitsadmin` / `Start-BitsTransfer` remain an active LOLbin download path.
- **Windows Notification Platform** — `%LOCALAPPDATA%\Microsoft\Windows\Notifications\wpndatabase.db` (SQLite). Toast notification history routinely captures Teams/Outlook snippets and MFA push prompts.
- **PowerShell transcripts** — only present if transcription GPO is on: `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\EnableTranscripting=1`. Default output `%USERPROFILE%\Documents\PowerShell_transcript.*.txt`.
- **Scheduled Tasks XML** — `C:\Windows\System32\Tasks\` + registry mirror at `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`. Comparing the two reveals tampered entries.

**Chrome/Edge on Windows.** `%LOCALAPPDATA%\Google\Chrome\User Data\<Profile>\` and `%LOCALAPPDATA%\Microsoft\Edge\User Data\<Profile>\`. The `Local State` `os_crypt.encrypted_key` is App-Bound-Encryption-wrapped since Chrome 127, so offline cookie decryption from an image is not possible. Firefox `%APPDATA%\Mozilla\Firefox\Profiles\<rand>.default-release\` is unchanged — `key4.db` + `logins.json` still decrypt offline.

**Tooling.** Eric Zimmerman's suite (`MFTECmd`, `RECmd`, `AppCompatCacheParser`, `AmcacheParser`, `PECmd`, `SBECmd`, `JLECmd`, `SrumECmd`, `EvtxECmd`, `SQLECmd`); `plaso/log2timeline` for super-timelining; `Hindsight` for browser; Velociraptor's offline collector; Magnet AXIOM and X-Ways when courtroom-defensible parsing is required.

#### 3. Event-Log and ETW Hunting

`Get-WinEvent -FilterHashtable` wins for targeted live queries. `wevtutil epl` exports logs for offline parsing. `EvtxECmd` with community maps wins for offline bulk parsing — fields normalize into CSV/JSON.

**Security.evtx — logon chain.** 4624 `LogonType` matters more than the event itself: **3** network, **9** NewCredentials (runas `/netonly`, PTH signature), **10** RemoteInteractive (RDP), **11** CachedInteractive. Cross-reference `LogonGuid` across 4624 and 4648 (explicit credentials). 4768/4769 Kerberos `TicketEncryptionType 0x17` = RC4 (Kerberoast), `0x12` = AES256. 4740 lockout with empty `Source Workstation` = remote service-account brute force.

**PowerShell/Operational 4104** (script block logging) is the single highest-value log — captures deobfuscated script text even when the attacker used `-enc`. Enable via GPO `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging=1`. Search 4104 for `FromBase64String`, `IEX`, `DownloadString`, `Invoke-Expression`, `System.Reflection`, `VirtualAlloc`, `WmiEvent`.

**Sysmon (when deployed).** High-value IDs with the SwiftOnSecurity or Olaf Hartong config: **1** ProcessCreate, **3** NetworkConnect, **7** unsigned DLL ImageLoad, **10** LSASS handle opens with `0x1010`/`0x1410` (Mimikatz), **11** FileCreate in `\Users\Public\` / `\ProgramData\`, **22** DNSQuery, **25** ProcessTampering.

**Other high-value operational logs.** `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational 1149` (pre-logon NLA success). `TerminalServices-LocalSessionManager/Operational 21/24/25` (logon/disconnect/reconnect). `Microsoft-Windows-WMI-Activity/Operational 5861` (CommandLineEventConsumer = WMI persistence). `Microsoft-Windows-TaskScheduler/Operational 106/140/141/200/201`. `Microsoft-Windows-LSA/Operational 3033/3063` (LSA protection). `Microsoft-Windows-AAD/Operational 1006/1098/1100` (Primary Refresh Token — the AiTM-to-Entra bridge). `Microsoft-Windows-WinRM/Operational 91` (WinRM session). `Microsoft-Windows-Windows Defender/Operational 5001/5007` (realtime disabled / config changed — tamper signature).

**Retrospective ETW.** `logman query providers`, then `wpr -start GeneralProfile -filemode` or `xperf -on Base+Network+DiskIO -f trace.etl`. Convert with `tracerpt`. `SilkETW` for lightweight production capture.

#### 4. Browser / AiTM Investigation on Windows

Evilginx2 / EvilProxy / Tycoon-2FA / Storm-1575 leave evidence in four places: `History`, cookie store, `IndexedDB`/Session Storage/Service Workers, and DPAPI ecosystem.

**Profile paths:**
- Chrome `%LOCALAPPDATA%\Google\Chrome\User Data\`
- Edge `%LOCALAPPDATA%\Microsoft\Edge\User Data\`
- Brave `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\`
- Firefox `%APPDATA%\Mozilla\Firefox\Profiles\`

**`Local State` `profile.info_cache`** enumerates per-profile `gaia_id`, `hosted_domain`, signed-in email. A profile with `hosted_domain` set and `is_using_default_avatar=false` whose GAIA ID doesn't match enterprise SSO is a personal-account profile (common exfil channel).

**History AiTM query:** the SQL under "Chrome artifacts on any platform" applies unchanged on Windows.

**IndexedDB / Session Storage / Service Workers.** `IndexedDB\`, `Session Storage\`, `Local Storage\leveldb\`, `Service Worker\` per profile. For O365 AiTM, `IndexedDB\https_outlook.office.com_0.indexeddb.leveldb\` contains MSAL token cache (`msal.account.keys`, `msal.token.keys`) — tokens present without a corresponding Entra sign-in = token replay.

**Extensions audit.** `Preferences` + `Secure Preferences` (HMAC'd with profile seed, key in `Local State.protection.macs`). Compute HMAC-SHA256 over `extensions.settings.<id>` with the seed; mismatch = out-of-band modification. Enterprise force-installs: `HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist`, `HKLM\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist`. A `Secure Preferences` entry not in the forcelist and not from the Web Store (`update_url` ≠ `clients2.google.com`) = sideload.

**Outlook / Teams caches.**
- `%LOCALAPPDATA%\Microsoft\Outlook\RoamCache\` — Stream_Autocomplete_*.dat (recent recipients / BEC target lists).
- `%LOCALAPPDATA%\Microsoft\Outlook\*.ost` — offline mailbox; items the attacker read via OWA/EAS sit here even after `MailItemsAccessed` noise settles.
- New Teams (v2): `%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView\Default\IndexedDB\` — chats, attachments, tenant metadata. Classic `%APPDATA%\Microsoft\Teams\` path is retired.

#### 5. Windows tooling, references and platform changes

**Tool shortlist.** Velociraptor (open-source DFIR platform); KAPE (triage collection); EZ Tools; plaso/log2timeline (super-timeline); Hindsight (browser); chainsaw/hayabusa (Sigma-based evtx at scale); Magnet AXIOM / X-Ways (commercial); Defender for Endpoint (EDR); Microsoft-Extractor-Suite (M365/Entra); ROADtools; BloodHound CE + AzureHound; CyberChef / DidierStevens suite; Sysmon (SwiftOnSecurity/Olaf config).

**References.** The DFIR Report (`thedfirreport.com`); SANS FOR508; Mandiant M-Trends; Microsoft Digital Defense Report; CISA AA-advisories; MITRE ATT&CK v15+; Invictus-IR and Huntress blogs.

**Platform changes that break older tooling.**
- **Chrome App-Bound Encryption (Chrome 127+)** — offline cookie decryption from an image does not work.
- **Entra named locations** are IP-based only; residential-proxy VPNs defeat them.
- **JA3 → JA4** (FoxIO) — JA3 gives unstable fingerprints on TLS 1.3; detection content moves to JA4/JA4S/JA4H/JA4X.
- **New Teams (v2)** moved cache to `%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\`. Classic parsers silently return nothing.
- **PowerShell 7** logs to `PowerShellCore/Operational`, not the classic PowerShell log. Both need pulling.
- **ShimCache on Win11** — registry flush behavior changed; AmCache + Prefetch are primary execution artifacts now.

**WSL.**
- WSL1 — Linux syscalls mapped to NT; `%LOCALAPPDATA%\Packages\<distro>\LocalState\rootfs\`, directly collectable.
- WSL2 — real Linux VM, `ext4.vhdx` at `%LOCALAPPDATA%\Packages\<distro>\LocalState\ext4.vhdx`. Standard Windows triage collectors ignore it. Mount the VHDX (`Mount-VHD`, then `wsl --mount`) and run Linux triage (UAC-LR, Velociraptor Linux collector). Bash history at `/home/<user>/.bash_history` is the single most valuable artifact when WSL was used for pivoting.

### macOS (14 Sonoma / 15 Sequoia / 26 Tahoe)

#### 1. Live-Response Acquisition

**Full-disk preservation.** On Apple Silicon (M1–M4), the SSD is soldered and the Secure Enclave owns volume keys — block-level Target Disk Mode is gone. Three options:
- **Share Disk** (1TR: power → Options → Utilities → Share Disk) — Data volume read-only over Thunderbolt/USB-C SMB.
- **Apple Configurator 2** restore-image of a DFU-placed target — encrypted bundle, needs user password to decrypt later.
- **Logical triage** (Aftermath, mac_apt, custom tar) — typically the fastest and most realistic.

Intel + T2 still supports TDM but FileVault is T2-bound; acquire while unlocked or collect the FV key from MDM escrow.

**Unified Log.**
```
sudo log collect --last 7d --output /tmp/ir_$(hostname -s).logarchive
```
Captures every `os_log` call from launchd, TCC, sandboxd, ES clients, networking, trustd. Ring buffer lasts 7–30 days depending on verbosity. Does not contain file contents, network payloads, keystrokes, or anything an attacker stripped with `log erase --all` (rare — requires root and itself logs to ASL fallback).

**Volatile state.**
```
sudo ps -Aef -o pid,ppid,user,lstart,command
sudo lsof -nP +c 0
sudo lsof -i -nP
netstat -van | grep -E 'ESTAB|LISTEN'
sudo arp -an
sudo fs_usage -w -f filesys                   # firehose; pipe to file, kill quickly
```

**Targeted triage.** Jamf's **Aftermath**:
```
sudo aftermath -o /Volumes/EVIDENCE/
sudo aftermath --deep -o /Volumes/EVIDENCE/   # adds browser + mail, slower
```

**Unified-log streaming for a live attacker.**
```
log stream --style ndjson --predicate 'subsystem == "com.apple.TCC" OR eventMessage CONTAINS "tccd"'
log stream --predicate 'process == "osascript" OR process == "curl"' --style syslog
```

**ES telemetry.** Lives inside whichever vendor subscribes — Santa (`/var/db/santa/rules.db`), CrowdStrike Falcon (`falconctl stats`), Jamf Protect (local plan at `/Library/Application Support/JamfProtect/`), Red Canary Mac Monitor (`.rcmmx` trace), Bluelight (`/var/log/bluelight/` JSONL).

**Memory.** `osxpmem` broken since Catalina; no working kernel-memory capture on Apple Silicon (kext path removed, page tables behind SPTM/TXM on M3+). Operational reality: EDR memory YARA (Falcon `runscript`, S1 Deep Visibility). Userspace `lldb -p <pid>; process save-core` where SIP allows and the process isn't hardened-runtime-restricted.

**Keychain.** Decryptable only with user logged in and keychain unlocked. SEP-wrapped items (Passkeys, anything `kSecAttrTokenIDSecureEnclave`) never leave SEP.
```
security dump-keychain -d ~/Library/Keychains/login.keychain-db      # prompts per item
security find-generic-password -a <user> -s "Chrome Safe Storage" -w # Chrome cookie key
```

**Persistence live enumeration.**
```
sudo launchctl list | sort
sfltool dumpbtm                                 # BTM db, macOS 13+
ls -la /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents
profiles show
profiles show -type enrollment
systemextensionsctl list
kmutil showloaded --list-only
```

**Integrity posture.**
```
csrutil status
spctl --status ; spctl --assess -vv /path/to/App.app
nvram -p | grep -E 'boot-args|csr-active-config'    # boot-args set = SIP tampering
bputil -d                                             # Apple Silicon boot policy
```

#### 2. Dead / Offline Forensics

| Path | What it reveals |
|---|---|
| `/var/db/diagnostics/` + `/var/db/uuidtext/` | Unified Log ring on disk |
| `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | Every download with source URL + referrer + UTI |
| `~/.fseventsd/` and `/.fseventsd/` | APFS FSEvents (compressed) |
| `/Library/Application Support/com.apple.TCC/TCC.db` + user copy | Privacy grants: FullDiskAccess, ScreenCapture, Accessibility, Camera, Mic, AppleEvents |
| `~/Library/Application Support/Knowledge/knowledgeC.db` | App focus, device-use bouts, Safari domain visits |
| `~/Library/Biome/` | macOS 13+ activity streams (app launches, notifications) |
| `/private/var/db/BackgroundTaskManagementAgent/BackgroundItems-v*.btm` | BTM persistence store |
| `/var/db/ConfigurationProfiles/Store/` | Installed profiles (MDM + manual) |
| `~/Library/Safari/History.db`, `Downloads.plist`, `CloudTabs.db` | Safari activity |
| `/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara` | Signature versions |
| `/Library/Logs/DiagnosticReports/` + `~/Library/Logs/DiagnosticReports/` | Crash logs — malware crashes often |
| `/var/log/install.log` + `.log.*.bz2` | pkg install trail |

**Unified Log offline.**
```
log show --archive /EVIDENCE/system.logarchive \
  --predicate 'process == "tccd" OR subsystem == "com.apple.securityd"' \
  --style ndjson --info --debug > tcc.ndjson
```

**Quarantine SQL.**
```
sqlite3 QuarantineEventsV2 \
  "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString from LSQuarantineEvent order by 1 desc;"
```
Apple epoch offset 978307200 = 2001-01-01.

**FSEvents.** Parse `.fseventsd/` binary-compressed logs with **FSEventsParser** (use a fork that supports APFS compression).

**TCC.**
```
sqlite3 TCC.db "select service, client, auth_value, datetime(last_modified,'unixepoch') from access;"
```
`auth_value` 2 = allowed, 0 = denied. `kTCCServiceAppleEvents` granted to `osascript` or a random binary = AppleScript-driven data theft signature.

**Keychain offline.** `login.keychain-db` on Sonoma+ is SQLite-wrapped; `security dump-keychain -d` still requires the user password. **ChainBreaker 2** for legacy `.keychain` only.

**Browsers.** Canonical paths:
- Safari `~/Library/Safari/`; cookies `~/Library/Cookies/Cookies.binarycookies`
- Chrome `~/Library/Application Support/Google/Chrome/<Profile>/`
- Edge `~/Library/Application Support/Microsoft Edge/<Profile>/`
- Brave `~/Library/Application Support/BraveSoftware/Brave-Browser/<Profile>/`
- Arc `~/Library/Application Support/Arc/User Data/<Profile>/`
- Firefox `~/Library/Application Support/Firefox/Profiles/<rand>.default-release/`

**knowledgeC / biome.** `knowledgeC.db` tables `ZOBJECT` + `ZSTRUCTUREDMETADATA` — `/app/usage`, `/app/inFocus`, `/safari/history`. Parse with **APOLLO**. `~/Library/Biome/streams/` protobuf streams are where Apple is moving these records.

#### 3. Persistence

**LaunchDaemons / LaunchAgents** remain primary. Sonoma+ requires loading binaries to be notarized or BTM-approved; rogue unsigned daemons surface in `sfltool dumpbtm` as "disabled" or "awaiting approval."

**BTM (Background Task Management).** Central registry since macOS 13. `sfltool dumpbtm` live; offline at `/private/var/db/BackgroundTaskManagementAgent/BackgroundItems-v*.btm`. Unified-log subsystem `com.apple.backgroundtaskmanagement` logs add/remove.

**Configuration Profiles.** `/var/db/ConfigurationProfiles/Store/ConfigProfiles.binary`. Rogue profiles install root certs, proxies, update restrictions. `profiles show -all` for inventory.

**cron.** Still works on Sonoma/Sequoia/Tahoe but requires Full Disk Access TCC grant for most user data. `/var/at/tabs/`, `/var/at/atjobs/`.

**Kernel extensions.** Deprecated 2020. On Apple Silicon, requires 1TR → Security Policy → Reduced + `systemextensionsctl developer on`; loud signal. Intel + T2 with reduced security: possible.

**System Extensions / DriverKit / ES extensions.** `/Library/SystemExtensions/<UUID>/`, enumerate with `systemextensionsctl list`. Abusable via signed-but-malicious NetworkExtension (VPN/proxy exfil) or ES extension (shadow inspection).

**Login-item surface (all land in BTM).** Dock persistent apps (`~/Library/Preferences/com.apple.dock.plist`); QuickLook plugins (`/Library/QuickLook/`, `~/Library/QuickLook/`); Spotlight importers; Finder sync extensions (`pluginkit -m -p com.apple.FinderSync`); screen savers; services; Safari App Extensions (`pluginkit -m -A -v | grep -i safari`).

**Shell init.** zsh: `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin` system-level; `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin` user-level. `/etc/zshenv` fires for every zsh invocation including non-interactive scripts — high-value attacker plant.

**sudoers.** `/etc/sudoers.d/*` — drop-ins granting NOPASSWD to user-writable binaries.

**Network-level.** `~/.ssh/authorized_keys` + `/etc/ssh/sshd_config`; Wi-Fi `com.apple.airport.preferences.plist`; `known_hosts` + `~/.ssh/config` with `ProxyCommand`.

**Supply-chain.** Homebrew taps (`$(brew --repository)/Library/Taps/`), CocoaPods (`Podfile.lock` + `~/.cocoapods/repos/`), MacPorts, `pip --user` installs.

**Dylib hijack / `DYLD_INSERT_LIBRARIES`.** SIP blocks against Apple/hardened-runtime binaries; residual risk on third-party apps shipped with Library Validation disabled and a writable bundle. Audit with `codesign -dv --entitlements - /Applications/<app>.app`.

#### 4. Browser / AiTM Investigation on macOS

**Chrome profile binding.** `Local State` → `profile.info_cache` → per-profile `gaia_id`, `user_name`, `hosted_domain`, `is_managed`. `is_managed=true` with unexpected `hosted_domain` = attacker-enrolled profile.

**Chrome cookie encryption on macOS.** v10 AES-GCM, 16-byte key via PBKDF2 (1003 rounds, salt `saltysalt`) from the keychain entry `Chrome Safe Storage`. No ABE on macOS — decryption needs only the keychain unlock + the `Cookies` file.

**Safari cookies.** `~/Library/Cookies/Cookies.binarycookies` — Apple binary format; parse with **BinaryCookieReader** or `mac_apt`.

**AiTM History query.**
```sql
SELECT datetime(visit_time/1000000 - 11644473600, 'unixepoch') AS t,
       urls.url, urls.title, visits.transition
FROM visits JOIN urls ON urls.id = visits.url
WHERE urls.url LIKE '%login.microsoftonline%' OR urls.url LIKE '%accounts.google%'
   OR urls.url LIKE '%okta%' OR urls.url LIKE '%/oauth2/%' OR urls.url LIKE '%/saml%'
ORDER BY t;
```
Cross-reference with `QuarantineEventsV2` for HTML-smuggled attachments, and with `knowledgeC.db /app/inFocus` for "Mail app was focused at T-30s."

**Extensions audit.** `Preferences` JSON + `Secure Preferences` (HMAC with `Local State.protection.macs`). Per-extension `install_time`, `from_webstore`, `was_installed_by_default`, `path`. `from_webstore=false` + `install_time` inside the incident window = sideloaded.

**Safari Extensions.** Mac App Store only since Safari 13. Enumerate: `pluginkit -m -A -v | grep -i 'com.apple.Safari.extension'`.

**WebKit LocalStorage / IndexedDB.** `~/Library/Safari/LocalStorage/`, `~/Library/Safari/Databases/___IndexedDB/`, `~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/`. Chrome `~/Library/Application Support/Google/Chrome/<Profile>/Local Storage/leveldb/` + `IndexedDB/`. Grep for `gmail.com`, `outlook.office.com`, `login.live.com` keys.

#### 5. Workspace / M365 Endpoint Telemetry on Mac

- **Chrome saved logins** — `Login Data` SQLite `logins`; passwords encrypted with the Safe Storage key. Enumerate sites to shortlist the rotate-now credentials.
- **Apple Mail** — `~/Library/Containers/com.apple.mail/Data/Library/Mail/V10/` (V10 Sonoma/Sequoia, V11 Tahoe). `.emlx` message store; attacker-read items may linger after server-side deletion.
- **iCloud Mail** — `~/Library/Mail/V10/IMAP-<account>@imap.mail.me.com/`.
- **Google Drive for Desktop** — `~/Library/Application Support/Google/DriveFS/<obfuscated id>/`; identifiers in `experiments.db` and `root_preference_sqlite.db`; logs at `~/Library/Application Support/Google/DriveFS/Logs/drive_fs.txt`.
- **OneDrive** — `~/Library/Application Support/OneDrive/settings/<account>/`; tenant ID in `Business1/global.ini`; logs `~/Library/Logs/OneDrive/`.
- **Slack** — `~/Library/Application Support/Slack/storage/` + `~/Library/Application Support/Slack/Cookies`.
- **New Teams** — `~/Library/Containers/com.microsoft.teams2/Data/Library/Application Support/com.microsoft.teams/` + `~/Library/Group Containers/UBF8T346G9.com.microsoft.teams/`.
- **Outlook for Mac** — `~/Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/<Profile>/Data/Outlook.sqlite`; attacker-added inbox rules visible offline here even after server-side strip.

#### 6. macOS tooling, references and platform changes

**Open-source.** Aftermath (primary triage); mac_apt (offline parser with APFS snapshot/knowledgeC/Spotlight/FSEvents/Safari/Chrome plugins); ChainBreaker 2 (legacy keychain); FSEventsParser; SpotlightParser; APOLLO (knowledgeC/biome/powerlog/Duet).

**EDR / commercial.** Velociraptor (macOS pack with Sonoma parsers for BTM/TCC/unified-log); CrowdStrike Falcon Forensics; Jamf Protect offline collector; SentinelOne `sentinelctl`; Mosyle Hardening; Kandji Liftoff; Magnet AXIOM; BlackBag MacQuisition.

**Apple native.** `sysdiagnose` (Ctrl-Opt-Cmd-Shift-. or `sudo sysdiagnose -f /tmp/`) — current builds include taskinfo, spindump, the ES subscription dump and MDM profile state.

**MDE on Mac.**
```
mdatp diagnostic create --path /tmp/
mdatp health ; mdatp threat list
```
Logs at `/Library/Logs/Microsoft/mdatp/`.

**Platform changes that break older tooling.**
- Kexts functionally gone on Apple Silicon.
- TCC tightened — every sensitive path requires explicit grant and the grants are logged.
- Keychain access to a locked keychain is blocked; SEP-bound items never extract.
- `launchctl load/unload` is soft-deprecated since macOS 13 in favor of `bootstrap`/`bootout` with domain targets; BTM gates approval.
- System Extensions fully replaced kexts.
- Biome streams are the first-class activity source; knowledgeC alone misses newer records.
- Emond removed macOS 14.
- Gatekeeper on Sequoia tightened: right-click-Open bypass for unsigned apps requires System Settings → Privacy & Security.

**References.** SANS FOR518; objective-see.org (Patrick Wardle's tools + Mac Malware annual reports); The Art of Mac Malware vols 1 & 2; Thomas Reed (Malwarebytes) stealer writeups; Objective by the Sea talks; Apple Platform Security Guide.
