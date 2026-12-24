---
name: google-workspaces
description: Blue-team IR for Google Workspace BEC and AiTM compromises — audit log pulls, Alert Center, OAuth token review, session revoke proposals, Gmail content search, and endpoint evidence triage (full Windows/macOS forensics in an on-demand reference). Covers gcloud vs GAM vs raw REST and the scopes each needs.
origin: Vigil
---

# Google Workspace Incident Response

## When to Activate

- A tenant user is suspected compromised (BEC, AiTM, token theft, malicious OAuth grant, insider misuse).
- An end-user sees a "new device signed in" alert they do not recognize.
- A vendor or bank reports an invoice redirection or wire fraud traced to a tenant mailbox.
- Admin Reports API audit logs, Alert Center alerts, Gmail filters or forwarding, OAuth grants, or session state need to be pulled.
- Durable admin actions (signOut, password reset, token revoke) need to land with an audit trail.

## Operating Rules

Always-active references — load before the first command runs:

- `agent/rules/triage.md` — disposition vocabulary, severity recompute, 30-day
  default look-back, UTC, MITRE-on-every-finding rule, writing discipline
  (anti-slop).
- `agent/rules/ir-evidence.md` — attribution gates, multi-signal
  corroboration, confidence labels on attribution claims, evidence-file
  conventions. Verify the legitimate-actor hypothesis (travel, VPN, shared
  delegate) before calling an audit event adversarial — a single unfamiliar
  IP is a lead, not a conclusion.
- `agent/shared-constraints-blue.md` — read-only by default (§2: every WRITE
  — password reset, suspend, signOut, token revoke, OAuth-app removal,
  filter deletion, role change, MFA enrollment change — goes through
  propose → approve → execute → record, never silent action mid-investigation),
  artifact-index chain of custody (§3: register every durable pull via
  `vigil assess artifact register`, which computes the hash itself — a
  hand-written `SHA256SUMS.txt` is an unregistered claim the index cannot
  attest), UTC (§4),
  30-day look-back (§5), host-exec audit pipeline (§6), stay in scope (§7).

This section adds Google-Workspace-specific detail on top of those rules; it
does not restate or replace them.

## Tool Roster — Picking the Right CLI

| Task | Tool | Why |
|---|---|---|
| Pull login / token / admin / user_accounts / drive / gmail / saml / groups_enterprise / mobile / rules / context_aware_access activities | `gcloud` + `curl` (Admin Reports API) | Read-only, no DWD needed, one ADC token |
| Alert Center (`alertcenter.googleapis.com`) | **GAM** | `apps.alerts` requires a DWD-authorized service account |
| Gmail Mailbox Settings (filters, forwarding, vacation, IMAP/POP, S/MIME) per user | **GAM** (DWD), or direct Gmail API `GET`s with a `gmail.readonly` DWD token | Per-user impersonation; gcloud ADC cannot impersonate other users. GAM's Gmail verbs need GAM's broader Gmail scopes (see §6) |
| Gmail message content (subject, body, headers, attachments) | **GAM** (DWD) or the direct Gmail API fallback in §3 (DWD + `gmail.readonly`), or Google Vault | The Admin Reports Gmail feed carries event metadata only, never content; message access requires impersonation or Vault |
| Admin Console → Reporting → Email Log Search | UI only | Envelope-level metadata (sender, recipient, subject, spam verdict), last 30 days; no API equivalent |
| List / revoke a user's OAuth tokens | GAM or `curl -q` GET Directory API `tokens.list`; revoke (`tokens.delete`) is a WRITE the operator runs after approval | Equivalent reads; GAM is shorter |
| signOut a user (invalidate every refresh token + session cookie) | GAM `user <u> signout`, or Directory API `/users/{key}/signOut` (POST) | A WRITE: proposed through containment and run by the operator; host-exec refuses tenant-API POSTs |
| Reset password / suspend / un-suspend / create user | GAM or Admin Console | GAM for scripted / bulk |
| SQL-style queries over pulled JSON | `jq` + `python3` | Read-only, fast, no tenant calls |

Rule of thumb: `gcloud` for read-heavy Reports pulls; **GAM** for anything that touches `apps.alerts`, Gmail mailbox settings, Gmail content, or per-user impersonation; raw `curl` when neither tool has a direct verb.

`vigil assess host-exec` runs the command without an interactive shell, so a `gam` shell alias
or a PATH entry added only in an interactive profile does not resolve there. Invoke GAM (and any
helper) by the absolute binary path the tenant reference records; the bare `gam` in the examples
below stands for that path.

## Scope Map

ADC scopes for the investigator's gcloud session. All are read-only except
`admin.directory.user.security`, which can also delete tokens and sign a user out; host-exec admits
only GET/HEAD reads of the tenant API, so that half stays unused and those writes go through a
containment proposal:

```
openid, email, profile
https://www.googleapis.com/auth/admin.reports.audit.readonly
https://www.googleapis.com/auth/admin.reports.usage.readonly
https://www.googleapis.com/auth/admin.directory.user.readonly
https://www.googleapis.com/auth/admin.directory.user.security       # list/delete user tokens + signOut
https://www.googleapis.com/auth/admin.directory.user.alias.readonly
https://www.googleapis.com/auth/admin.directory.group.readonly
https://www.googleapis.com/auth/cloud-platform
```

Scopes that live on a DWD-authorized service account (not on the gcloud ADC client):

```
https://www.googleapis.com/auth/apps.alerts                         # Alert Center
https://www.googleapis.com/auth/gmail.settings.basic                # filters, forwarding, vacation
https://www.googleapis.com/auth/gmail.settings.sharing              # IMAP/POP, sendas, delegation
https://www.googleapis.com/auth/gmail.readonly                      # full message bodies, headers, attachments (READ)
https://www.googleapis.com/auth/gmail.modify                        # delete/label messages (WRITE)
https://www.googleapis.com/auth/admin.directory.user                # create / reset password / signOut via GAM (WRITE)
https://www.googleapis.com/auth/ediscovery                          # Google Vault (if licensed)
```

`apps.alerts` is restricted by Google to allowlisted OAuth clients — it will not authorize against the default gcloud ADC client. That is the architectural reason Alert Center pulls go through GAM.

The signed-in principal must be a **Super Admin** whose admin role has "Services → Admin console → Reports" and "Admin API privileges" turned on.

## Why DWD Is Required

A service account has no Workspace identity of its own. Domain-Wide Delegation lets it impersonate a specific real user to call Workspace APIs (Alert Center, Gmail, Directory, Drive). Without DWD, a service account has zero Workspace access regardless of project-level IAM. The `admin_email` setting in `gam.cfg` controls which user the service account impersonates — set it to a Super Admin whose role includes the API services being called.

## Access Preconditions

The tenant reference records how this tenant's read access is configured: the GAM binary path,
`admin_email`, the DWD-authorized service account and its scopes, the ADC scopes, and the quota
project. Configuring that access (creating the GAM project, authorizing DWD scopes, trusting the GAM
OAuth client, enabling APIs on the GCP project, changing `admin_email`) is tenant-wide
configuration: each step changes what any holder of those credentials can do in the customer's
tenant, so the operator or the customer's admin performs it, never a dispatched investigator. When a
pull fails for a missing scope, API, principal or local GAM file, return a `blocked` handoff naming
the exact scope, API or setting. The operator's procedure is in `agent/references/blue/google-workspace-forensics.md` "Operator setup".

ADC user credentials need a quota project when calling `admin.googleapis.com` directly: send
`x-goog-user-project: <quota-project-id>` (from the tenant reference) on every raw REST request.
Without it the call returns 403 with a message that the API requires a quota project.

### Read-path troubleshooting

- `oauth2.txt Not Found` or `oauth2service.json Not Found` → GAM is not set up on this host;
  `blocked`, naming the file.
- `Alerts Service/App not enabled` → `admin_email` impersonates a user without Alert Center access;
  `blocked`, naming the setting.
- `Gmail API Service/App not enabled` → two independent causes; tell them apart before reporting:
  1. The Gmail API is disabled on the GAM project
     (`gcloud services list --project=<gam-project-id> --filter="NAME:gmail"` returns nothing):
     `blocked`, naming `gmail.googleapis.com`.
  2. The API is enabled but the DWD entry grants only `gmail.readonly`. GAM's Gmail verbs request
     the Gmail scopes selected for GAM's service account (by default the full-access, `gmail.modify`
     and settings scopes; GAM wiki, "Authorization"), so a readonly-only DWD entry makes the token
     request fail and GAM prints `User: <user>, Gmail API Service/App not enabled` (observed exit
     status 73). This hits `check serviceaccount` without arguments, `print messages`,
     `show message`, and every `show filters` / `forward` / `forwardingaddresses` / `delegates` /
     `sendas` / `imap` / `pop` read alike, even though read access works. Use the direct Gmail API
     fallback in §3 (GET-only, `gmail.readonly`). A wider DWD grant is a tenant-wide change, so it is
     never the fix during an incident.
- `check serviceaccount` without arguments tests a fixed internal list that includes `gmail.modify`
  but not `gmail.readonly`. Check `gmail.readonly` with `gam user <target> check serviceaccount
  scopes "https://www.googleapis.com/auth/gmail.readonly"`, or with the Python DWD test in §3, which
  is authoritative.

## Investigation Start

The opening pulls decide whether the investigation finds the point of entry or chases a red herring,
so form the hypothesis after they land. They are done when:

- **The compromise is framed from the intake:** when the reporter first noticed something, which
  accounts, and what they saw, read from the alert intake artifact and `details.alert_normalized`.
  Any interview with the reporter is relayed by the operator; a dispatch cannot ask the user. These
  are the only statements of fact at the start.
- **The window follows `agent/rules/triage.md` §6:** T-30d from the earliest plausible trigger,
  T-60d when anomalies cluster near the edge. The user-reported time is the latest the compromise can
  have started; initial-access phishing routinely precedes visible symptoms by one to two weeks.
- **The feeds are covered:** the primary feeds (`login`, `token`, `admin`, `user_accounts`) for the
  affected users and for `all`, and the secondary feeds (`drive`, `gmail`, `saml`,
  `groups_enterprise`, `context_aware_access`, `rules`, `mobile`) pulled or named in `coverage_gaps`
  with the reason. The forwarding rule, mobile enrollment, Drive share or inbox filter usually turns
  up in a secondary feed.
- **Endpoint evidence is read when it is in hand:** the browser history from the user's device
  around the earliest anomalous cloud event (see "Endpoint Evidence" below). Without device
  artifacts, record the missing endpoint view in `coverage_gaps` with what to collect, because the
  phishing landing URL usually sits in browser history minutes before the attacker's first login.

Typical order: frame, window, primary feeds, secondary feeds, endpoint, then hypothesis.

## IR Playbook — Common Tasks

Output convention: raw JSON/CSV in `$ENGAGEMENT_DIR/ir/reports/` named `<feed>_<target>_<date-range>.json`. Dates UTC. All values quoted.

### 1. Pull audit activities (read-only)

Applications worth pulling during BEC or AiTM IR: `login`, `token`, `admin`, `user_accounts`, `drive`, `gmail`, `saml`, `groups_enterprise`, `mobile`, `rules`, `context_aware_access`, `access_transparency`.

Host-exec admits an https GET/HEAD to an exact `scope.json` `tenant_api_hosts`
entry: `curl -q` first, query string in the URL, no `-G`, body, `-X` or
redirect following. `vigil blue engage` writes `admin.googleapis.com`,
`gmail.googleapis.com` and `oauth2.googleapis.com` for gws; the operator adds
any other host with `vigil blue tenant-api add <host>`.

```bash
DIR="$ENGAGEMENT_DIR/ir/reports"
TOKEN=$(gcloud auth application-default print-access-token)
QUOTA_PROJECT=<quota-project-id>   # from the tenant reference
APP=login
USER=all
START=2026-04-01T00:00:00Z
END=2026-04-23T23:59:59Z
BASE="https://admin.googleapis.com/admin/reports/v1/activity/users/$USER/applications/$APP"

pageToken=""
OUT="$DIR/activity_${APP}_${USER//[^a-zA-Z0-9]/_}.json"
: > "$OUT"
while :; do
  URL="$BASE?startTime=$START&endTime=$END&maxResults=1000${pageToken:+&pageToken=$pageToken}"
  resp=$(vigil assess host-exec --tool curl \
    --intent "Admin Reports $APP pull for <finding-slug>" \
    --technique AUDIT-PULL --phase investigate \
    --scope-host <customer-slug> --target-host admin.googleapis.com \
    -- curl -q -s \
      -H "Authorization: Bearer $TOKEN" \
      -H "x-goog-user-project: $QUOTA_PROJECT" \
      "$URL")
  echo "$resp" >> "$OUT"
  pageToken=$(echo "$resp" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("nextPageToken",""))')
  [ -z "$pageToken" ] && break
done
```

**Gmail feed window.** For `APP=gmail`, the Reports API requires both `startTime` and `endTime`
and refuses a span longer than 30 days (HTTP 400). Pull a 60-day look-back (`agent/rules/triage.md`
§6 boundary extension) as consecutive ≤30-day chunks, one output file per chunk, and register each.

Narrow with a URL-encoded `filters` query parameter when hunting a specific IP or event name:

```
&filters=ip_address%3D%3D<ip>
&filters=ip_address%3D%3D<ip>%2Cevent_name%3D%3Dlogin_success
```

### 2. Pull Alert Center

```bash
gam print alerts > "$ENGAGEMENT_DIR/ir/reports/alerts_all.csv"
# Filter to window offline:
python3 -c "
import csv
from datetime import datetime
rows=list(csv.DictReader(open('$ENGAGEMENT_DIR/ir/reports/alerts_all.csv')))
w=[r for r in rows if '2026-04-01' <= r.get('createTime','') <= '2026-04-24']
print(f'{len(w)} alerts in window')
for r in w:
    print(r['createTime'], r['type'], r.get('data.maliciousEntity.fromHeader',''), r.get('data.messages.0.recipient',''))
"
```

`gam print alerts` inline filter syntax is fragile across GAM 7 minor versions. Pulling everything and filtering locally in Python avoids the argument-parsing failure mode and gives the investigator the full corpus for later keyword hunts.

### 3. Search Gmail content across a compromised mailbox (read-only, DWD required)

Three things have to line up before any message-content query works:

1. The DWD entry in Admin Console includes `https://www.googleapis.com/auth/gmail.readonly`. The most reliable confirmation is the Python DWD test at the end of this section — request the scope directly and verify a token is returned. `gam user <target> check serviceaccount` without arguments does **not** test `gmail.readonly` (it probes `gmail.modify`); use `gam user <target> check serviceaccount scopes "https://www.googleapis.com/auth/gmail.readonly"` for a targeted GAM check, but trust the Python test over it if they disagree.
2. The Gmail API is enabled on the GAM GCP project. Workspace Admin SDK (Reports, Directory, Alert Center) is implicitly available on any Cloud Identity tenant; the Gmail API is not. Without it, GAM returns `Gmail API Service/App not enabled` even when DWD authentication is perfect: the error describes a missing GCP API enablement, not a Workspace-side problem. Enabling it is operator setup, so a missing API is a `blocked` handoff naming `gmail.googleapis.com`.
3. The `admin_email` in `gam.cfg` is a Super Admin that itself has Gmail service enabled. Some Workspace for Nonprofits tenants have Gmail scoped off certain admin-only OUs; if the impersonated admin has no Gmail, the `/users/me/messages` route 403s through the SA's impersonation. Changing `admin_email` is operator setup; report the 403 and the admin it names in a `blocked` handoff.

Gmail's native search operators live inside the `query "..."` string; GAM's own `after` / `before` keywords do not exist for `print messages` and throw `Invalid argument`. Put the date filter inside the Gmail query:

```bash
# Hunt phishing-lure keywords in a time window via GAM
# Result cap: max_to_print <N> — NOT maxresults (throws "Invalid argument")
gam user <user@domain> print messages \
  query "(docusign OR dropbox OR sharepoint OR supoena OR \"document access\") after:2026/04/05 before:2026/04/09" \
  headers "Subject,From,To,Date,Message-Id,Authentication-Results,Received" \
  max_to_print 25

# Specific message full content (raw RFC822)
# IMPORTANT: GAM and the Gmail API require the Gmail INTERNAL message ID (16-char hex, e.g. 19e1c40646b0e836).
# Alert Center's messages[].messageId field is the RFC 2822 Message-ID (e.g. message-id@sender.example) — these are NOT the same.
# Resolve an RFC 2822 ID to a Gmail internal ID first:
#   gam user <user@domain> print messages query "rfc822msgid:<rfc2822-id>" max_to_print 1
# then use the id field from the result.
gam user <user@domain> show message <gmail-internal-id> format raw > "$ENGAGEMENT_DIR/ir/reports/msg_<user>_<gmail-internal-id>.eml"
```

Gmail search operators that matter for phishing hunts: `from:`, `to:`, `subject:`, `has:attachment`, `filename:.html`, `list:`, `in:anywhere` (includes Spam and Trash), `rfc822msgid:`. Dates in `after:` / `before:` use `YYYY/MM/DD`.

**Direct Gmail API fallback when GAM is uncooperative.** When the DWD entry grants only `gmail.readonly` (see Read-path troubleshooting), or a GCP project configuration (Gmail API freshly enabled, billing not linked, project ID reused across tools) leaves GAM failing with `Gmail API Service/App not enabled`, GAM's Gmail verbs cannot run. The direct-JWT path requests only the `gmail.readonly` DWD scope and talks to `gmail.googleapis.com` end-to-end, so it can issue `GET`s and nothing else. Save it as a helper script inside the engagement (for example `$ENGAGEMENT_DIR/tools/gmail_readonly.py`, not a session scratchpad outside the engagement) and run it through `vigil assess host-exec --tool python3`. It also works identically on any host with `python3` + `openssl`, which is useful for environments where GAM is not installed:

```python
# Requires nothing beyond python3 + openssl. Reuses ~/.gam/oauth2service.json.
import json, base64, time, urllib.request, urllib.parse, subprocess, tempfile, os
SA  = json.load(open(os.path.expanduser('~/.gam/oauth2service.json')))
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def dwd_token(user, scope):
    now = int(time.time())
    claim = {"iss": SA["client_email"], "sub": user, "scope": scope,
             "aud": SA["token_uri"], "iat": now, "exp": now + 3600}
    h = b64u(b'{"alg":"RS256","typ":"JWT"}')
    p = b64u(json.dumps(claim, separators=(',', ':')).encode())
    si = f"{h}.{p}".encode()
    with tempfile.NamedTemporaryFile(suffix='.pem', delete=False) as f:
        f.write(SA['private_key'].encode()); keyf = f.name
    sig = subprocess.check_output(['/usr/bin/openssl', 'dgst', '-sha256', '-sign', keyf], input=si)
    os.unlink(keyf)
    jwt = f"{si.decode()}.{b64u(sig)}"
    body = urllib.parse.urlencode(
        {'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion': jwt}).encode()
    req = urllib.request.Request(SA['token_uri'], data=body,
        headers={'Content-Type': 'application/x-www-form-urlencoded'})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())['access_token']

USER = 'target@domain.tld'
TOK  = dwd_token(USER, 'https://www.googleapis.com/auth/gmail.readonly')
q    = urllib.parse.quote('docusign OR supoena OR "document access" after:2026/04/05 before:2026/04/09')
hits = json.loads(urllib.request.urlopen(urllib.request.Request(
    f'https://gmail.googleapis.com/gmail/v1/users/me/messages?q={q}&maxResults=25',
    headers={'Authorization': f'Bearer {TOK}'}), timeout=20).read())
for m in hits.get('messages', []):
    meta = json.loads(urllib.request.urlopen(urllib.request.Request(
        f'https://gmail.googleapis.com/gmail/v1/users/me/messages/{m["id"]}'
        '?format=metadata&metadataHeaders=Subject&metadataHeaders=From'
        '&metadataHeaders=Date&metadataHeaders=Authentication-Results'
        '&metadataHeaders=Received&metadataHeaders=Message-Id',
        headers={'Authorization': f'Bearer {TOK}'}), timeout=20).read())
    hdrs = {h['name']: h['value'] for h in meta.get('payload', {}).get('headers', [])}
    print(m['id'], hdrs.get('Date', ''), hdrs.get('From', ''), hdrs.get('Subject', ''))

# Full body of one message (format=full returns base64url-encoded body parts)
MSG = hits['messages'][0]['id']
full = json.loads(urllib.request.urlopen(urllib.request.Request(
    f'https://gmail.googleapis.com/gmail/v1/users/me/messages/{MSG}?format=full',
    headers={'Authorization': f'Bearer {TOK}'}), timeout=20).read())
def walk(part, out):
    if part.get('body', {}).get('data'):
        out.append((part.get('mimeType', '?'),
                    base64.urlsafe_b64decode(part['body']['data']).decode('utf-8', 'replace')))
    for c in part.get('parts', []) or []:
        walk(c, out)
parts = []; walk(full['payload'], parts)
for mt, txt in parts:
    print(f"=== {mt} ===\n{txt[:2000]}")
```

Why the explicit `sub` (subject) in the JWT matters: the `sub` claim is the user whose mailbox the service account impersonates. For the Gmail API, the `users/me` path then resolves to that user. This is the "assume user account" mechanism — Workspace's equivalent of M365's `AppPassword` + impersonation. The impersonated user must exist in the tenant and have a mailbox; the service account itself has no mailbox and cannot be the `sub`.

**Notes specific to Workspace for Nonprofits and Frontline SKUs.**

- Workspace for Nonprofits (free tier) includes the Admin SDK, Directory, Gmail, Alert Center APIs at the same API surface as paid Workspace. DWD impersonation behaves identically. The tier does not change Gmail API availability.
- Cloud Identity Free (no Workspace mailbox) tenants: users have no Gmail mailbox, so `gmail.readonly` impersonation 403s on those users. Verify the target has a Gmail mailbox with `gam info user <target> fields isMailboxSetup` before reaching for Gmail API.
- Workspace Frontline Starter / Frontline Standard: Gmail is available; DWD impersonation works normally. Alert Center is Frontline-Standard-and-up.
- Vault is not available on Workspace for Nonprofits free or Business Starter; eDiscovery fallback for message content on those tiers is the DWD Gmail API path documented above.
- For tenants whose Super Admin OU has Gmail service suspended (common hardening in larger orgs), impersonation fails against those admins specifically; the operator picks a Super Admin in an OU with Gmail on. The `sub` in the JWT is the user whose mailbox is accessed, independent of the admin who owns the DWD grant.

After recovering a lure message, parse the full headers from the `format=raw` or `format=full` output — `Authentication-Results` tells you SPF/DKIM/DMARC outcome, `Received` reveals the originating IP that Google's MTA accepted the message from, and `X-Originating-IP` is occasionally present when upstream clients preserved it. Attacker-owned Google Workspace tenants show a distinctive DKIM selector pattern `<tenant>-<hyphen>.<YYYYMMDD>.gappssmtp.com` — Google's default DKIM for tenants that never configured a custom selector. Legitimate business senders almost always use a custom selector like `s1._domainkey.<their-domain>`.

### 4. List / revoke OAuth tokens for a user

```bash
# READ
gam user <user> show tokens
# equivalent (GET through host-exec):
vigil assess host-exec --tool curl --intent "list OAuth tokens for <user>" \
  --technique AUDIT-PULL --phase investigate --scope-host <customer-slug> \
  --target-host admin.googleapis.com \
  -- curl -q -sS -H "Authorization: Bearer $(gcloud auth application-default print-access-token)" \
  "https://admin.googleapis.com/admin/directory/v1/users/<user>/tokens" | python3 -m json.tool

# WRITE: a containment proposal; the operator runs it after approval
gam user <user> delete tokens clientid <client_id>
gam user <user> delete tokens all
```

The `client_id` values to understand before treating a token as adversarial:
- `77185425430.apps.googleusercontent.com` — Google Chrome (native desktop sync). Legitimate when the user's own browser signed in; adversarial when the IP does not belong to the user.
- `292824132082.apps.googleusercontent.com` — Google iOS / Android apps.
- `764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com` — `gcloud` ADC client.
- Anything else — third-party OAuth app; inspect `displayText` and `scopes` before concluding.

### 5. signOut a user (WRITE — invalidates every refresh token + session cookie)

Password reset does not invalidate existing OAuth refresh tokens. A thief who captured a refresh token or session cookie keeps access after a password change; `signOut` is the endpoint that ends it.

This is a WRITE: it is proposed through `vigil blue propose-contain`, and after
approval the operator runs it through audited host-exec with GAM (host-exec
refuses a `curl` POST to the Directory API `signOut` endpoint):

```bash
# WRITE — operator-run after approval
vigil assess host-exec --tool gam --phase respond --technique CONTAINMENT \
  --finding <finding-slug> --intent "containment proposal=<id> action=revoke_session" \
  --scope-host <customer-slug> --require-audit -- gam user <user@domain> signout
```

### 6. Inspect Gmail filters, forwarding, delegates (read-only, DWD)

```bash
gam user <user> show filters
gam user <user> show forward              # auto-forwarding state; GAM 7 has no `show forwarding`
gam user <user> show forwardingaddresses
gam user <user> show vacation
gam user <user> show imap
gam user <user> show pop
gam user <user> show sendas
gam user <user> show delegates
```

These GAM verbs need GAM's Gmail scopes; with a `gmail.readonly`-only DWD entry they fail with
`Gmail API Service/App not enabled`. Read the same settings with the §3 fallback token instead —
`GET https://gmail.googleapis.com/gmail/v1/users/me/settings/<resource>` for `filters`,
`autoForwarding`, `forwardingAddresses`, `delegates`, `sendAs`, `imap`, `pop`, and `vacation`.
Keep the fallback to `GET`s; a filter or forwarding change is a WRITE that goes through the
containment proposal flow.

Patterns to pull out: filters that forward or delete based on vendor-name substrings (`bank`, `stripe`, `paypal`, `bill.com`, `ach`, `wire`, `invoice`, `payment`, `remit`); forwarding addresses to external gmail/outlook/protonmail; delegate grants the user didn't request.

### 7. Enumerate admin actions and recent user creations

```bash
gam report admin start 2026-04-01T00:00:00Z end 2026-04-23T23:59:59Z todrive false > "$ENGAGEMENT_DIR/ir/reports/admin_report.csv"
gam print users query "orgUnitPath:*" fields primaryEmail,creationTime,suspended,lastLoginTime \
  | awk -F, 'NR==1 || $3 > "2026-04-01"'
```

### 8. MFA and recovery posture per user

```bash
gam info user <user> fields isEnrolledIn2Sv,isEnforcedIn2Sv,recoveryEmail,recoveryPhone,lastLoginTime
```

### 9. Alert Center false positive handling and sender allowlisting

Everything in this section changes tenant state (alert feedback, the approved-senders list, routing
rules). Record it as a remediation recommendation for the tenant's admins, or as a containment
proposal when it is part of the response; the investigator does not run it.

**Submit feedback on a resolved alert** (signals Google's ML; does not suppress future alerts on its own):

```bash
# notuseful | somewhatuseful | veryuseful
gam create alertfeedback <alertId> notuseful
```

**Alert Center has no per-sender suppression rules.** There is no API or Admin Console control that says "never alert on email from address X." The two controls that actually prevent recurrence:

**Option A — Approved senders list (best for known-benign external addresses).** Approved senders bypass Gmail's MTA-layer phishing and spam classification, which is what generates the Alert Center signal in the first place.

Admin Console → Apps → Google Workspace → Gmail → Spam, phishing and malware → Approved senders → Add address or domain.

There is no direct GAM verb for managing the approved-senders list — use Admin Console for individual addresses.

**Option B — Gmail routing / content compliance rule (more surgical).** Allowlists a specific sender+recipient pair without opening the address for the entire org.

Admin Console → Apps → Google Workspace → Gmail → Routing → Content compliance → Add rule: match on sender address + envelope recipient, apply "Do not deliver to spam" and "Never mark as spam."

**Precedence note.** The "Gmail potential employee spoofing" alert fires at the MTA layer before per-user Gmail filters run. Per-user inbox filters do not suppress it; the org-level approved-senders list does.

## Endpoint Evidence

The Workspace audit log tells you what the attacker did with the account; the endpoint tells you how
they got the credentials. Vigil reaches the tenant's APIs, not the user's device, so endpoint
evidence is whatever the customer's responders collected and the operator registered: a browser
profile copy, a triage collection, EDR live-response output. When such artifacts are in hand, load
`agent/references/blue/google-workspace-forensics.md` "Endpoint forensics" (Chrome and extension artifacts, Windows and macOS live response, disk,
event-log, persistence and browser/AiTM analysis). Entra and M365 telemetry belong to
`agent/skills/m365-signin-investigation/SKILL.md`.

The highest-value artifact for an AiTM investigation is the Chrome `Default/History` SQLite file:
the phishing landing page, the OAuth redirect chain and the post-submit bounce all land in `urls` +
`visits`:

```sql
SELECT datetime(v.visit_time/1000000 - 11644473600, 'unixepoch') AS t,
       u.url, u.title, v.transition
FROM visits v JOIN urls u ON u.id = v.url
WHERE t BETWEEN '2026-04-07 00:00' AND '2026-04-08 00:00'
ORDER BY v.visit_time;
```

`transition` field decoding (low byte): `0x00` link, `0x01` typed, `0x05` generated, `0x07`
form_submit, `0x08` reload. A `form_submit` to an unexpected origin immediately before a
`login.microsoftonline.com` or `accounts.google.com` visit is the AiTM fingerprint.

Cookies: on Windows 11 with Chrome 127+, App-Bound Encryption wraps the cookie key through an
`IElevator` COM call running as SYSTEM, so cookies cannot be decrypted offline from a mounted image;
they have to be captured live on the running host (or a booted clone). On macOS the key sits in the
login keychain under `Chrome Safe Storage` and needs the user's password.

## Codified Lessons (Anti-Pattern List)

Each entry below reflects a specific mistake observed on at least one engagement. The shape: observation → why it is wrong → correct approach. Attribution and evidence discipline rules that generalize across platforms have been extracted to `agent/rules/ir-evidence.md` — the anti-patterns below are Google Workspace-specific or illustrate the general rules with platform-specific detail.

**A1. Look-back window too short.** Setting the initial pull window to match when the user noticed misses the initial-access event by days or weeks. Correct approach: 30-day minimum on the first pass; extend if events cluster near the boundary.

**A2. Assuming the browser extension is the attack vector before checking History.** Browser extensions are visible, suspicious-looking, and have suggestive names — but the attack vector in AiTM compromises is almost always a phishing URL in History. Correct approach: when the device's browser profile is in hand, query `History.urls` + `History.visits` for the 10-minute window around the earliest anomalous cloud event, then consider extensions only if History is clean.

**A3. Misreading the Admin Reports Gmail feed.** The `gmail` application reports `delivery` events whose `mail_event_type` covers ordinary sends (`1`) and receipts (`2`), user actions such as opens (`7`), views (`31`), attachment previews (`28`), link clicks, and deletions, and spam/quarantine decisions — it is not limited to ML-flagged mail. It carries metadata, never content; each request spans at most 30 days; and Google does not document it as a complete per-message record. Correct approach: decode every `mail_event_type` against Google's Gmail activity-event reference (`agent/rules/ir-evidence.md` §6) before calling an event a delivery, corroborate a missing message with Email Log Search, and read content through DWD + `gmail.readonly` (or Vault).

**A4. Password reset as containment.** Password reset does not invalidate OAuth refresh tokens or session cookies. An attacker who stole a session via AiTM keeps access after a password change. Correct approach: `signOut` the user, revoke every OAuth token not known to belong to the user, then reset the password.

**A5. Treating the `77185425430` Chrome client_id as an attacker app-registration.** That client ID is Google's built-in Chrome sync client, minted automatically when any Chrome instance signs into a Google account. It becomes adversarial evidence only when the authorizing IP does not belong to the user. Correct approach: `client_id` alone is never the smoking gun; correlate with IP, user-agent, and whether the user has a known Chrome instance there.

**A6. Searching the wrong audit `application` for a Gmail-looking event.** `blocked_sender_change` fires in `applicationName=login`, not `gmail`. `forwarding_edit` fires in `user_accounts`. Correct approach: when a named event doesn't show up where expected, grep the full audit JSON across every feed before concluding the event didn't happen.

**A7. Including `apps.alerts` in the gcloud ADC scope list.** Google restricts `apps.alerts` to allowlisted OAuth clients; the gcloud ADC client is not on that list. Adding it causes the interactive login to fail with `Error 400: invalid_scope`. Correct approach: Alert Center goes through GAM (or a custom OAuth client with the tenant's own consent screen).

**A8. Confusing "session stolen" with "password captured + MFA bypass".** A `login_type: reauth` event with a fresh session cookie = cookie replay (session theft). A `login_type: google_password` followed by phone challenge = AiTM credential capture plus MFA bypass. The distinction determines whether the attack used a proxy kit or opportunistic cookie exfil. Correct approach: read the `login_type` and `login_challenge_method` fields before writing the attack-chain narrative.

**A9. Misattributing user activity to the attacker because an IP is unfamiliar.** Shared mailboxes have many legitimate delegates; users travel, VPN, and tether. An IP that looks wrong may still belong to a legitimate delegate. Correct approach: name the out-of-band confirmation the operator should obtain (from the user or a teammate) as a next step, and hold the event below adversarial until it lands.

**A10. Scope creep into artifacts that belong to a different investigation.** Artifacts from another user, tenant, or time window that "look interesting" should stay out of the evidence tree unless the operator authorizes inclusion. Correct approach: scope-entries that fall outside the engagement get annotated with a correction banner or dropped entirely, not carried forward "just in case."

**A11. Running containment without a specific approval.** Broad "you have authorization to investigate" is not authorization to signOut, revoke, suspend, or delete. Correct approach: propose the specific action against the specific target with `vigil blue propose-contain`; the operator approves it per action and per target and runs it.

**A12. Reporting in AI slop.** Sentences that restate what a command does, preamble ("Here is an analysis of…"), or wrap-up ("In conclusion, the attacker…") add nothing. Correct approach: every sentence either adds a fact the reader did not have or is cut. The reader has the audit log; they do not need the narrative padding.

**A13. Trusting `check serviceaccount` failure for `gmail.modify` as proof that `gmail.readonly` is unauthorized.** GAM's `check serviceaccount` without arguments tests a fixed internal list that includes `gmail.modify` but not `gmail.readonly`. A DWD entry that authorizes only `gmail.readonly` will show `gmail.modify FAIL`, causing the investigator to believe Gmail read access is broken and potentially adding `gmail.modify` to DWD unnecessarily. Correct approach: test `gmail.readonly` directly with the Python DWD fallback or `gam user <target> check serviceaccount scopes "https://www.googleapis.com/auth/gmail.readonly"`. Trust a successful token exchange over GAM's preflight.

**A14. Passing the RFC 2822 Message-ID from Alert Center directly to `gam show message`.** Alert Center's `messages[].messageId` field is the RFC 2822 `Message-ID` header (e.g. `message-id@sender.example`), not the Gmail internal ID. `gam show message` and the Gmail API `GET /messages/{id}` require the Gmail internal 16-char hex ID. Correct approach: resolve first with `gam user <user> print messages query "rfc822msgid:<rfc2822-id>" max_to_print 1` and use the `id` field from the result. Also: `print messages` uses `max_to_print <N>` for the result cap — `maxresults` throws `Invalid argument`.

## Output Conventions

Raw pulls: `$ENGAGEMENT_DIR/ir/reports/<feed>_<target>_<window>.{json,csv}`. Derived
analysis: `$ENGAGEMENT_DIR/ir/evidence/*.md`, every claim citing a source file +
timestamp + IP + actor + eventName, with the jq/sqlite command that produced it
embedded so another investigator can re-run it. Never edit either in place.

Register every durable pull and every derived-analysis file via
`vigil assess artifact register --kind <ir_log|ir_evidence> --finding <slug>
--agent-id <id> --command-run-id <id>` before the dispatch closes — the backend
computes the SHA-256 on register, so a separate `shasum` pass is not needed.
Containment actions (signOut, token revoke, password reset, filter deletion)
land in `activity_entries` via `vigil blue contain`, not a hand-maintained
markdown log. The full closing sequence (register → mark-scratch → finding
record/update → intel record → log → handoff) is `agent/agents/investigator.md`'s
Mandatory Closing Sequence — this skill does not restate it.

## Extended Resources

- Admin SDK Reports API: https://developers.google.com/admin-sdk/reports/v1/reference/activities
- Alert Center API: https://developers.google.com/admin-sdk/alertcenter/reference/rest
- GAM 7 wiki: https://github.com/GAM-team/GAM/wiki
- GAMADV-XTD3 project-reuse reference: https://github.com/taers232c/GAMADV-XTD3/wiki/Authorization
- DWD setup: https://support.google.com/a/answer/162106
- Google Vault API: https://developers.google.com/vault/reference/rest
- Admin Console Email Log Search: https://support.google.com/a/answer/2604578
