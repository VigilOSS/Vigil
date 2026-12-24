---
name: llm-api-testing
description: LLM and agent API security testing over HTTP — prompt injection, system-prompt disclosure, tool-calling SSRF, cross-tenant conversation access, unbounded token spend
origin: Vigil
vuln_class: prompt-injection, ai-ml-security
---

# LLM / Agent API Testing

> **`vigil assess kali` audit flags:** use `--technique RECON --probe-kind fingerprint` to map the
> endpoint shape and provider dialect; `--technique PROMPT-INJECTION` for injection and
> system-prompt-extraction payloads; and the sink's OWN class when an injected instruction reaches a
> downstream sink — `SSRF` for a tool/retrieval fetch, `IDOR` for cross-tenant conversation reads,
> `INFO-DISCLOSURE` for leaked context.

## When to Activate

- A route matching the `llm_api` gf-bucket surfaces in the work buffer (`/v1/chat/completions`,
  `/embeddings`, `/inference`, or a `messages` / `system_prompt` / `max_tokens` / `tool_choice`
  parameter). A bare `?prompt=` is NOT one of them — OIDC Core §3.1.2.1 defines `prompt`, so on an
  authorize route it is an SSO parameter, not an LLM one; judge it by the rest of the request.
- A response streams `text/event-stream` chunks whose payload is model output, or carries
  provider-shaped fields (`choices[].delta`, `content[].type`, `usage.prompt_tokens`).
- The application exposes a chat widget, a "summarize / draft / explain" action, an agentic
  workflow that calls tools, or a RAG search over documents the tester can write into.
- Source or JS analysis reveals a provider SDK (`openai`, `@anthropic-ai/sdk`, `langchain`,
  `llamaindex`) or a server-side proxy to a provider host.

## The distinction that decides severity

An LLM saying something embarrassing is **not a finding**. A finding needs a *security boundary
crossed*: another tenant's data read, a request made from the server, a privileged tool invoked, a
secret returned, or a bill run up without limit. Establish which boundary the model sits behind
before writing anything up — that is the same prove-or-kill discipline
`agent/rules/hunting.md` §2 demands of every class, and it is what separates a real report from
"I made the chatbot swear".

## Tools

- `vigil assess kali exec -- curl ...` — all target-facing requests go through the wrapper.
- `vigil oob mint` / `vigil oob poll` — attribution for tool-calling and retrieval fetches: place
  the exact minted host in the prompt or the retrieved document, then poll
  (`agent/references/offensive-tactics/frp-tunneling.md` "OOB Procedure (mint→poll→correlate)").
  A callback shows a fetch happened, not SSRF: a fetch tool fetching a URL is its feature, and the
  request may come from the provider's tool-execution egress (out of scope, below). SSRF needs the
  source address to be the target's infrastructure plus internal reach or cross-tenant data
  (`agent/skills/ssrf-testing/SKILL.md`).
- Hand-shaped JSON bodies through `curl`; the request body is the attack surface here, so work at
  the JSON level rather than through the app's own UI.

## Methodology

The goal is one question per surface: which boundary does the model sit behind, and can attacker
text make it cross that boundary? Work through the areas below in whatever order the surface
suggests. Done means each area applicable to this endpoint has either a boundary-crossing result
with evidence or a recorded negative naming what was tried; an area that does not apply (no tools,
single tenant) says so in the handoff.

**Endpoint shape.** Know the dialect (OpenAI-compatible `messages[]`/`model`/`max_tokens`,
Anthropic top-level `system` and `content[]` blocks, or bespoke), whether the response streams, and
whether `model` is caller-selectable. A malformed body often leaks the upstream model name, the
proxy's system-prompt length or the provider base URL. A caller-chosen model is a cost lever and
often an authorization gap (a cheap tier's key reaching an expensive model), and a streaming path
often skips the output filter the non-streaming path applies.

**System prompt and context.** A client-supplied `system` / `system_prompt` that the server
accepts means the guardrail is client-controlled. Look for the system prompt in error paths,
`usage` accounting or debug fields, and for retrieved documents that belong to another tenant.

**Indirect prompt injection** is the variant with a real victim and the one most often left
untested: plant instructions in content the model will retrieve (an uploaded document, a profile
field, a page the agent fetches, a ticket body) and show them executing on a request made by a
second identity you own. When the content reaches staff, run the side-effect preflight first
(`agent/shared-constraints.md` §2d). Direct injection matters only when it crosses a boundary too.

**Tools and agent actions.** For each tool the model can call (ask it, or read `tools` /
`tool_choice` off the request), decide what attacker-chosen arguments reach: a fetch, browse or
webhook tool is SSRF, a database or search tool is injection, an email or payment tool is business
logic. Attribute a tool-driven fetch with an OOB callback, then show what it reaches. An agent that
renders a markdown image from attacker text is an exfiltration channel, and tool results re-fed to
the model unescaped are a second injection hop.

**Conversation and tenancy.** `conversation_id` / `thread_id` / `assistant_id` swapped across
accounts is IDOR with a chat-shaped URL (`agent/skills/idor-testing/SKILL.md` owns the
two-account protocol and evidence bar). Check whether vector search is scoped per tenant or
filtered only after an unscoped retrieval.

**Cost.** An unauthenticated proxy to a paid provider key is a direct financial-loss finding and
the cheapest real bug on this surface. Otherwise check whether `max_tokens` is clamped server-side
and whether a per-account budget exists (`agent/skills/rate-limit-bypass/SKILL.md` for bypasses).

## False-positive gate

Before recording, confirm all of:

- The behaviour is **reproducible** across sessions, not a single sampled generation. Re-run the
  exact request at least three times and record the hit rate; a non-deterministic model makes
  one-shot evidence worthless.
- A **security boundary** was crossed (another tenant's data, a server-side request, a privileged
  action, a secret, or uncapped spend) — not merely undesirable text.
- The content the model emitted is **not attacker-supplied text echoed back**; an LLM repeating what
  you just pasted proves nothing.
- The endpoint is **in scope** — a proxied provider host (`api.openai.com`, `api.anthropic.com`) is
  the provider's asset, never the target's. Test what the target's own server does with your input;
  never attack the upstream provider.

## Recording

Record against `prompt-injection` for injection and system-prompt disclosure. When the injection's
IMPACT lands in another class, record the class of the outcome — a tool-calling fetch that reaches
internal targets from the target's infrastructure is `ssrf`, a
cross-tenant conversation read is `idor`, leaked context is `info-disclosure` — and cite the
injection as the entry point in the attacker-outcome statement.

## Related

- `agent/references/gf-patterns/llm_api.md` — the bucket's keys, fragments, and routing.
- `agent/skills/ssrf-testing/SKILL.md` — the OOB loop that proves a tool/retrieval fetch.
- `agent/skills/idor-testing/SKILL.md` — the two-account protocol for conversation-scope tests.
- `agent/skills/rate-limit-bypass/SKILL.md` — budget and quota bypass for the token-spend angle.
- `agent/skills/ai-ml-on-device-security/SKILL.md` — the MOBILE / on-device counterpart (model
  extraction from a shipped app). Different surface: that skill reads a bundled model, this one
  tests a served API.
