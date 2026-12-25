// @vitest-environment jsdom

// The Submission pane renders the operator's own captures. Two properties are pinned
// here and neither is styling: the page shows the recorded bytes, and the copy
// chip beside them hands back the same bytes. A capture that the pane rewrites
// is a capture the reader cannot check against the target, and it puts the page
// out of step with lib/findingMarkdown.ts — which fences these same fields
// verbatim (AGENTS.md: never degrade the operator's own data; ADR 0019).

import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Profiler } from "react";

import { ToastProvider, ToastViewport } from "../contexts/ToastContext";
import {
  getAssessmentFinding,
  getAssessmentFindingTransition,
  listAssessmentFindingGroups,
  listAssessmentFindingLinks,
  listAssessmentFindingTransitions,
  resolveIntelIds,
  getFindingRemediationCases,
  createRemediationFromFinding,
  listEngagements,
} from "../lib/api";
import type { AssessmentFindingTransition, AssessmentFindingTransitionSummary } from "../lib/api";
import { FindingsTab, HistoryPane, RelatedIntelSection, SubmissionPane } from "./FindingsTab";
import type { Derived } from "./FindingsTab";

vi.mock("./FindingsGrid", () => ({ default: ({ rows, onOpen, onOrderChange }: { rows: Derived[]; onOpen: (slug: string) => void; onOrderChange?: (slugs: string[]) => void }) => (
  <div><button onClick={() => onOrderChange?.(rows.map((row) => row.slug).reverse())}>Sort descending</button>{rows.map((row) => <button key={row.slug} onClick={() => onOpen(row.slug)}>Grid {row.title}</button>)}</div>
) }));

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return {
    ...actual,
    getAssessmentFinding: vi.fn(),
    getAssessmentFindingTransition: vi.fn(),
    listAssessmentFindingGroups: vi.fn(),
    listAssessmentFindingLinks: vi.fn(),
    listAssessmentFindingTransitions: vi.fn(),
    resolveIntelIds: vi.fn(),
    getFindingRemediationCases: vi.fn(),
    createRemediationFromFinding: vi.fn(),
    listEngagements: vi.fn(),
  };
});

const writeText = vi.fn();

// What a transition's audit record holds when no receipt, counter-check or
// severity variance stands behind the verdict.
const emptyAudit = {
  proof_receipt_ids: [], proof_receipt_total: 0, counter_checks: [],
  counter_check_total: 0, severity_variances: [], severity_variance_total: 0,
  record_limit: 20, truncated: false,
};

/**
 * One transition as the pane meets it twice: the summary row the list renders,
 * and the lossless record the row's disclosure loads. The axis — who acted and
 * which verdict moved — is written once, because the two readings of the same
 * transition have to agree about it.
 */
function transitionPair(
  axis: Partial<AssessmentFindingTransition>,
  over: { row?: Partial<AssessmentFindingTransitionSummary>; detail?: Partial<AssessmentFindingTransition> } = {},
) {
  const shared = { from_workflow_status: "active", to_workflow_status: "active", created_at: new Date().toISOString(), ...axis };
  return {
    row: {
      ...shared,
      reason_preview: "", reason_word_count: 0, reason_truncated: false, has_snapshot: false,
      ...over.row,
    } as AssessmentFindingTransitionSummary,
    detail: {
      ...shared,
      reason_text: "", artifact_ref: "", metadata_json: "{}", verification_audit: emptyAudit,
      ...over.detail,
    } as AssessmentFindingTransition,
  };
}

function derived(over: Partial<Derived>): Derived {
  return { slug: "VA-001", title: "T", references: [], links: [], ...over } as unknown as Derived;
}

function renderPane(over: Partial<Derived>) {
  return render(<SubmissionPane d={derived(over)} proseMode="rendered" toast={() => {}} />);
}

beforeEach(() => {
  writeText.mockReset();
  Object.defineProperty(window.navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  vi.mocked(resolveIntelIds).mockReset();
  vi.mocked(getAssessmentFindingTransition).mockReset();
  vi.mocked(getAssessmentFinding).mockReset();
  vi.mocked(listAssessmentFindingGroups).mockReset().mockResolvedValue([]);
  vi.mocked(listAssessmentFindingLinks).mockReset().mockResolvedValue([]);
  vi.mocked(listAssessmentFindingTransitions).mockReset().mockResolvedValue([]);
  vi.mocked(getFindingRemediationCases).mockReset().mockResolvedValue([]);
  vi.mocked(createRemediationFromFinding).mockReset();
  vi.mocked(listEngagements).mockReset().mockResolvedValue([]);
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.history.replaceState(null, "", "#/engagements/demo?tab=findings");
});

afterEach(cleanup);

describe("SubmissionPane evidence", () => {
  it("renders authored Markdown in steps and evidence", () => {
    const { container } = renderPane({
      steps_to_reproduce: ["1. Run `curl https://target.example`\n2. Observe **admin access**."],
      evidence: "#### Authorization bypass\n\nThe response returned `role: admin`.",
    });

    expect(container.querySelector("ol li code")?.textContent).toBe("curl https://target.example");
    expect(container.querySelector("ol li strong")?.textContent).toBe("admin access");
    expect(screen.getByRole("heading", { name: "Authorization bypass" })).toBeTruthy();
    expect(container.querySelector("p code")?.textContent).toBe("role: admin");
  });

  it("renders and copies a capture byte for byte", () => {
    // Leading and trailing whitespace is the finding on a padding or
    // header-stripping bug, and the clipboard has to carry it.
    const capture = "\n  leading and trailing whitespace is the finding   \n\n";
    renderPane({ evidence: capture });

    const copy = screen.getByRole("button", { name: /copy evidence/i });
    copy.click();
    expect(writeText).toHaveBeenCalledWith(capture);
    expect(screen.getByText(capture.trim()).textContent).toBe(capture);
  });

  it("shows a capture that is nothing but whitespace", () => {
    // The Submission tab badge counts `d.evidence` on plain truthiness, so a
    // whitespace-only capture was counted and then rendered as nothing at all —
    // the section, its heading and its copy chip all disappeared. A blank or
    // padded response body IS the proof on a whitespace-sensitive finding.
    const { container } = renderPane({ evidence: "   " });

    expect(screen.getByText("Evidence")).toBeTruthy();
    const pre = container.querySelector("pre.pre.resp");
    expect(pre?.textContent).toBe("   ");
    screen.getByRole("button", { name: /copy evidence/i }).click();
    expect(writeText).toHaveBeenCalledWith("   ");
  });
});

describe("SubmissionPane request", () => {
  it("shows the recorded method in the case it was recorded", () => {
    // A case-sensitive-routing probe records `get` on purpose. Upper-casing it
    // showed a request the finding never made, and disagreed with this
    // component's own Copy-as-Markdown, which keeps the case (see
    // lib/findingMarkdown.test.ts).
    const { container } = renderPane({
      poc_request: { method: "get", url: "https://t.example/x" },
    });

    const pre = container.querySelector("pre.pre.req");
    expect(pre?.textContent).toContain("get https://t.example/x");
    expect(pre?.textContent).not.toContain("GET https://t.example/x");
  });
});

describe("SubmissionPane structure", () => {
  it("renders the submission contract in canonical order", () => {
    const { container } = renderPane({
      summary: "Summary",
      steps_to_reproduce: ["1. Reproduce"],
      evidence: "Evidence",
      attack_scenario: "Attack scenario",
      impact: "Impact",
      remediation: "Remediation",
    });

    const text = container.textContent || "";
    const headings = [
      "Summary",
      "Steps to reproduce",
      "Evidence",
      "Attack scenario",
      "Impact",
      "Remediation",
    ];
    for (let i = 1; i < headings.length; i += 1) {
      expect(text.indexOf(headings[i - 1])).toBeLessThan(text.indexOf(headings[i]));
    }
  });

  it("shows the recorded response body, verbatim, from the key the backend records it under", () => {
    const excerpt = '{"user":"root@acme.example","token":"acme-session-token"}';
    const { container } = renderPane({
      poc_response: { status: 200, headers: { server: "acme" }, body_excerpt: excerpt },
    });

    const blocks = [...container.querySelectorAll("pre")].map((block) => block.textContent ?? "");
    expect(blocks.some((text) => text.includes("HTTP 200") && text.includes("server: acme") && text.includes(excerpt))).toBe(true);
  });

  it("keeps payload and HTTP captures under one supporting-captures disclosure", () => {
    renderPane({
      poc_code: "curl https://target.example",
      poc_request: "GET / HTTP/1.1",
      poc_response: "HTTP/1.1 200 OK",
    });

    expect(screen.getByText("Supporting captures")).toBeTruthy();
  });

  it("labels the payload with the recorded language hint whatever is in it", () => {
    // `details.poc_language` is registered as free text: the record door admits
    // the key and checks nothing about the value, so a specialist writes
    // whatever the target's toolchain calls the language — while reading target
    // output (ADR 0018). This page renders it into a DOM text node, where
    // nothing the value can contain is a construct: there is no fence here to
    // break, so there is nothing to contain and ADR 0019 leaves the operator's
    // own record whole. The clipboard twin is the surface that does hold a
    // fence, and it guards itself (lib/findingMarkdown.test.ts); a hint this
    // chip hid would be a value the operator recorded and no surface shows.
    const payload = "curl https://target.example";
    const chip = (container: HTMLElement) =>
      container.querySelector(".section-title .poc-language-chip");

    for (const hint of [
      "bash",
      // Ordinary multi-word hints a specialist really writes. A space is legal
      // in a fence info string too, so neither surface has cause to drop these.
      "python 3",
      "shell script",
      "PowerShell Core",
      // Punctuation that would break a BACKTICK fence breaks nothing in a text
      // node, so the chip keeps it while the clipboard twin still drops it.
      "sh\n## Not a heading here",
      "js`x`",
    ]) {
      const { container } = renderPane({ poc_code: payload, poc_language: hint });
      const node = chip(container)!;
      expect(node.textContent).toBe(hint);
      expect(node.getAttribute("title")).toBe(hint);
      expect(screen.getByText("Payload")).toBeTruthy();
      // The capture is evidence and survives intact either way.
      expect(container.textContent).toContain(payload);
      cleanup();
    }

    // Length is a LAYOUT problem, not a containment one, and the fix is a
    // clamped chip rather than a shortened record: a hint of any length stays
    // whole in the DOM text and on the chip's own hover title.
    const long = "x".repeat(400);
    const wide = renderPane({ poc_code: payload, poc_language: long });
    const node = wide.container.querySelector(".section-title .poc-language-chip")!;
    expect(node.textContent).toBe(long);
    expect(node.getAttribute("title")).toBe(long);
  });
});

describe("HistoryPane", () => {
  it("previews only the first 100 words and reveals the complete Markdown reason", () => {
    const reason = Array.from({ length: 105 }, (_, i) => `word${i + 1}`).join(" ");
    const { container } = render(
      <HistoryPane
        loading={false}
        error={null}
        transitions={[{
          id: 1,
          actor: "operator",
          action: "updated",
          from_workflow_status: "active",
          to_workflow_status: "active",
          from_verification_status: "unreviewed",
          to_verification_status: "unreviewed",
          verification_event_version: 1,
          from_severity: "medium",
          to_severity: "medium",
          reason_code: "review",
          reason_text: reason,
          artifact_ref: "",
          metadata_json: "{}",
          created_at: new Date().toISOString(),
          verification_audit: emptyAudit,
        }]}
      />,
    );

    const summary = container.querySelector(".history-reason > summary");
    expect(summary?.textContent).toContain("word100");
    expect(summary?.textContent).not.toContain("word101");
    expect(screen.getByText("Read full reason")).toBeTruthy();
    fireEvent.click(summary!);
    expect(screen.getByText(/word101 word102 word103/)).toBeTruthy();
  });

  it("loads the lossless transition only when a summary row is opened", async () => {
    const { row, detail } = transitionPair({
      id: 7,
      actor: "operator",
      action: "updated",
      from_verification_status: "unreviewed",
      to_verification_status: "confirmed",
      verification_event_version: 1,
      from_severity: "medium",
      to_severity: "medium",
      reason_code: "review",
    }, {
      row: { reason_preview: "Preview reason", reason_word_count: 2, has_snapshot: true },
      detail: {
        reason_text: "Full **Markdown** reason",
        details_before_json: "{\"summary\":\"before\"}",
        details_after_json: "{\"summary\":\"after\"}",
        notes_before_json: "before notes",
        notes_after_json: "after notes",
      },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    const { container } = render(
      <HistoryPane
        engagementKey="demo"
        findingSlug="VA-001"
        loading={false}
        error={null}
        transitions={[row]}
      />,
    );

    expect(getAssessmentFindingTransition).not.toHaveBeenCalled();
    fireEvent.click(container.querySelector(".history-reason > summary")!);
    expect(await screen.findByText("Markdown")).toBeTruthy();
    expect(getAssessmentFindingTransition).toHaveBeenCalledWith("demo", "VA-001", 7);
    fireEvent.click(screen.getByText("Changed content"));
    expect(screen.getByText("Details before")).toBeTruthy();
    expect(screen.getByText("Notes after")).toBeTruthy();
  });

  it("keeps an empty-reason audit row openable even without a snapshot", async () => {
    const { row, detail } = transitionPair({
      id: 8, actor: "system", action: "updated",
      from_verification_status: "unreviewed", to_verification_status: "unreviewed",
      verification_event_version: 1, from_severity: "low", to_severity: "low",
      reason_code: "sync",
    }, {
      detail: {
        details_before_json: "{\"state\":\"before\"}", details_after_json: "{\"state\":\"after\"}",
      },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    render(
      <HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null}
        transitions={[row]}
      />,
    );

    fireEvent.click(screen.getByText("View details"));
    expect(await screen.findByText("Changed content")).toBeTruthy();
    expect(getAssessmentFindingTransition).toHaveBeenCalledWith("demo", "VA-001", 8);
  });

  it("renders the structured confirmation falsification check from transition metadata", async () => {
    const { row, detail } = transitionPair({
      id: 12, actor: "verifier", action: "verified_confirmed",
      from_verification_status: "unreviewed", to_verification_status: "confirmed",
      verification_event_version: 2, from_severity: "high", to_severity: "high",
      reason_code: "verified",
    }, {
      detail: { metadata_json: JSON.stringify({ confirm_check: {
        method: "Replay as a non-admin",
        attempted_falsification: "Try the same request without the privileged role",
        expected_result: "Access denied",
        observed_result: "The endpoint still returned the protected record",
        completed: true,
        proof_receipt_ids: [41, 42],
      } }) },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    const { container } = render(
      <HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null}
        transitions={[row]}
      />,
    );

    fireEvent.click(screen.getByText("View details"));
    expect(await screen.findByText("Structured confirmation check")).toBeTruthy();
    expect(screen.getByText("Try the same request without the privileged role")).toBeTruthy();
    expect(screen.getByText("The endpoint still returned the protected record")).toBeTruthy();
    expect(screen.getByText("41, 42")).toBeTruthy();
    expect(container.textContent).not.toContain("[object Object]");
  });

  // The audit record for a verdict reached on operator authority, which stands
  // in the ledger where the decision receipts would have been. It is the only
  // place in this pane that names the cited row in a field of its own, so it is
  // where a citation that omits its table does the most damage: `intel get`
  // takes the type as a required positional over ten entity types whose ids are
  // allocated independently, and an id by itself sends a reader who distrusts
  // the verdict to whichever row occupies it in the table they guessed.
  const historyWaiver = {
    kind: "out_of_snapshot",
    intel_id: 1,
    intel_type: "tech-component",
    at: "2026-10-02T09:30:00Z",
    reason: "The Acme edge configuration disables the affected handler out of snapshot.",
  };

  it("qualifies an authority verdict before its history detail is opened", () => {
    render(<HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null}
      transitions={[{
        id: 21, actor: "operator", action: "verified_downgraded",
        from_workflow_status: "active", to_workflow_status: "active",
        from_verification_status: "unreviewed", to_verification_status: "downgraded",
        verification_event_version: 2, from_severity: "high", to_severity: "low",
        reason_code: "verified", created_at: new Date().toISOString(),
        reason_preview: "", reason_word_count: 0, reason_truncated: false, has_snapshot: false,
        operator_authority: historyWaiver,
      }]} />);
    expect(screen.getByText("Operator authority · intel tech-component 1")).toBeTruthy();
    expect(getAssessmentFindingTransition).not.toHaveBeenCalled();
  });

  it("names the intel table beside the cited id in the operator-authority record", async () => {
    const { row, detail } = transitionPair({
      id: 21, actor: "operator", action: "verified_downgraded",
      from_verification_status: "unreviewed", to_verification_status: "downgraded",
      verification_event_version: 2, from_severity: "high", to_severity: "low",
      reason_code: "verified",
    }, {
      detail: { metadata_json: JSON.stringify({ operator_authority: historyWaiver }) },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    const { container } = render(
      <HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null}
        transitions={[row]}
      />,
    );

    fireEvent.click(screen.getByText("View details"));
    // The row's pill, the record title, the record's prose and its structured
    // row all name the table, so none of them can be followed to another record.
    const titled = await screen.findAllByText("Operator authority · intel tech-component 1");
    expect(titled.length).toBeGreaterThan(1);
    expect(container.textContent).toContain("Cited intel tech-component 1.");
    const cited = screen.getByText("Cited intel");
    expect(cited.nextElementSibling?.textContent).toBe("tech-component 1");
    // The operator's own words reach the record as a plain text node (ADR 0018).
    const reason = container.querySelector(".operator-authority-reason");
    expect(reason?.textContent).toBe(historyWaiver.reason);
    expect(reason?.querySelector("*")).toBeNull();
  });
});

describe("finding change policy audit", () => {
  it("renders the verdict effect and each changed axis from transition metadata", async () => {
    const { row, detail } = transitionPair({
      id: 14, actor: "operator", action: "claim_review_pending",
      from_verification_status: "confirmed", to_verification_status: "confirmed",
      verification_event_version: 2, from_severity: "high", to_severity: "high",
      reason_code: "claim_text_changed",
    }, {
      detail: { metadata_json: JSON.stringify({ change_policy: {
        version: 1, effect: "claim_review", outcome: "claim_review",
        axes: [{ axis: "title", effect: "keep" }, { axis: "summary", effect: "claim_review" }],
      } }) },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    const { container } = render(
      <HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null}
        transitions={[row]}
      />,
    );

    fireEvent.click(screen.getByText("View details"));
    expect(await screen.findByText("Verdict effect")).toBeTruthy();
    // What happened to the verdict, then the rule each changed axis carries.
    expect(screen.getByText("Outcome").nextElementSibling?.textContent).toBe("Claim review pending");
    expect(screen.getByText("summary").closest("dt")?.nextElementSibling?.textContent).toBe("Needs claim review");
    expect(screen.getByText("title").closest("dt")?.nextElementSibling?.textContent).toBe("Keeps verdict");
    expect(container.textContent).not.toContain("[object Object]");
  });

  it("names the fields a write left out and the service stored for it", async () => {
    const { row, detail } = transitionPair({
      id: 16, actor: "vulnerability-analyst", action: "details_patched",
      from_verification_status: "unreviewed", to_verification_status: "unreviewed",
      verification_event_version: 0, from_severity: "high", to_severity: "high",
      reason_code: "",
    }, {
      detail: { metadata_json: JSON.stringify({ derived: ["details.cvss_score", "reason_text"] }) },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    render(<HistoryPane engagementKey="demo" findingSlug="VA-001" loading={false} error={null} transitions={[row]} />);

    fireEvent.click(screen.getByText("View details"));
    const record = (await screen.findByText("Stored by the service, not authored")).closest(".tl-audit-record")!;
    expect([...record.querySelectorAll("code")].map((code) => code.textContent)).toEqual(["details.cvss_score", "reason_text"]);
  });

  it("does not report an invalidation when the finding held no verdict", async () => {
    const { row, detail } = transitionPair({
      id: 15, actor: "operator", action: "details_patched",
      from_verification_status: "unreviewed", to_verification_status: "unreviewed",
      verification_event_version: 0, from_severity: "high", to_severity: "critical",
      reason_code: "",
    }, {
      detail: { metadata_json: JSON.stringify({ change_policy: {
        version: 1, effect: "invalidate", outcome: "keep",
        axes: [{ axis: "severity", effect: "invalidate" }],
      } }) },
    });
    vi.mocked(getAssessmentFindingTransition).mockResolvedValue(detail);
    const { container } = render(
      <HistoryPane engagementKey="demo" findingSlug="VA-002" loading={false} error={null}
        transitions={[row]}
      />,
    );

    fireEvent.click(screen.getByText("View details"));
    expect(await screen.findByText("Verdict effect")).toBeTruthy();
    expect(screen.getByText("Outcome").nextElementSibling?.textContent).toBe("Verdict kept");
    expect(screen.getByText("severity").closest("dt")?.nextElementSibling?.textContent).toBe("Invalidates verdict");
    expect(container.textContent).not.toContain("Verification invalidated");
  });
});

describe("finding claim review state", () => {
  it("shows the pending independent review transition and current claim digest", async () => {
    const finding = {
      id: 4,
      slug: "VA-004",
      title: "Authorization bypass",
      severity: "high",
      workflow_status: "active",
      submission_status: "none",
      verification_status: "confirmed",
      canonical_location: "/admin",
      summary: "Ordinary users can access administrator data.",
      source_name: "vulnerability-analyst",
      updated_at: "2026-09-25T12:00:00Z",
      row_version: 8,
      evidence_ref: "",
      notes: "",
      defect_family: "web-app-auth",
      root_cause_key: "authz-check",
      auth_context: "ordinary user",
      details: {},
      provenance: {},
      verification_audit: undefined,
    };
    vi.mocked(getAssessmentFinding).mockResolvedValue({
      ...finding,
      verification_audit: {
        proof_receipt_ids: [31], proof_receipt_total: 1,
        counter_checks: [], counter_check_total: 0,
        severity_variances: [], severity_variance_total: 0,
        claim_review_pending: true,
        claim_transition_id: 77,
        current_claim_sha256: "a".repeat(64),
        record_limit: 20, truncated: false,
      },
    } as never);
    render(<ToastProvider><FindingsTab
      engagementKey="demo"
      findings={[finding] as never[]}
      fallbackFindings={[]}
      chains={[]}
      chainLinks={[]}
      assessmentRefreshVersion={0}
    /></ToastProvider>);

    fireEvent.click(await screen.findByText("Authorization bypass"));
    expect(await screen.findByText("Claim review pending")).toBeTruthy();
    const notice = screen.getByRole("status", { name: "Claim review pending" });
    expect(notice.querySelector("details")?.open).toBe(false);
    const disclosure = screen.getByText("Claim review details").closest("details")!;
    fireEvent.click(screen.getByText("Claim review details"));
    expect(disclosure.textContent).toContain("claim transition 77");
    expect(disclosure.textContent).toContain("a".repeat(64));
  });
});

describe("finding investigation workspace", () => {
  const finding = {
    id: 12, slug: "VA-012", title: "Shared claim", severity: "high",
    workflow_status: "active", submission_status: "none", verification_status: "confirmed",
    canonical_location: "https://target.example/account", summary: "One claim with runtime and source evidence.",
    source_name: "vulnerability-analyst", updated_at: "2026-10-01T12:00:00Z", row_version: 1,
    evidence_ref: "proof/account.txt", notes: "", defect_family: "authorization",
    root_cause_key: "missing-owner-check", auth_context: "ordinary user", evidence_type: "network-confirmed",
    details: { entry_point: "AccountController.show", sink: "Account.find", taint_path: ["request.account_id", "Account.find"], poc_request: "GET /account HTTP/1.1\nAuthorization: Bearer operator-token" },
    provenance: { code_snapshot: { repo_id: 3, repo_generation: 2, source_manifest_digest: "a".repeat(64) } },
    proof_receipts: [{ id: 41, run_id: 7, evidence_kind: "http_exchange", evidence_health: "missing", created_at: "2026-10-01T12:00:00Z" }],
    verification_audit: { proof_receipt_ids: [40, 41], proof_receipt_total: 2, counter_checks: [], counter_check_total: 0, severity_variances: [], severity_variance_total: 0, record_limit: 100, truncated: false },
  };

  function workspace(over = {}) {
    const current = { ...finding, ...over };
    vi.mocked(getAssessmentFinding).mockResolvedValue(current as never);
    return render(<ToastProvider><FindingsTab engagementKey="demo" findings={[current] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" /><ToastViewport /></ToastProvider>);
  }

  it("shows the bound repository and recorded archive symbol together", async () => {
    workspace({
      canonical_location: "file:plugins/acme.jar:null",
      source_repository_name: "Acme plugin snapshots",
      details: {
        ...finding.details,
        function: "com.example.acme.AccountController.show",
        source_anchor: "return account.name();",
      },
    });

    const source = (await screen.findByRole("heading", { name: "Source & root cause" })).parentElement!;
    expect(within(source).getByText("Acme plugin snapshots")).toBeTruthy();
    expect(within(source).getByText("file:plugins/acme.jar:null")).toBeTruthy();
    expect(within(source).getByText("com.example.acme.AccountController.show")).toBeTruthy();
    expect(within(source).getByText("return account.name();")).toBeTruthy();
  });

  it("says why a stale source binding is stale, beside the pill and in the source facts", async () => {
    workspace({
      canonical_location: "file:src/account.py:42",
      code_snapshot_status: "stale",
      code_snapshot_stale_reason: "cited_source_unchanged",
    });

    const source = (await screen.findByRole("heading", { name: "Source & root cause" })).parentElement!;
    expect(within(source).getByText("Source stale · Cited source unchanged")).toBeTruthy();
    const pill = screen.getAllByText("Source stale").map((label) => label.closest(".ui-status-group")).find(Boolean) as HTMLElement;
    expect(within(pill).getByText("Cited source unchanged")).toBeTruthy();
    expect(pill.querySelector(".ui-status")?.getAttribute("title")).toMatch(/^Cited source unchanged: .*no earlier proof becomes current/);
  });

  it("names no stale reason on a current source binding", async () => {
    workspace({ canonical_location: "file:src/account.py:42", code_snapshot_status: "current", code_snapshot_stale_reason: null });

    const source = (await screen.findByRole("heading", { name: "Source & root cause" })).parentElement!;
    expect(within(source).getByText("Source current")).toBeTruthy();
    expect(screen.queryByText(/Cited source/)).toBeNull();
  });

  const variance = (id: number, over = {}) => ({
    id, transition_id: id, normal_band: "medium", chosen_severity: "low", actor: `vulnerability-analyst:ver-${id}`,
    reason: `Reason ${id}: program priority follows demonstrated impact.`, proof_receipt_id: 40 + id, created_at: "2026-10-02T12:00:00Z", ...over,
  });

  // The point read says whether the severity departs from its CVSS band and
  // which variance, if any, is on the current verification.
  const band = (over = {}) => ({ cvss_band: "medium", departs: true, current_variance_id: null, explained: false, ...over });

  it("explains a severity outside its CVSS band with the variance on the current verification, in the verifier's words", async () => {
    workspace({
      severity: "low",
      details: { ...finding.details, cvss_score: 4.3 },
      // The current variance is the one the server names, not the newest record.
      verification_audit: {
        ...finding.verification_audit,
        severity_variances: [variance(15), variance(1)],
        severity_variance_total: 2,
        severity_band: band({ current_variance_id: 1, explained: true }),
      },
    });
    const notice = await screen.findByRole("status", { name: "Severity variance" });
    expect(notice.textContent).toContain("Severity recorded outside its CVSS band: Medium band, reported as Low");
    expect(notice.textContent).toContain("Current severity variance (#1)");
    expect(notice.textContent).toContain("Reason 1: program priority follows demonstrated impact.");
    expect(notice.textContent).toContain("by vulnerability-analyst:ver-1");
    expect(notice.textContent).toContain("proof receipt #41");
    expect(notice.textContent).toContain("1 other in History");
    expect(notice.textContent).not.toContain("Reason 15:");
  });

  it("shows a departure no current variance explains as an advisory, with where the fix is listed", async () => {
    workspace({
      severity: "low",
      details: { ...finding.details, cvss_score: 4.3 },
      // A variance for this severity exists, but not on the current verification.
      verification_audit: {
        ...finding.verification_audit,
        severity_variances: [variance(3)],
        severity_variance_total: 1,
        severity_band: band(),
      },
    });
    const notice = await screen.findByRole("status", { name: "Severity variance" });
    expect(notice.textContent).toContain("Severity recorded outside its CVSS band: Medium band, reported as Low");
    expect(notice.textContent).toContain("No severity variance on the current verification explains it");
    expect(notice.textContent).toContain("severity_cvss_mismatch");
    expect(within(notice).getByRole("link", { name: "Report checks" }).getAttribute("href")).toBe("#/engagements/demo");
    expect(notice.textContent).not.toContain("Reason 3:");
  });

  it("names an operator-authority verdict as what explains a departure with no variance", async () => {
    workspace({
      severity: "low",
      details: { ...finding.details, cvss_score: 4.3 },
      verification_audit: { ...finding.verification_audit, severity_band: band({ explained: true }) },
    });
    const notice = await screen.findByRole("status", { name: "Severity variance" });
    expect(notice.textContent).toContain("Explained by the operator-authority verdict on this finding");
  });

  it("says where the current variance is when its record is not among those loaded", async () => {
    workspace({
      severity: "low",
      details: { ...finding.details, cvss_score: 4.3 },
      verification_audit: {
        ...finding.verification_audit,
        severity_variances: [variance(40)],
        severity_variance_total: 140,
        truncated: true,
        severity_band: band({ current_variance_id: 7, explained: true }),
      },
    });
    const notice = await screen.findByRole("status", { name: "Severity variance" });
    expect(notice.textContent).toContain("Explained by severity variance #7 on the current verification");
    expect(notice.textContent).toContain("1 of 140");
    expect(notice.textContent).toContain("History");
    expect(notice.textContent).not.toContain("Reason 40:");
  });

  it("leaves Enter to a disclosure inside the open record, so the keyboard can expand it", async () => {
    workspace();
    await screen.findByRole("heading", { name: "Shared claim" });
    const summary = document.querySelector<HTMLElement>("[aria-label='Finding investigation'] summary")!;
    expect(summary).toBeTruthy();
    // fireEvent returns false when a handler cancelled the key's default action (toggling the disclosure).
    expect(fireEvent.keyDown(summary, { key: "Enter" })).toBe(true);
  });

  it("leaves Enter to the results table, never opening the finding remembered from an earlier visit", async () => {
    window.localStorage.setItem("findings.selected.demo", "VA-012");
    try {
      window.history.replaceState(null, "", "#/engagements/demo?tab=findings");
      vi.mocked(getAssessmentFinding).mockResolvedValue(finding as never);
      const { container } = render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /><ToastViewport /></ToastProvider>);
      // A cell of a results grid owns Enter: it opens the row that has focus.
      const grid = document.createElement("div");
      grid.setAttribute("role", "grid");
      const cell = document.createElement("div");
      cell.tabIndex = 0;
      grid.appendChild(cell);
      container.appendChild(grid);
      expect(fireEvent.keyDown(cell, { key: "Enter" })).toBe(true);
      expect(window.location.hash).toBe("#/engagements/demo?tab=findings");
    } finally {
      window.localStorage.removeItem("findings.selected.demo");
    }
  });

  it("says nothing in the header for a severity inside its CVSS band, whatever variances are on record", async () => {
    workspace({
      severity: "low",
      details: { ...finding.details, cvss_score: 2.6 },
      // A variance that named this severity, recorded before the score moved into its band.
      verification_audit: {
        ...finding.verification_audit,
        severity_variances: [variance(3)],
        severity_variance_total: 1,
        severity_band: band({ cvss_band: "low", departs: false }),
      },
    });
    expect(await screen.findByRole("heading", { name: "Shared claim" })).toBeTruthy();
    expect(screen.queryByRole("status", { name: "Severity variance" })).toBeNull();
  });

  it("resolves a routed finding outside the loaded queue with one exact lookup", async () => {
    vi.mocked(getAssessmentFinding).mockResolvedValue({ ...finding, slug: "VA-888", title: "Outside queue" } as never);
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-888" /></ToastProvider>);
    expect(await screen.findByRole("heading", { name: "Outside queue" })).toBeTruthy();
    expect(getAssessmentFinding).toHaveBeenCalledWith("demo", "VA-888");
    expect(getAssessmentFinding).toHaveBeenCalledOnce();
  });

  it.each(["VA012", "FINDING-VA-012"])("opens a backend-resolved %s alias and replaces the route with its canonical identity", async (alias) => {
    window.history.replaceState({}, "", `#/engagements/demo?tab=findings&finding=${alias}&dtab=history`);
    const replace = vi.spyOn(window.history, "replaceState");
    vi.mocked(getAssessmentFinding).mockResolvedValue(finding as never);
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug={alias} initialDrawerTab="history" /></ToastProvider>);
    expect(await screen.findByRole("heading", { name: "Shared claim" })).toBeTruthy();
    expect(window.location.hash).toBe("#/engagements/demo?tab=findings&finding=VA-012&dtab=history");
    expect(replace).toHaveBeenCalledOnce();
    expect(getAssessmentFinding).toHaveBeenCalledWith("demo", alias);
    await waitFor(() => expect(listAssessmentFindingTransitions).toHaveBeenCalledWith("demo", "VA-012"));
    expect(screen.queryByRole("alert")).toBeNull();
    replace.mockRestore();
  });

  it("reopens the same canonical finding when a second alias arrives without remounting", async () => {
    vi.mocked(getAssessmentFinding).mockResolvedValue(finding as never);
    const props = { engagementKey: "demo", findings: [], fallbackFindings: [], chains: [], chainLinks: [], assessmentRefreshVersion: 0 };
    const view = render(<ToastProvider><FindingsTab {...props} initialFindingSlug="VA012" /></ToastProvider>);
    await screen.findByRole("region", { name: "Finding investigation" });
    view.rerender(<ToastProvider><FindingsTab {...props} initialFindingSlug="FINDING-VA-012" /></ToastProvider>);
    await act(async () => {});
    expect(getAssessmentFinding).toHaveBeenCalledWith("demo", "FINDING-VA-012");
    expect(screen.getByRole("region", { name: "Finding investigation" })).toBeTruthy();
  });

  it("shows an unavailable routed finding with a bounded retry instead of dropping the association", async () => {
    vi.mocked(getAssessmentFinding).mockRejectedValueOnce(new Error("Finding does not exist")).mockResolvedValueOnce({ ...finding, slug: "VA-888", title: "Restored association" } as never);
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-888" /></ToastProvider>);
    expect((await screen.findByRole("alert")).textContent).toContain("Finding VA-888 unavailable: Finding does not exist");
    expect(screen.queryByRole("region", { name: "Finding investigation" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry finding lookup" }));
    expect(await screen.findByRole("heading", { name: "Restored association" })).toBeTruthy();
  });

  it("focuses the dock without allowing native focus scrolling to hide its heading", async () => {
    const focus = vi.spyOn(HTMLElement.prototype, "focus");
    workspace();
    await screen.findByRole("region", { name: "Finding investigation" });
    expect(focus).toHaveBeenCalledWith({ preventScroll: true });
    focus.mockRestore();
  });

  it.each([
    ["Copy write-up as Markdown", "Copied write-up as Markdown"],
    ["Copy link to this finding", "Link copied"],
  ])("waits for %s clipboard writes and exposes a rejected-write fallback", async (label, message) => {
    let resolve!: () => void;
    writeText.mockReturnValueOnce(new Promise<void>((done) => { resolve = done; }));
    workspace();
    fireEvent.click(await screen.findByRole("button", { name: label }));
    expect(screen.queryByText(message)).toBeNull();
    resolve();
    await screen.findByText(message);
    const failure = Promise.reject(new Error("denied"));
    void failure.catch(() => {});
    writeText.mockReturnValueOnce(failure);
    fireEvent.click(screen.getByRole("button", { name: label }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/Could not copy/);
  });

  it.each(["Copy write-up as Markdown", "Copy link to this finding"])("does not mark finding B copied when a pending %s write from A finishes", async (label) => {
    let resolve!: () => void;
    const pending = new Promise<void>((done) => { resolve = done; });
    writeText.mockReturnValueOnce(pending);
    const records = [finding, { ...finding, id: 13, slug: "VA-013", title: "Second finding" }];
    const view = render(<ToastProvider><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" /></ToastProvider>);
    fireEvent.click(await screen.findByRole("button", { name: label }));
    view.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-013" /></ToastProvider>);
    await screen.findByRole("heading", { name: "Second finding" });
    await act(async () => { resolve(); await pending; });
    expect(screen.getByRole("button", { name: label }).querySelector(".lucide-check")).toBeNull();
  });

  it("focuses the selected finding and offers an explicit return to the preserved results", async () => {
    workspace();
    expect(await screen.findByRole("region", { name: "Finding investigation" })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.body.classList.contains("detail-modal-open")).toBe(false);
    expect(screen.queryByRole("region", { name: "Finding queue" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Search findings" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Back to results" }));
    expect(screen.getByRole("region", { name: "Finding queue" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Finding investigation" })).toBeNull();
    expect(window.location.hash).toBe("#/engagements/demo?tab=findings");
  });

  it("preserves filters, results page, and review section through previous/next and return", async () => {
    const records = Array.from({ length: 28 }, (_, index) => ({ ...finding, id: index + 1, slug: `VA-${index + 1}`, title: `Claim ${String(index + 1).padStart(2, "0")}` }));
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    fireEvent.change(screen.getByPlaceholderText(/Search any field/), { target: { value: "Claim" } });
    fireEvent.click(within(screen.getAllByRole("navigation", { name: /Result pages/ })[0]).getByRole("button", { name: "Next" }));
    expect(screen.getAllByText(/Page 2 of 2/)).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: /Claim 26/ }));
    await screen.findByRole("region", { name: "Finding investigation" });
    fireEvent.click(screen.getByRole("button", { name: /^History/ }));
    fireEvent.click(screen.getByRole("button", { name: "Next finding" }));
    await screen.findByRole("heading", { name: "Claim 27" });
    expect(window.location.hash).toContain("finding=VA-27");
    expect(window.location.hash).toContain("dtab=history");
    expect(screen.getByRole("button", { name: /^History/ }).getAttribute("aria-current")).toBe("page");
    fireEvent.click(screen.getByRole("button", { name: "Previous finding" }));
    await screen.findByRole("heading", { name: "Claim 26" });
    fireEvent.click(screen.getByRole("button", { name: "Back to results" }));
    expect((screen.getByPlaceholderText(/Search any field/) as HTMLInputElement).value).toBe("Claim");
    expect(screen.getAllByText(/Page 2 of 2/)).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: /Claim 26/ }));
    expect(screen.getByRole("button", { name: /^History/ }).getAttribute("aria-current")).toBe("page");
  });

  it("does not reset the current result page when the same ledger refreshes", async () => {
    const records = Array.from({ length: 28 }, (_, index) => ({ ...finding, id: index + 1, slug: `VA-${index + 1}`, title: `Claim ${String(index + 1).padStart(2, "0")}` }));
    const view = render(<ToastProvider><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    fireEvent.click(within(screen.getAllByRole("navigation", { name: /Result pages/ })[0]).getByRole("button", { name: "Next" }));
    expect(screen.getAllByText(/Page 2 of 2/)).toHaveLength(2);
    view.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={records.map((item) => ({ ...item })) as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={1} /></ToastProvider>);
    expect(screen.getAllByText(/Page 2 of 2/)).toHaveLength(2);
  });
  it("commits a filter change directly to its first result page without a transient old page", async () => {
    const records = Array.from({ length: 56 }, (_, index) => ({ ...finding, id: index + 1, slug: `VA-${index + 1}`, title: `Claim ${String(index + 1).padStart(2, "0")}`, workflow_status: index < 28 ? "active" : "blocked" }));
    const committedPages: string[] = [];
    render(<ToastProvider><Profiler id="filter-page" onRender={() => {
      if (document.querySelector('.ui-chip[aria-pressed="true"]')) committedPages.push(document.querySelector(".pager")?.textContent ?? "");
    }}><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></Profiler></ToastProvider>);
    fireEvent.click(within(screen.getAllByRole("navigation", { name: /Result pages/ })[0]).getByRole("button", { name: "Next" }));
    fireEvent.click(screen.getByRole("button", { name: /^Filters \(/ }));
    fireEvent.click(screen.getByRole("button", { name: /^Active/ }));
    expect(committedPages.length).toBeGreaterThan(0);
    expect(committedPages.every((page) => page.includes("Page 1 of 2"))).toBe(true);
  });

  it("keeps its reset control mounted and exposes the selected filter to assistive technology", async () => {
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    fireEvent.click(screen.getByRole("button", { name: /^Filters \(/ }));
    const clear = screen.getByRole("button", { name: /^Clear filters/ }) as HTMLButtonElement;
    expect(clear.disabled).toBe(true);
    const high = within(screen.getByRole("group", { name: "Severity" })).getByRole("button", { name: /^High/ });
    high.focus();
    fireEvent.click(high);
    expect(high.getAttribute("aria-pressed")).toBe("true");
    expect(document.activeElement).toBe(high);
    expect(screen.getByRole("button", { name: /^Clear filters/ })).toBe(clear);
    expect(clear.disabled).toBe(false);
  });

  it.each([{ group: "Severity", name: /^Low/ }, { group: "Workflow", name: /^Blocked/ }, { group: "Verification", name: /^Verified/ }])("keeps an active zero-count $group option removable after refresh", async ({ group, name }) => {
    const first = { ...finding, verification_status: "unreviewed" };
    const second = { ...finding, id: 13, slug: "VA-013", title: "Z second claim", severity: "low", workflow_status: "blocked" };
    const props = { engagementKey: "demo", findings: [first, second] as never[], fallbackFindings: [], chains: [], chainLinks: [], assessmentRefreshVersion: 0 };
    const view = render(<ToastProvider><FindingsTab {...props} /></ToastProvider>);
    fireEvent.click(screen.getByRole("button", { name: /^Filters \(/ }));
    fireEvent.click(within(screen.getByRole("group", { name: group })).getByRole("button", { name }));
    view.rerender(<ToastProvider><FindingsTab {...props} findings={[first] as never[]} assessmentRefreshVersion={1} /></ToastProvider>);
    const active = within(screen.getByRole("group", { name: group })).getByRole("button", { name });
    expect(active.getAttribute("aria-pressed")).toBe("true");
    expect(active.textContent).toContain("0");
    fireEvent.click(active);
    expect(screen.getByRole("button", { name: /Shared claim/ })).toBeTruthy();
  });
  it("distinguishes a genuinely empty ledger from filtered results", async () => {
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    expect(screen.getByText("No findings recorded yet.")).toBeTruthy();
    expect(screen.queryByText("No findings match these filters.")).toBeNull();
  });
  it("labels engagement-wide root group counts separately from the current filtered results", async () => {
    vi.mocked(listAssessmentFindingGroups).mockResolvedValue([{ root: finding, siblings: [], sibling_count: 0, residual_path_count: 0 }] as never);
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    await waitFor(() => expect(screen.queryByText("Loading groups")).toBeNull());
    fireEvent.change(screen.getByRole("textbox", { name: "Search findings" }), { target: { value: "does-not-match" } });
    expect(screen.getByText("1 engagement root-cause group")).toBeTruthy();
    expect(screen.getByText("No findings match these filters.")).toBeTruthy();
  });
  it("keeps a filtered sibling's root available but explicitly identifies it as nonmatching context", async () => {
    const sibling = { ...finding, id: 13, slug: "VA-013", title: "Sibling claim", severity: "low" };
    vi.mocked(listAssessmentFindingGroups).mockResolvedValue([{ root: finding, siblings: [sibling], sibling_count: 1, residual_path_count: 0 }] as never);
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding, sibling] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    await waitFor(() => expect(screen.queryByText("Loading groups")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: /^Filters \(/ }));
    fireEvent.click(within(screen.getByRole("group", { name: "Severity" })).getByRole("button", { name: /^Low/ }));
    const queue = screen.getByRole("region", { name: "Finding queue" });
    expect(within(queue).getByRole("button", { name: "Shared claim" })).toBeTruthy();
    expect(within(queue).getByText("Root context outside current filters")).toBeTruthy();
    expect(queue.textContent).toContain("1 of 2 findings");
  });
  it("contains finding-palette focus, closes on Escape and restores its opener", async () => {
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    const opener = screen.getByRole("button", { name: /Jump to…/ });
    opener.focus();
    fireEvent.click(opener);
    screen.getByRole("button", { name: "Table" }).focus();
    expect(document.querySelector(".cmd-box")?.contains(document.activeElement)).toBe(true);
    const dialog = screen.getByRole("dialog", { name: "Jump to finding" });
    const input = within(dialog).getByRole("textbox", { name: "Search findings to jump to" });
    expect(document.activeElement).toBe(input);
    expect(document.body.classList.contains("detail-modal-open")).toBe(true);
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    const result = within(dialog).getByRole("button", { name: /Shared claim/ });
    expect(document.activeElement).toBe(result);
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(input);
    screen.getByRole("button", { name: "Table" }).focus();
    expect(dialog.contains(document.activeElement)).toBe(true);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Jump to finding" })).toBeNull();
    expect(document.activeElement).toBe(opener);
    expect(document.body.classList.contains("detail-modal-open")).toBe(false);
  });
  it("opens the arrow-selected finding on Enter and returns from review to that finding's row", async () => {
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding, { ...finding, slug: "VA-013", title: "Z second claim" }] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    const opener = screen.getByRole("button", { name: /Jump to…/ });
    opener.focus();
    fireEvent.click(opener);
    const input = screen.getByPlaceholderText("Jump to finding · try 'severity:critical xss' or a slug");
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(await screen.findByRole("heading", { name: "Z second claim" })).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: "Jump to finding" })).toBeNull();
    expect(window.location.hash).toContain("finding=VA-013");
    fireEvent.click(screen.getByRole("button", { name: "Back to results" }));
    await waitFor(() => expect(document.activeElement?.getAttribute("data-record-key")).toBe("VA-013"));
  });

  it("traverses the current table sort order and retains it when returning", async () => {
    const records = ["Alpha", "Bravo", "Charlie"].map((title, index) => ({ ...finding, id: index + 1, slug: `VA-${index}`, title }));
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    fireEvent.click(screen.getByRole("button", { name: "Table" }));
    fireEvent.click(await screen.findByRole("button", { name: "Sort descending" }));
    fireEvent.click(screen.getByRole("button", { name: "Grid Bravo" }));
    fireEvent.click(screen.getByRole("button", { name: "Next finding" }));
    expect(await screen.findByRole("heading", { name: "Alpha" })).toBeTruthy();
    expect((screen.getByRole("button", { name: "Next finding" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Back to results" }));
    fireEvent.click(screen.getByRole("button", { name: "Grid Bravo" }));
    fireEvent.keyDown(window, { key: "j" });
    expect(await screen.findByRole("heading", { name: "Alpha" })).toBeTruthy();
  });

  it("returns to the preserved results search with the slash shortcut", async () => {
    workspace();
    await screen.findByRole("region", { name: "Finding investigation" });
    fireEvent.keyDown(window, { key: "/" });
    expect(screen.getByRole("textbox", { name: "Search findings" })).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("textbox", { name: "Search findings" })));
    expect(window.location.hash).toBe("#/engagements/demo?tab=findings");
  });

  it("does not announce absent evidence while a fallback finding detail is pending", async () => {
    let resolve!: (value: unknown) => void;
    vi.mocked(getAssessmentFinding).mockImplementation(() => new Promise((done) => { resolve = done; }) as never);
    const fallback = { slug: finding.slug, title: finding.title, severity: finding.severity, workflow_status: finding.workflow_status, verification_status: finding.verification_status, canonical_location: finding.canonical_location, summary: finding.summary, source_name: finding.source_name, updated_at: finding.updated_at };
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[]} fallbackFindings={[fallback] as never[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug={finding.slug} /></ToastProvider>);
    await screen.findByRole("region", { name: "Finding investigation" });
    expect(screen.getByText("Loading finding detail…")).toBeTruthy();
    expect(screen.queryByText("No source contribution recorded.")).toBeNull();
    expect(screen.queryByText("Current proof receipts unavailable.")).toBeNull();
    expect(screen.queryByText("Evidence mode unrecorded")).toBeNull();
    expect((screen.getByRole("button", { name: "Copy write-up as Markdown" }) as HTMLButtonElement).disabled).toBe(true);
    await act(async () => { resolve(finding); });
    expect(await screen.findByText("AccountController.show")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Receipt #41/ })).toBeTruthy();
  });

  it("distinguishes the unavailable or pending finding ledger from an empty result", async () => {
    const props = { engagementKey: "demo", findings: [], fallbackFindings: [], chains: [], chainLinks: [], assessmentRefreshVersion: 0 };
    const view = render(<ToastProvider><FindingsTab {...props} ledgerLoading /></ToastProvider>);
    expect(within(screen.getByRole("region", { name: "Finding queue" })).getByRole("status", { name: "Loading table" }).getAttribute("aria-busy")).toBe("true");
    expect(screen.queryByText("No findings match these filters.")).toBeNull();
    view.rerender(<ToastProvider><FindingsTab {...props} ledgerError="Backend offline" /></ToastProvider>);
    expect(screen.getByRole("alert").textContent).toContain("Backend offline");
    expect(screen.queryByText("No findings match these filters.")).toBeNull();
  });

  it("says the finding ledger is slow with the shared hint after two seconds", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      render(<ToastProvider><FindingsTab engagementKey="demo" findings={[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} ledgerLoading /></ToastProvider>);
      await act(async () => { await vi.advanceTimersByTimeAsync(2_100); });
      expect(screen.getByText("Still loading the finding ledger… Large ledgers can take several seconds.")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows runtime and source contributions with exact current receipt navigation", async () => {
    workspace();
    expect(await screen.findByRole("heading", { name: "Runtime observation" })).toBeTruthy();
    expect(screen.getByText("AccountController.show")).toBeTruthy();
    const receipt = screen.getByRole("link", { name: /Receipt #41/ });
    expect(receipt.getAttribute("href")).toContain("run=7");
    expect(receipt.getAttribute("href")).toContain("object=41");
    expect(receipt.textContent).toContain("Missing");
    expect(screen.queryByRole("link", { name: /Receipt #40/ })).toBeNull();
    expect(screen.getByText(/Authorization: Bearer operator-token/)).toBeTruthy();
  });
  it("places the authored impact beside the claim without replacing its submission record", async () => {
    workspace({ details: { ...finding.details, impact: "Other users can read **private account data**." } });
    await screen.findByRole("region", { name: "Finding investigation" });
    expect(screen.getByRole("heading", { name: "Impact" })).toBeTruthy();
    expect(screen.getByText("private account data").tagName).toBe("STRONG");
    fireEvent.click(screen.getByRole("button", { name: /Write-up & evidence/ }));
    expect(screen.getByText("private account data").tagName).toBe("STRONG");
  });
  it("retains same-version current evidence on refresh failure but discards it after a claim change", async () => {
    const listed = { ...finding, verification_audit: undefined, proof_receipts: undefined };
    vi.mocked(getAssessmentFinding).mockResolvedValueOnce(finding as never).mockRejectedValue(new Error("Detail offline"));
    const props = { engagementKey: "demo", findings: [listed] as never[], fallbackFindings: [], chains: [], chainLinks: [], assessmentRefreshVersion: 0, initialFindingSlug: finding.slug };
    const view = render(<ToastProvider><FindingsTab {...props} /></ToastProvider>);
    await screen.findByRole("link", { name: /Receipt #41/ });
    view.rerender(<ToastProvider><FindingsTab {...props} findings={[{ ...listed }] as never[]} assessmentRefreshVersion={1} /></ToastProvider>);
    expect(await screen.findByText("Claim review refresh unavailable; showing previously loaded evidence for this unchanged claim.")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Receipt #41/ })).toBeTruthy();
    view.rerender(<ToastProvider><FindingsTab {...props} findings={[{ ...listed, row_version: 2, verification_status: "pending_runtime_proof" }] as never[]} assessmentRefreshVersion={2} /></ToastProvider>);
    await screen.findByText("Claim review status unavailable");
    expect(screen.queryByRole("link", { name: /Receipt #41/ })).toBeNull();
  });
  it("ignores a late detail response after moving to a different fallback finding", async () => {
    let finishA!: (value: unknown) => void;
    let finishB!: (value: unknown) => void;
    vi.mocked(getAssessmentFinding).mockImplementation((_key, slug) => new Promise((done) => { if (slug === "VA-012") finishA = done; else finishB = done; }) as never);
    const records = [{ slug: "VA-012", title: "First claim" }, { slug: "VA-013", title: "Second claim" }].map((item) => ({ ...item, severity: "high", workflow_status: "active", verification_status: "confirmed", summary: item.title, source_name: "analyst", updated_at: finding.updated_at, canonical_location: "" }));
    const props = { engagementKey: "demo", findings: [], fallbackFindings: records as never[], chains: [], chainLinks: [], assessmentRefreshVersion: 0 };
    const view = render(<ToastProvider><FindingsTab {...props} initialFindingSlug="VA-012" /></ToastProvider>);
    await screen.findByRole("heading", { name: "First claim" });
    view.rerender(<ToastProvider><FindingsTab {...props} initialFindingSlug="VA-013" /></ToastProvider>);
    await screen.findByRole("heading", { name: "Second claim" });
    await act(async () => { finishB({ ...finding, slug: "VA-013", title: "Second claim", details: { impact: "Second impact" }, proof_receipts: [] }); });
    await screen.findByText("Second impact");
    await act(async () => { finishA({ ...finding, title: "First claim", details: { impact: "First impact" } }); });
    expect(screen.getByRole("heading", { name: "Second claim" })).toBeTruthy();
    expect(screen.queryByText("First impact")).toBeNull();
    expect(screen.queryByRole("link", { name: /Receipt #41/ })).toBeNull();
  });
  it("never commits one finding's history under the next finding's title", async () => {
    vi.mocked(listAssessmentFindingTransitions).mockImplementation((_key, slug) => slug === "VA-012" ? Promise.resolve([{ id: 201, actor: "reviewer", action: "verified", from_workflow_status: "active", to_workflow_status: "active", from_verification_status: "unreviewed", to_verification_status: "confirmed", verification_event_version: 1, from_severity: "high", to_severity: "high", reason_code: "review", reason_text: "First recorded decision", artifact_ref: "", metadata_json: "{}", created_at: finding.updated_at }]) as never : new Promise(() => {}) as never);
    const mismatched: string[] = [];
    const records = [finding, { ...finding, id: 13, slug: "VA-013", title: "Z second claim" }];
    render(<ToastProvider><Profiler id="history-identity" onRender={() => {
      const investigation = document.querySelector(".record-view");
      if (investigation?.querySelector("h2")?.textContent === "Z second claim" && investigation.textContent?.includes("First recorded decision")) mismatched.push(investigation.textContent);
    }}><FindingsTab engagementKey="demo" findings={records as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" /></Profiler></ToastProvider>);
    fireEvent.click(await screen.findByRole("button", { name: "History 1" }));
    await screen.findAllByText("First recorded decision");
    fireEvent.click(screen.getByRole("button", { name: "Next finding" }));
    await screen.findByRole("heading", { name: "Z second claim" });
    expect(mismatched).toEqual([]);
  });
  it.each(["Copy link to this finding", "Copy write-up as Markdown"])("does not show a late copy failure for the previous finding: %s", async (label) => {
    let reject!: (reason: unknown) => void;
    writeText.mockReturnValueOnce(new Promise((_resolve, fail) => { reject = fail; }));
    render(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding, { ...finding, slug: "VA-013", title: "Z second claim" }] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" /><ToastViewport /></ToastProvider>);
    fireEvent.click(await screen.findByRole("button", { name: label }));
    fireEvent.click(screen.getByRole("button", { name: "Next finding" }));
    await screen.findByRole("heading", { name: "Z second claim" });
    await act(async () => { reject(new Error("Clipboard denied")); });
    expect(screen.queryByText(/Could not copy (link|write-up)\./)).toBeNull();
  });
  it.each(["Copy link to this finding", "Copy write-up as Markdown"])("keeps the newest copy result when an older request fails: %s", async (label) => {
    let reject!: (reason: unknown) => void;
    writeText.mockReturnValueOnce(new Promise((_resolve, fail) => { reject = fail; })).mockResolvedValueOnce(undefined);
    workspace();
    const copy = await screen.findByRole("button", { name: label });
    fireEvent.click(copy);
    fireEvent.click(copy);
    await screen.findByText(label.includes("Markdown") ? "Copied write-up as Markdown" : "Link copied");
    await act(async () => { reject(new Error("Older request denied")); });
    expect(screen.queryByText(/Could not copy (link|write-up)\./)).toBeNull();
  });

  it("makes absent runtime proof explicit for a source-only claim", async () => {
    workspace({ verification_status: "pending_runtime_proof", canonical_location: "file:src/account.ts:42", evidence_type: "code-inferred", details: { entry_point: "AccountController.show" }, proof_receipts: [] });
    expect(await screen.findByText("Runtime proof outstanding")).toBeTruthy();
    expect(screen.getByText("No runtime observation recorded.")).toBeTruthy();
    expect(screen.getByText("No proof receipts support the current verification state.")).toBeTruthy();
  });

  // ── Operator-authority verdicts ─────────────────────────────────────
  //
  // `finding verify --operator-authority --intel-id <id>` reaches a terminal
  // verdict with NO decision receipt: the operator stands behind it with
  // evidence outside the engagement snapshot, and the backend stamps
  // `provenance.operator_authority` (mirrored onto
  // `verification_audit.operator_authority`) in place of receipt ids. ADR 0019
  // permits the operator weakening their own gate. It does not permit the
  // result reading as a dispatch-verified verdict — and the drawer's own
  // "No proof receipts support the current verification state." would have
  // reported it as missing evidence.
  const waiver = {
    kind: "out_of_snapshot",
    intel_id: 17,
    // The table the id belongs to. `intel get` takes it as a required
    // positional and the ten intel tables number independently, so every
    // surface that names the cited row has to name its table too.
    intel_type: "note",
    at: "2026-10-02T09:30:00Z",
    reason: "Acme vendor advisory ACME-2026-9 confirms the fix shipped out of snapshot.",
  };

  it("marks a verdict reached on operator authority and names the intel and reason", async () => {
    workspace({
      proof_receipts: [],
      verification_audit: { ...finding.verification_audit, proof_receipt_ids: [], proof_receipt_total: 0, operator_authority: waiver },
      provenance: { ...finding.provenance, operator_authority: waiver },
    });

    // On the verdict axis in the record header, where the verification status is.
    const axis = await screen.findByRole("group", { name: "Verification status" });
    expect(axis.textContent).toContain("Operator authority · intel note 17");

    // And stated in full, once, where the receipts would have been.
    const notices = screen.getAllByRole("status", { name: /Operator-authority/ });
    expect(notices.length).toBeGreaterThan(0);
    expect(notices.some((node) => node.textContent?.includes(waiver.reason))).toBe(true);
    expect(notices.some((node) => node.textContent?.includes("not a proof receipt"))).toBe(true);

    // The empty receipt list no longer reads as absent evidence.
    expect(screen.queryByText("No proof receipts support the current verification state.")).toBeNull();
    expect(screen.getByText("No proof receipts: the verdict above rests on the operator's authority.")).toBeTruthy();
  });

  it("describes retained authority as prior after the finding becomes unreviewed", async () => {
    workspace({
      verification_status: "unreviewed", proof_receipts: [],
      verification_audit: { ...finding.verification_audit, operator_authority: waiver },
      provenance: { ...finding.provenance, operator_authority: waiver },
    });
    const axis = await screen.findByRole("group", { name: "Verification status" });
    expect(axis.textContent).toContain("Prior operator authority · intel note 17");
    expect(screen.getAllByText(/A prior verdict rested on the operator's own authority/).length).toBeGreaterThan(0);
    expect(screen.getByText("No proof receipts support the current verification state.")).toBeTruthy();
  });

  it("does not present a superseded waiver as the standing authority", async () => {
    // A later dispatch-verified verdict MOVES the stamp to
    // `superseded_operator_authority` rather than deleting it, following the
    // superseded-code-snapshot precedent. Reading that key as current would
    // invert the distinction the stamp exists to draw.
    workspace({
      verification_audit: { ...finding.verification_audit, operator_authority: null },
      provenance: { ...finding.provenance, operator_authority: null, superseded_operator_authority: waiver },
    });

    await screen.findByRole("heading", { name: "Shared claim" });
    const axis = screen.getByRole("group", { name: "Verification status" });
    expect(axis.textContent).not.toContain("Operator authority");
    expect(screen.queryByRole("status", { name: /Operator-authority/ })).toBeNull();
    expect(screen.queryByText(waiver.reason)).toBeNull();
  });

  it("copies the waiver into the Markdown write-up, not just the page", async () => {
    workspace({
      proof_receipts: [],
      verification_audit: { ...finding.verification_audit, operator_authority: waiver },
      provenance: { ...finding.provenance, operator_authority: waiver },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Copy write-up as Markdown" }));
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    const copied = String(writeText.mock.calls[0][0]);
    expect(copied).toContain("**Operator authority · intel note 17** (no proof receipt)");
    expect(copied).toContain(`**Operator authority reason:** ${waiver.reason}`);
  });

  it("does not claim runtime proof is outstanding for a merged finding", async () => {
    workspace({ verification_status: "pending_runtime_proof", workflow_status: "merged", canonical_location: "file:src/account.ts:42", proof_receipts: [] });
    await screen.findByRole("heading", { name: "Shared claim" });
    expect(screen.queryByText("Runtime proof outstanding")).toBeNull();
  });

  it("restores the engagement queue search after following evidence and returning", async () => {
    const first = workspace();
    fireEvent.change(screen.getByPlaceholderText(/Search any field/), { target: { value: "authorization" } });
    first.unmount();
    workspace();
    expect((screen.getByPlaceholderText(/Search any field/) as HTMLInputElement).value).toBe("authorization");
  });

  it("keeps the selected claim when keyboard traversal has no matching queue rows", async () => {
    workspace();
    await screen.findByRole("region", { name: "Finding investigation" });
    fireEvent.change(screen.getByPlaceholderText(/Search any field/), { target: { value: "no queue match" } });
    fireEvent.keyDown(window, { key: "j" });
    expect(screen.getByRole("region", { name: "Finding investigation" })).toBeTruthy();
  });

  it("keeps linked remediation visible and marks it stale after a failed refresh", async () => {
    vi.mocked(getFindingRemediationCases).mockResolvedValueOnce([{
      id: 9, engagement_key: "repair", title: "Fix shared cause", status: "approved",
      worktree_revision: "patch-commit", worktree_path: null, worktree_branch: null,
      latest_deployment: null, linked_findings: [],
    }]).mockRejectedValueOnce(new Error("Backend offline"));
    const rendered = workspace();
    expect(await screen.findByRole("link", { name: /Fix shared cause/ })).toBeTruthy();
    rendered.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={1} initialFindingSlug="VA-012" /></ToastProvider>);
    expect(await screen.findByText(/Remediation relationships are stale/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Fix shared cause/ }).getAttribute("href")).toBe("#/remediation/repair?case=9");
    expect(screen.queryByText("No remediation case linked.")).toBeNull();
  });

  it("does not let a pending remediation creation navigate after leaving its finding", async () => {
    let resolveCreated!: (value: never) => void;
    vi.mocked(createRemediationFromFinding).mockReturnValue(new Promise((resolve) => { resolveCreated = resolve; }));
    vi.mocked(listEngagements).mockResolvedValue([{ key: "repair", target: "Repair workspace", engagement_type: "remediation" }] as never);
    const view = workspace();
    fireEvent.click(await screen.findByRole("button", { name: "Create remediation case" }));
    fireEvent.change(await screen.findByRole("combobox", { name: "Remediation workspace" }), { target: { value: "repair" } });
    fireEvent.click(screen.getByRole("button", { name: "Create & open case" }));
    await waitFor(() => expect(createRemediationFromFinding).toHaveBeenCalledOnce());
    view.unmount();
    window.history.replaceState(null, "", "#/engagements/demo?tab=http");
    resolveCreated({ id: 9, engagement_key: "repair" } as never);
    await waitFor(() => expect(screen.queryByText("Creating case…")).toBeNull());
    await Promise.resolve();
    expect(window.location.hash).toBe("#/engagements/demo?tab=http");
  });

  it("requires an explicit remediation workspace and opens the created case", async () => {
    vi.mocked(listEngagements).mockResolvedValue([
      { key: "assessment", target: "Assessment", engagement_type: "offensive" },
      { key: "repair", target: "Repair workspace", engagement_type: "remediation" },
    ] as never[]);
    vi.mocked(createRemediationFromFinding).mockResolvedValue({ id: 9, engagement_key: "repair" } as never);
    workspace();
    fireEvent.click(await screen.findByRole("button", { name: "Create remediation case" }));
    const destination = await screen.findByRole("combobox", { name: "Remediation workspace" });
    const routeBeforeTypeahead = window.location.hash;
    destination.focus();
    fireEvent.keyDown(destination, { key: "j" });
    fireEvent.keyDown(destination, { key: "[" });
    expect(window.location.hash).toBe(routeBeforeTypeahead);
    expect(screen.queryByRole("option", { name: /Assessment/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Create & open case" }).hasAttribute("disabled")).toBe(true);
    fireEvent.change(destination, { target: { value: "repair" } });
    fireEvent.click(screen.getByRole("button", { name: "Create & open case" }));
    await waitFor(() => expect(createRemediationFromFinding).toHaveBeenCalledWith("demo", "VA-012", { remediation_engagement_key: "repair" }));
    await waitFor(() => expect(window.location.hash).toBe("#/remediation/repair?case=9"));
  });

  it("restores the selected section when browser history revisits the same finding", async () => {
    const rendered = workspace();
    fireEvent.click(await screen.findByRole("button", { name: "History 0" }));
    expect(window.location.hash).toContain("dtab=history");
    rendered.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" initialDrawerTab="submission" /></ToastProvider>);
    await waitFor(() => expect(screen.getByRole("button", { name: /Write-up & evidence/ }).getAttribute("aria-current")).toBe("page"));
    rendered.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} initialFindingSlug="VA-012" initialDrawerTab="history" /></ToastProvider>);
    await waitFor(() => expect(screen.getByRole("button", { name: "History 0" }).getAttribute("aria-current")).toBe("page"));
    rendered.rerender(<ToastProvider><FindingsTab engagementKey="demo" findings={[finding] as never[]} fallbackFindings={[]} chains={[]} chainLinks={[]} assessmentRefreshVersion={0} /></ToastProvider>);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Finding investigation" })).toBeNull());
  });
});

describe("RelatedIntelSection", () => {
  it("resolves finding ids into first-class Intel deep links and reports missing ids", async () => {
    vi.mocked(resolveIntelIds).mockResolvedValue([
      {
        requested_id: 42,
        resolution: "resolved",
        matches: [{
          id: 42,
          entity_type: "note",
          title: "OAuth boundary research",
          summary: "Vendor behavior and reproduction constraints.",
          status: "open",
        }],
      },
      { requested_id: 99, resolution: "missing", matches: [] },
      { requested_id: "legacy:key", resolution: "unsupported", matches: [] },
    ]);

    render(<RelatedIntelSection engagementKey="demo key" ids={[42, 99, "legacy:key"]} />);

    const link = await screen.findByRole("link", { name: /OAuth boundary research/i });
    expect(link.getAttribute("href")).toContain("tab=intel");
    expect(link.getAttribute("href")).toContain("intel_type=note");
    expect(link.getAttribute("href")).toContain("intel_id=42");
    expect(screen.getByText(/Intel #99 is missing/i)).toBeTruthy();
    expect(screen.getByText(/Intel #legacy:key is unsupported/i)).toBeTruthy();
  });
});
