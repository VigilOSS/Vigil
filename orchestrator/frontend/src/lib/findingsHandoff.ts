import { compareSeverity, severityLabel, type FindingSeverity } from "../components/ui/SeverityTag";
import { statusLabel } from "../components/ui/statusTones";
import type { AssessmentFindingSummary, Engagement } from "./api";
import { operatorAuthorityOf, operatorAuthoritySentence, RETIRED_WORKFLOWS } from "./findingWorkflow";

export function renderFindingsHandoff(
  engagement: Pick<Engagement, "key" | "target">,
  ledger: AssessmentFindingSummary[],
  minimumSeverity: FindingSeverity,
  generatedAt: string,
): string {
  const findings = ledger
    .filter((finding) => !RETIRED_WORKFLOWS.has(finding.workflow_status)
      && compareSeverity(finding.severity, minimumSeverity) <= 0)
    .sort((a, b) => compareSeverity(a.severity, b.severity) || a.slug.localeCompare(b.slug));

  // Write all ledger content as text, including summaries and locations.
  const report = document.implementation.createHTMLDocument("Findings handoff");
  report.documentElement.lang = "en";
  const charset = report.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  report.head.prepend(charset);
  const style = report.createElement("style");
  style.textContent = [
    "body { margin: 2rem auto; max-width: 50rem; padding: 0 1rem; font: 1rem/1.5 system-ui, sans-serif; overflow-wrap: anywhere; }",
    "article { border-top: 1px solid #a8a8a8; padding: 0.75rem 0; }",
    "h1, h2, p { margin: 0 0 0.75rem; }",
    "h2 { font-size: 1.15rem; break-after: avoid; }",
    "p { white-space: pre-wrap; }",
  ].join("\n");
  report.head.append(style);

  function addText(parent: HTMLElement, tag: "h1" | "h2" | "p", text: string) {
    const node = report.createElement(tag);
    node.textContent = text;
    parent.append(node);
  }

  addText(report.body, "h1", "Findings handoff");
  addText(report.body, "p", `${engagement.target} · ${engagement.key}`);
  addText(report.body, "p", `Snapshot taken ${generatedAt}\nMinimum severity: ${severityLabel(minimumSeverity)}\n${findings.length} ${findings.length === 1 ? "finding" : "findings"}`);
  if (findings.length === 0) addText(report.body, "p", "No current findings meet the selected minimum severity.");

  for (const finding of findings) {
    const section = report.createElement("article");
    report.body.append(section);
    addText(section, "h2", `${finding.slug} · ${finding.title}`);
    addText(section, "p", [
      `Severity: ${severityLabel(finding.severity)}`,
      `Workflow: ${statusLabel("finding-workflow", finding.workflow_status)}`,
      `Verification: ${statusLabel("finding-verification", finding.verification_status)}`,
    ].join(" · "));
    if (finding.canonical_location) addText(section, "p", `Location: ${finding.canonical_location}`);
    if (finding.summary) addText(section, "p", finding.summary);
    const authority = operatorAuthorityOf(finding);
    if (authority) {
      addText(section, "p", operatorAuthoritySentence(authority, finding.verification_status));
      if (authority.reason) addText(section, "p", authority.reason);
    }
  }

  return `<!doctype html>\n${report.documentElement.outerHTML}`;
}
