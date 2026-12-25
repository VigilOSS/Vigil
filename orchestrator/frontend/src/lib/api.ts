import type { AuditBlocker, AuditPage, RunAuditSection, RunComparison } from "./runAudit";
export type { AuditBlocker, AuditPage, RunAuditSection, RunComparison } from "./runAudit";

export type Engagement = {
  id: number;
  key: string;
  engagement_type?: string | null;
  target: string;
  status: string;
  engagement_root: string;
  current_phase: string;
  code_phase?: string | null;
  track_state?: Record<string, { phase: string; complete: boolean; repair_required?: boolean }>;
  aggregate_complete?: boolean;
  exploit_policy: string;
  exploit_review_state: string;
  approved_targets: string[];
  created_at: string;
  updated_at: string;
  session_count: number;
};

export type SurfaceStatus =
  | "discovered"
  | "covered"
  | "not_applicable"
  | "deferred"
  | "partially-covered"
  | "administratively-closed";

export type AssessmentSurface = {
  id: number;
  surface_type: string;
  target_descriptor: string;
  source_name: string;
  rationale: string;
  evidence_ref: string;
  status: SurfaceStatus;
  followup_condition?: string;
  created_at: string;
  updated_at: string;
  /** The server's one open-surface rule: anything except covered and not applicable. */
  open: boolean;
  vendor_saas?: boolean;
  // The ARCHITECTURE axis, orthogonal to `surface_type`'s security meaning: how
  // the host framework discovers and runs the code. Empty for an ordinary
  // target-facing web surface, which is why it is optional here. Mirrors the
  // backend `SurfaceRecordRequest.framework_registration` literal set
  // (app/api/assessment.py) and agent/scripts/assess/lib/contracts.py.
  framework_registration?: string;
};

export type VendorSaasPendingDecision = {
  host: string;
  vendor: string;
};

export type EgressStatus = {
  blocked_pct: number;
  pattern: string;
  samples_total?: number;
  samples_blocked?: number;
  checked_at?: string | null;
};

export type AssessmentFinding = {
  slug: string;
  title: string;
  severity: string;
  workflow_status: string;
  // External-program submission state, ORTHOGONAL to workflow_status: a finding
  // can be workflow_status=reported AND submission_status=accepted at once.
  // One of: none (default) | submitted | accepted | needs_info | rejected |
  // duplicate. Typed as string to match workflow_status above.
  submission_status: string;
  verification_status: string;
  canonical_location: string;
  summary: string;
  source_name: string;
  updated_at: string;
};

export type FindingPocRequest = {
  method?: string;
  url?: string;
  headers?: Record<string, string> | string;
  body?: string;
};

export type FindingPocResponse = {
  status?: number | string;
  headers?: Record<string, string> | string;
  /** The recorded response body, as the finding contract names it (`finding_details.py` `poc_response`). */
  body_excerpt?: string;
  /** The same evidence on a record that carries it under this key. */
  body?: string;
};

export type FindingReference = string | { url?: string; title?: string; id?: string };

/**
 * The operator's own authority behind a terminal verdict, in place of a proof
 * receipt.
 *
 * `finding verify --operator-authority --intel-id <id>` stamps it. ADR 0019
 * lets the operator weaken a gate over their own engagement, but the verdict
 * it produced rests on evidence that is NOT in the engagement snapshot and has
 * no decision receipt behind it — so every view that renders a verdict has to
 * say so. `reason` is operator-authored free text, and `intel_id` with
 * `intel_type` together name the intel row the waiver cited: `intel get` takes
 * the type as a required positional over ten entity types whose ids are
 * allocated independently, so the id alone resolves to a different row in each
 * of them.
 */
export type FindingOperatorAuthority = {
  kind?: string;
  intel_id?: number;
  intel_type?: string;
  at?: string;
  reason?: string;
};

export type FindingProvenance = {
  agent_name?: string;
  artifact_ref?: string;
  captured_at?: string;
  evidence_quote?: string;
  code_snapshot?: {
    repo_id: number;
    repo_generation: number;
    source_manifest_digest: string;
  };
  // The authority behind the CURRENT verdict. Present on list rows as well as
  // point reads, which is why it — not `verification_audit` — is what the grid
  // and the clipboard can read.
  operator_authority?: FindingOperatorAuthority | null;
  // Where the stamp MOVES when a later dispatch-verified verdict replaces it
  // (the superseded-code-snapshot precedent). Declared so a reader cannot
  // mistake it for the live key: a superseded waiver is history, and showing it
  // as the current verdict's authority would be the inverse of the laundering
  // this stamp exists to prevent.
  superseded_operator_authority?: FindingOperatorAuthority | null;
  [key: string]: unknown;
};

export type FindingDetails = {
  // Core metadata already rendered today.
  discovered_by?: string;
  owasp_category?: string;
  cwe_id?: string;
  parameter?: string;
  request_method?: string;
  evidence?: string;
  kill_reason?: string;
  kill_check?: number;
  impact?: string;
  attack_scenario?: string;
  cvss_vector?: string;
  cvss_score?: number;
  remediation?: string;
  // Authored either as one block (the preferred shape — the author owns the
  // numbering, and other sections cite those numbers) or as a list of steps.
  // `toStringArray` in FindingsTab normalizes both before render.
  steps_to_reproduce?: string | string[];
  // Chain context panel.
  chain_required?: boolean;
  chain_rationale?: string;
  required_followup?: string | string[];
  block_reason?: string;
  unblock_requirements?: Record<string, unknown>;
  attempts_summary?: string;
  // Proof-of-concept panel.
  poc_code?: string;
  poc_language?: string;
  poc_request?: FindingPocRequest | string;
  poc_response?: FindingPocResponse | string;
  references?: FindingReference[];
  related_intel_ids?: Array<string | number>;
  // Code analysis panel.
  slot_type?: string;
  entry_point?: string;
  sink?: string;
  function?: string;
  source_anchor?: string;
  taint_path?: string | string[];
  guards_evaluated?: string | string[] | Record<string, unknown>;
  // Variant panel.
  variant_of?: string;
  original_pattern?: string;
  // Catch-all for any additional custom fields.
  [key: string]: unknown;
};

/**
 * Why a code finding's source binding is stale, from the generation inventories:
 * the cited file and its receipt anchors are byte-identical in the active
 * generation, one of them changed, the cited file was renamed or retired, or the
 * recorded binding names no verified earlier generation.
 */
export type CodeSnapshotStaleReason =
  | "cited_source_unchanged"
  | "cited_source_changed"
  | "cited_file_removed"
  | "binding_invalid";

export type AssessmentFindingDetail = AssessmentFinding & {
  id: number;
  engagement_id?: number;
  row_version: number;
  // Finding list/detail rows only; summary `top_findings` omit both.
  created_at?: string;
  last_seen_at?: string;
  // Newest transition-ledger entry (list and point reads); null when the
  // finding has no ledger rows. "Changed" means this, never updated_at.
  last_transition_at?: string | null;
  last_transition_action?: string | null;
  last_transition_actor?: string | null;
  status_reason?: string;
  merged_into_finding_id?: number | null;
  code_snapshot_attestation_status?: string;
  // Current runtime proof plan; untrusted verifier-authored text.
  next_test?: ProofNextTest | null;
  evidence_ref: string;
  evidence_artifact_id?: number | null;
  notes: string;
  defect_family: string;
  root_cause_key: string;
  auth_context: string;
  // The backend returns these PARSED, under the same names the writer used.
  // There is no `details_json` / `provenance_json` string twin: emitting both
  // would leave every reader guessing which one is authoritative.
  details: FindingDetails;
  provenance: FindingProvenance;
  source_repository_name?: string | null;
  code_snapshot_status?: "current" | "stale" | "unbound" | "not_applicable";
  /** Why a stale finding is stale (`finding_snapshots.py` CODE_SNAPSHOT_STALE_REASONS); null unless stale. */
  code_snapshot_stale_reason?: CodeSnapshotStaleReason | null;
  code_snapshot_status_before?: string;
  submission_platform?: string;
  submission_ref?: string;
  submission_url?: string;
  merged_into_slug?: string | null;
  verification_audit?: AssessmentVerificationAudit;
  evidence_type?: string | null;
  proof_receipts?: AssessmentProofReceipt[];
};

export type AssessmentProofReceipt = {
  id: number;
  run_id: number;
  evidence_kind: string;
  evidence_health: string;
  created_at: string;
  evidence_ref?: string | null;
  evidence_sha256?: string | null;
  producer_dispatch_id?: number | null;
  source_read_id?: number | null;
  command_run_id?: number | null;
  artifact_id?: number | null;
  request_variant_id?: number | null;
  http_exchange_id?: number | null;
  oob_probe_id?: number | null;
  oob_event_id?: number | null;
};

export type SubmissionVersion = {
  id: number;
  finding_id: number;
  version_number: number;
  status: "complete";
  platform: "bugcrowd" | "hackerone" | "direct" | "ghsa";
  package_format: "markdown" | "zip";
  actor_surface: "vigil-assess" | "web-ui";
  relative_path: string;
  media_type: string;
  size_bytes: number;
  sha256: string;
  submission_sha256: string;
  source_finding_row_version: number;
  source_finding_updated_at: string;
  attachment_ids: number[];
  attachment_count: number;
  artifact_id: number | null;
  created_at: string;
  completed_at: string | null;
  stale: boolean;
  idempotent_replay: boolean;
  failure_reason?: string;
  // `{}` for markdown packages; the archive manifest for zip packages.
  manifest?: SubmissionPackageManifest | Record<string, never>;
  sources?: SubmissionVersionSources;
};

export type SubmissionPackageAttachment = {
  artifact_id: number;
  archive_path: string;
  original_relative_path: string;
  media_type: string;
  size_bytes: number;
  sha256: string;
};

export type SubmissionPackageManifest = {
  schema: string;
  finding_slug: string;
  submission_sha256: string;
  attachments: SubmissionPackageAttachment[];
};

// Exact inputs the immutable version was built from.
export type SubmissionVersionSources = {
  finding: {
    id: number;
    slug: string;
    row_version: number;
    updated_at: string;
    workflow_status: string;
    verification_status: string;
  };
  workspace: {
    artifact_id: number;
    submission_path: string;
    submission_sha256: string;
    external_body_sha256?: string;
    context_path: string;
    context_sha256: string;
  };
  attachments: SubmissionPackageAttachment[];
};

export type SubmissionAttachmentPage = {
  offset: number;
  limit: number;
  returned: number;
  total: number;
  has_more: boolean;
  next_offset: number | null;
};

export type SubmissionOrphanPage = {
  limit: number;
  returned: number;
  has_more: boolean;
  next_after: string | null;
};

export type SubmissionPendingVersion = {
  id: number;
  finding_slug: string;
  version_number: number;
  status: "staging" | "failed";
  failure_reason: string;
  staging_relative_path: string;
  relative_path: string;
};

export type SubmissionExportInput = {
  platform: "bugcrowd" | "hackerone" | "direct" | "ghsa";
  submission_path: string;
  context_path: string;
  attachment_ids: number[];
  actor_surface: "vigil-assess" | "web-ui";
};

export type SubmissionRecoveryResult = {
  actor_surface: "vigil-assess" | "web-ui";
  recovered_version_ids: number[];
  failed_version_ids: number[];
  failed_versions: SubmissionPendingVersion[];
  failed_versions_page: SubmissionAttachmentPage;
  orphaned_staging_paths: string[];
  orphaned_staging_page: SubmissionOrphanPage;
};

export type AssessmentFindingCounterCheck = {
  id: number;
  transition_id: number;
  verifier_dispatch_id: number;
  method: string;
  expected_result: string;
  observed_result: string;
  falsified_claim: string;
  completed: boolean;
  proof_receipt_ids: number[];
  created_at: string;
};

export type AssessmentFindingSeverityVariance = {
  id: number;
  transition_id: number;
  normal_band: string;
  chosen_severity: string;
  actor: string;
  reason: string;
  proof_receipt_id: number;
  created_at: string;
};

/**
 * Whether a finding's severity sits outside the band its CVSS score maps to,
 * and what settles that (the finding point read; the rule report readiness
 * applies). `current_variance_id` is the variance on the current
 * verification; `explained` is true when that variance records this band and
 * severity, or an operator-authority verdict stands behind it.
 */
export type AssessmentFindingSeverityBand = {
  /** The band the CVSS score maps to; null without a score. */
  cvss_band: string | null;
  departs: boolean;
  current_variance_id: number | null;
  explained: boolean;
};

export type AssessmentVerificationAudit = {
  proof_receipt_ids: number[];
  proof_receipt_total: number;
  counter_checks: AssessmentFindingCounterCheck[];
  counter_check_total: number;
  severity_variances: AssessmentFindingSeverityVariance[];
  severity_variance_total: number;
  // Stamped by the point read; absent on the per-transition projection.
  severity_band?: AssessmentFindingSeverityBand;
  claim_review_pending?: boolean;
  claim_transition_id?: number | null;
  current_claim_sha256?: string;
  claim_digest_version?: number;
  record_limit: number;
  truncated: boolean;
  // Stamped beside the receipts by the point read, because an operator-authority
  // verdict has NO receipts at all — and an empty receipt list must not read as
  // "nobody recorded the evidence". Absent on the per-transition projection,
  // whose authority travels in `metadata_json.operator_authority` instead.
  operator_authority?: FindingOperatorAuthority | null;
};

/** What a finding write did to its verdict; the backend change policy owns it. */
export type FindingVerificationEffect = "keep" | "claim_review" | "invalidate";

/**
 * `metadata.change_policy` on a finding transition: the classified effect, what it
 * did to the stored verdict (`outcome`), and each changed axis with its effect.
 */
export type FindingChangePolicy = {
  version: number;
  effect: FindingVerificationEffect;
  outcome: FindingVerificationEffect;
  axes: { axis: string; effect: FindingVerificationEffect }[];
};

/** Verdict fields on finding patch, merge, relocate and link responses. */
export type FindingVerdictEffect = {
  verification_effect: FindingVerificationEffect;
  verification_invalidated: boolean;
  changed_axes: string[];
};

export type AssessmentConfirmCheck = {
  method: string;
  attempted_falsification: string;
  expected_result: string;
  observed_result: string;
  completed: boolean;
  proof_receipt_ids: number[];
};

export type AssessmentFindingTransition = {
  id: number;
  actor: string;
  action: string;
  from_workflow_status: string | null;
  to_workflow_status: string;
  from_verification_status: string | null;
  to_verification_status: string;
  verification_event_version: number;
  from_severity: string | null;
  to_severity: string;
  from_canonical_location?: string | null;
  to_canonical_location?: string | null;
  details_before_json?: string | null;
  details_after_json?: string | null;
  notes_before_json?: string | null;
  notes_after_json?: string | null;
  reason_code: string;
  reason_text: string;
  artifact_ref: string;
  metadata_json: string;
  created_at: string;
  verification_audit: AssessmentVerificationAudit;
};

export type AssessmentFindingTransitionSummary = Pick<
  AssessmentFindingTransition,
  | "id"
  | "actor"
  | "action"
  | "from_workflow_status"
  | "to_workflow_status"
  | "from_verification_status"
  | "to_verification_status"
  | "verification_event_version"
  | "from_severity"
  | "to_severity"
  | "from_canonical_location"
  | "to_canonical_location"
  | "reason_code"
  | "created_at"
> & {
  reason_preview: string;
  reason_word_count: number;
  reason_truncated: boolean;
  has_snapshot: boolean;
  operator_authority?: FindingOperatorAuthority | null;
};

export type AssessmentFindingLink = {
  id: number;
  finding_slug: string;
  link_kind: string;
  target_kind: string;
  target_id?: number | null;
  target_ref: string;
  notes: string;
  provenance_json?: string;
  updated_at: string;
};

export type AssessmentFindingGroupMember = AssessmentFindingDetail & {
  root_cause_slug?: string;
  root_cause_note?: string;
  root_cause_effect?: "eliminates_finding" | "eliminates_attack_path";
  sibling_order?: number | null;
  root_cause_link_id?: number;
};

export type AssessmentFindingGroup = {
  root: AssessmentFindingDetail;
  siblings: AssessmentFindingGroupMember[];
  sibling_count: number;
  residual_path_count: number;
  highest_severity: string;
};

/**
 * One report-readiness item.
 *
 * `severity` is the gating class the backend stamps on every item as it leaves
 * `report_readiness` — `block` refuses a final export, `advisory` never does.
 * The payload also separates `blockers` from `advisories`, but the ITEM is what
 * gets copied into a handoff or grepped out of a log, and it arrives at its
 * reader with the split long gone: `missing_cited_markdown_artifact` never
 * gates while `finding_evidence_missing_artifact` always does, and both
 * describe a cited artifact that is absent.
 */
export type ReportReadinessItem = {
  kind: string;
  slug?: string;
  slugs?: string[];
  detail?: string;
  severity?: "block" | "advisory";
};

export type ReportReadinessBlocker = ReportReadinessItem;

export type PerHostOutcome = {
  met: boolean;
  evidence: string[];
  deferred: boolean;
  // `waf_tier` only: whether a WAF fronts the host, apart from whether the
  // tier was measured. A measured negative is met with no WAF; null is a host
  // nothing measured.
  waf_detected?: boolean | null;
  // `waf_tier` only: WAF vendor intel exists that names no host. It measures
  // no host, so an unmeasured host stays unknown.
  engagement_waf_intel?: boolean;
};

/** A tech-component row whose `provenance.waf` is not a structured WAF measurement, so it closes no host's WAF tier. */
export type IgnoredWafMeasurement = { intel_id: number; problem: string | null };

/** A stored scope.json entry no scope consumer can match, with the parser's reason. */
export type UnsupportedScopeEntry = { list: "hosts" | "out_of_scope"; entry: string; problem: string };

export type PerHostEngagementSignals = {
  waf_intel_count?: number;
  /** Tech-component rows carrying a valid structured measurement (`provenance.waf`). */
  waf_measurement_count?: number;
  waf_measurements_ignored?: IgnoredWafMeasurement[];
  tech_scan_intel_count?: number;
  osint_intel_total?: number;
  unsupported_scope_entries?: UnsupportedScopeEntry[];
};

export type PerHostCoverageDeferral = {
  id: number;
  kind: string;
  payload: Record<string, unknown>;
  created_at?: string | null;
};

export type PerHostCoverageHost = {
  host: string;
  outcomes: Record<string, PerHostOutcome>;
  unmet_objectives: string[];
  deferred_objectives: string[];
  deferrals: PerHostCoverageDeferral[];
};

export type PerHostCoverage = {
  objectives: string[];
  hosts: PerHostCoverageHost[];
  engagement_signals: PerHostEngagementSignals;
  // P1#3 — raw scope.json `hosts` entries (bare host / url / wildcard
  // forms preserved). Used by the Readiness panel to render a
  // scope-literals-only toggle. Empty list = backend has no scope.json
  // or the engagement is pre-migration.
  scope_hosts?: string[];
};

// The report gate's coverage blocker relays the surface coverage check.
export type ReportReadinessCoverage = {
  blocker_count?: number;
  unresolved_surfaces?: unknown[];
  partially_covered_surfaces?: unknown[];
  high_risk_deferred_surfaces?: unknown[];
  // Advisory: open surfaces sharing a host with a reportable finding but not linked to one.
  finding_host_surfaces?: unknown[];
};

/**
 * Whether the registered report.md has a current independent QC review
 * (`report_readiness.report_qc_state`). `required` is whether report.md is
 * registered; an unregistered report owes no review. `status` is the standing
 * of the newest verdict against the registered bytes, and `issue` says, in
 * the gate's words, what completing the engagement would refuse.
 */
export type ReportQc = {
  required: boolean;
  status: "missing" | "current" | "stale" | "blocked";
  // The reviewer's verdict as recorded: only "pass" accepts the report.
  verdict: string | null;
  /** The registered report.md artifact and its bytes. */
  artifact_id: number | null;
  sha256: string | null;
  /** The bytes the verdict reviewed. */
  reviewed_sha256: string | null;
  decision_id: number | null;
  reviewer_dispatch_agent_id: string | null;
  writer_dispatch_agent_id: string | null;
  decided_at: string | null;
  issue: string;
};

export type ReportReadiness = {
  ready: boolean;
  blocker_count: number;
  blockers: ReportReadinessBlocker[];
  // Never gating, and never empty just because the gate passes: an advisory
  // quotes QA doubt about the engagement's own evidence. Declared so the
  // Overview panel can say how many stand rather than leaving the operator to
  // find them in the CLI.
  advisory_count?: number;
  advisories?: ReportReadinessItem[];
  coverage?: ReportReadinessCoverage;
  // C58 — backend embeds the C40 per-host coverage projection here so the
  // Readiness panel renders both Definition-of-Done gates and per-host
  // outcomes from one fetch.
  per_host_coverage?: PerHostCoverage;
  report_qc?: ReportQc;
};

export type AssessmentProbe = {
  result_status: string;
  attack_family: string;
  signal_type: string;
  agent_name: string;
  evidence_ref: string;
  created_at: string;
};

export type AssessmentCoverageGap = {
  status: string;
  input_slot: string;
  attack_family: string;
  auth_context: string;
  updated_at: string;
  method?: string;
  canonical_url?: string;
  service_endpoint?: string;
};

export type AssessmentAttackChain = {
  chain_key: string;
  title: string;
  status: string;
  severity: string;
  narrative: string;
  updated_at: string;
};

export type AssessmentAttackChainDetail = AssessmentAttackChain & {
  id: number;
  evidence_ref: string;
  evidence_artifact_id?: number | null;
};

export type AssessmentAttackChainLink = {
  id: number;
  chain_key: string;
  relation: string;
  entity_kind: string;
  entity_id: number | null;
  entity_ref: string;
  notes: string;
  updated_at: string;
};

export type AssessmentServiceGap = {
  endpoint: string;
  service: string;
  coverage_status: string;
  updated_at: string;
};

export type AssessmentSummary = {
  target_count: number;
  service_count: number;
  request_variant_count: number;
  request_observation_count: number;
  coverage_count: number;
  probe_count: number;
  finding_count: number;
  // Severity rollup over the same findings counted by finding_count
  // (merged/false_positive excluded), so the donut total equals finding_count.
  // Optional to tolerate older backend payloads that predate the field.
  finding_severities?: Record<string, number>;
  open_surface_count: number;
  credential_count: number;
  access_count: number;
  pivot_count: number;
  tunnel_count: number;
  blocked_technique_count: number;
  attack_chain_count: number;
  exploit_candidate_count: number;
  coverage_blocker_count: number;
  report_blocker_count: number;
  coverage_statuses: Record<string, number>;
  finding_workflow_statuses: Record<string, number>;
  finding_verification_statuses: Record<string, number>;
  /** Per bounded list (`top_findings`, `service_coverage_gaps`, …): its cap, whether it was cut, and the route that lists every row. */
  list_truncation?: Record<string, { limit: number; truncated: boolean; full_route: string }>;
  top_surfaces: AssessmentSurface[];
  top_findings: AssessmentFinding[];
  recent_probes: AssessmentProbe[];
  // Coverage items by last observed reachability of their target.
  coverage_by_reachability?: {
    total: number;
    reachable: number;
    blackholed: number;
    dead: number;
    unknown: number;
    unprobed: number;
  };
  open_coverage_items: AssessmentCoverageGap[];
  attack_chains: AssessmentAttackChain[];
  service_coverage_gaps: AssessmentServiceGap[];
  vendor_saas_hosts_pending_decision?: VendorSaasPendingDecision[];
  egress_status?: EgressStatus;
};

export type AssessmentRunLifecycleEvent = {
  id?: number;
  from_status?: string | null;
  to_status: string;
  actor?: string;
  reason?: string;
  created_at?: string;
  [key: string]: unknown;
};

export type AssessmentRunSeal = {
  requested_status?: string;
  effective_status?: string;
  counts?: Record<string, number>;
  blockers?: AuditBlocker[];
  [key: string]: unknown;
};

export type AssessmentRun = {
  id: number;
  engagement_id?: number;
  run_uuid: string;
  run_kind: "code" | "web" | "blue" | "shared";
  run_purpose?: string;
  status: string;
  target_identity?: Record<string, unknown>;
  source_generations?: Record<string, unknown>[];
  exclusions?: Record<string, unknown>[];
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  updated_at?: string;
  producer_dispatch_id?: number;
  producer_dispatch_agent_id?: string;
  producer_dispatch_agent_role?: string;
  requested_model?: string;
  actual_model?: string;
  requested_reasoning?: string;
  actual_reasoning?: string;
  launcher_effective_model?: string | null;
  launcher_effective_reasoning?: string | null;
  launcher_effective_source?: string | null;
  client_name?: string;
  requested_client?: string;
  launcher_effective_client?: string;
  provider_observed_client?: string;
  source_revision?: string;
  operator_instruction_path?: string;
  operator_instruction_sha256?: string;
  specialist_instruction_path?: string;
  specialist_instruction_sha256?: string;
  instruction_identity_status?: string;
  instructions_stale?: boolean | null;
  counts?: Record<string, number>;
  proof_health?: Record<string, number | string | boolean | null>;
  lifecycle_history?: AssessmentRunLifecycleEvent[];
  seal?: AssessmentRunSeal | null;
  blockers?: AuditBlocker[];
  seal_sha256?: string | null;
  finding_slugs?: string[];
  // Findings this run produced or touched (possibly empty).
  associated_finding_slugs?: string[];
  // Wall-clock seconds; null until both started_at and finished_at exist.
  elapsed_seconds?: number | null;
  warnings?: string[];
  resumed_from_run_id?: number | null;
  // What the producing dispatch was asked to do (intent, not evidence).
  producer_dispatch_task?: string;
  // Findings the producing dispatch was sent for (intent, not a citation).
  dispatch_finding_slugs?: string[];
  // Receipts by evidence kind across the run's recovery lineage.
  evidence_kind_counts?: Record<string, number>;
  // Proof-work items this run is recorded against.
  proof_work_ids?: number[];
};

export type AssessmentRunChild = {
  id?: number | string;
  [key: string]: unknown;
};

function appBaseUrl(): URL {
  const pathname = window.location.pathname.endsWith("/")
    ? window.location.pathname
    : `${window.location.pathname}/`;
  return new URL(pathname, window.location.origin);
}

function resolveAppUrl(path: string): string {
  const relativePath = path.replace(/^\/+/, "");
  return new URL(relativePath, appBaseUrl()).toString();
}

// FastAPI / Pydantic shape for a single 422 entry:
//   { loc: ["body", "payload", "reason"], msg: "Field required", type: "..." }
// We pretty-print these into a human-readable list rather than dumping
// the raw JSON, so operators hitting a backend validation error (e.g.
// the FU2 coverage_deferral validator) get an actionable message
// instead of an unreadable [object Object]-style blob.
type PydanticErrorEntry = {
  loc?: unknown;
  msg?: unknown;
  type?: unknown;
};

function isPydanticErrorList(value: unknown): value is PydanticErrorEntry[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every(
      (entry) =>
        entry !== null &&
        typeof entry === "object" &&
        "msg" in (entry as Record<string, unknown>),
    )
  );
}

function formatPydanticErrors(entries: PydanticErrorEntry[]): string {
  const lines = entries.map((entry) => {
    const locParts = Array.isArray(entry.loc)
      ? (entry.loc as unknown[])
          // The first segment is conventionally "body" / "query" / "path"
          // / "header" — useful when debugging but noise for end users.
          .filter((segment, idx) => idx > 0 || segment !== "body")
          .map((segment) => String(segment))
      : [];
    const path = locParts.length ? locParts.join(".") : "request";
    const msg = typeof entry.msg === "string" ? entry.msg : "validation error";
    return `${path}: ${msg}`;
  });
  return lines.join("\n");
}

// Error thrown by request() on a non-ok response. Extends Error (so existing
// `error instanceof Error` / `error.message` callers keep working unchanged)
// and additionally exposes the HTTP `status` and the parsed JSON `body`, so
// callers can branch on the numeric status instead of regexing the message.
export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;
  constructor(message: string, status: number, body: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.body = body;
  }
}

// Reads a non-ok response once, returning both the human-readable message and
// the parsed JSON body (or undefined if the body was empty / not JSON).
async function readError(response: Response): Promise<{ message: string; body: unknown }> {
  const text = await response.text();
  if (!text) {
    return { message: `Request failed: ${response.status}`, body: undefined };
  }

  try {
    const payload = JSON.parse(text) as { detail?: unknown };
    if (typeof payload.detail === "string") {
      return { message: payload.detail, body: payload };
    }
    if (isPydanticErrorList(payload.detail)) {
      return { message: formatPydanticErrors(payload.detail), body: payload };
    }
    return { message: text, body: payload };
  } catch {
    // Fall back to raw body.
  }

  return { message: text, body: undefined };
}

// Shared JSON request helper: resolves app-relative paths, sets the JSON
// content type for bodies, and throws ApiError on non-ok responses. Domain
// modules (lib/<domain>Api.ts) build their fetchers on this.
export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers ?? {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(resolveAppUrl(path), { ...init, headers });
  if (!response.ok) {
    const { message, body } = await readError(response);
    throw new ApiError(message, response.status, body);
  }
  return response.json() as Promise<T>;
}

/** The offset-paged list envelope the ledger page routes return. */
export type OffsetPage<T> = {
  total: number;
  offset: number;
  count: number;
  has_more: boolean;
  items: T[];
};

export function listEngagements() {
  return request<Engagement[]>("/engagements");
}

export function getEngagement(engagementKey: string) {
  return request<Engagement>(`/engagements/${engagementKey}`);
}

export type RemediationEvidence = {
  id: number;
  kind: string;
  method: string;
  environment: string | null;
  outcome?: string | null;
  command: string;
  observed: string;
  proved: string;
  artifact_path: string | null;
  artifact_sha256: string | null;
  created_at?: string;
  revision?: string | null;
  execution?: "executed" | "reasoned" | "unavailable" | null;
  executed_revision?: string | null;
  executed_directory?: string | null;
  tree_id?: string | null;
  scratch_proof_json?: string | null;
  shared_environment?: string | null;
  runtime_revision?: string | null;
};

export type RemediationCase = {
  id: number;
  source_type: string;
  source_key: string;
  external_provider?: string | null;
  external_key?: string | null;
  title: string;
  status: string;
  snapshot: Record<string, unknown>;
  linked_findings: LinkedRemediationFinding[];
  duplicate_hints: number[];
  duplicate_hint_details?: Array<{ case_id: number; reasons: string[] }>;
  worktree_path: string | null;
  worktree_branch?: string | null;
  worktree_revision: string | null;
  base_branch?: string | null;
  base_revision?: string | null;
  source_resolved?: boolean;
  review_policy?: Record<string, unknown> | null;
  verification_requirements?: {
    requirements: Array<{ kind: string; methods: string[]; outcome: string; revision: "current"; fix_paths?: string[]; execution: "executed" | "reasoned"; rationale: string; shared_environment?: string | null; runtime_identity_required?: boolean; browser_purpose?: "happy-path" | "bad-path" | "other" | null; legitimate_use_control?: boolean }>;
    alternatives_reason: string;
  } | null;
  verification_plan: string;
  baseline: Partial<RemediationBaseline>;
  release_plan: Partial<RemediationReleasePlan>;
  evidence: RemediationEvidence[];
  evidence_total?: number;
  history_total?: number;
  evidence_carries?: Array<{ evidence_id: number; from_revision: string; to_revision: string; tree_id: string }>;
  verification_matches?: Array<{ requirement_index: number; evidence_ids: number[]; missing: string | null }>;
  checks?: Array<{ name: string; command: string; evidence_ids: number[]; missing: string | null }>;
  pull_request?: { url: string; revision: string; branch: string; base_branch: string; review_digest: string; body_sha256: string; evidence_id: number; current: boolean } | null;
  environment_leases?: Array<{ token: string; environment: string; actor: string; revision: string; observed_revision: string | null; acquired_at: string; released_at: string | null; released_by: string | null }>;
  approvals: Array<Record<string, unknown>>;
  transitions: Array<Record<string, unknown>>;
  human_verifications: Array<{ id: number; deployment_id: number; actor: string; result: "passed" | "failed" | "blocked"; observed_revision: string; notes: string; created_at?: string }>;
  deployment: { environment: string; workflow: string; run_id: string; expected_revision: string; observed_revision: string } | null;
  approval_current: boolean;
  review_evidence_ready: boolean;
  review_evidence_missing: string[];
  review_digest: string;
};

export type RemediationBaseline = {
  outcome: "runtime_reproduced" | "code_test_confirmed" | "unreproduced";
  method: string;
  proved: string;
  owner_decision?: "proceed" | "pause" | null;
  owner_actor?: string | null;
  owner_reason?: string | null;
};

export type RemediationReleasePlan = {
  production_canary_decision: "required" | "not_required" | "defer";
  production_canary_rationale: string;
  safe_procedure: string;
  monitoring?: string;
};

export type LinkedRemediationFinding = {
  id: number;
  engagement_key: string;
  slug: string;
  title: string;
  severity: string;
  verification_status: string;
  root_cause_key: string | null;
};

export type RemediationCaseSummary = Pick<RemediationCase, "id" | "source_type" | "source_key" | "external_provider" | "external_key" | "title" | "status" | "linked_findings"> & {
  duplicate_hints: number[];
  duplicate_hint_details?: Array<{ case_id: number; reasons: string[] }>;
  worktree_revision?: string | null;
  baseline_outcome?: string | null;
  approval_recorded?: boolean;
};

export type FindingRemediationSummary = {
  id: number;
  engagement_key: string;
  title: string;
  status: string;
  worktree_path: string | null;
  worktree_branch: string | null;
  worktree_revision: string | null;
  latest_deployment: RemediationCase["deployment"];
  linked_findings: LinkedRemediationFinding[];
};

function remediationBase(engagementKey: string): string {
  return `/engagements/${encodeURIComponent(engagementKey)}/remediation`;
}

export function getFindingRemediationCases(engagementKey: string, slug: string) {
  return request<FindingRemediationSummary[]>(`${remediationBase(engagementKey)}/findings/${encodeURIComponent(slug)}/cases`);
}

export function createRemediationFromFinding(engagementKey: string, slug: string, input: { remediation_engagement_key: string; title?: string }) {
  return request<RemediationCase & { engagement_key: string }>(`${remediationBase(engagementKey)}/findings/${encodeURIComponent(slug)}/cases`, { method: "POST", body: JSON.stringify(input) });
}

export function listRemediationCases(engagementKey: string) {
  return request<RemediationCaseSummary[]>(`${remediationBase(engagementKey)}/cases`);
}

export function getRemediationCase(engagementKey: string, caseId: number) {
  return request<RemediationCase>(`${remediationBase(engagementKey)}/cases/${caseId}?evidence_limit=20&history_limit=20`);
}

export type RemediationPageResult<T> = { items: T[]; total: number; limit: number; offset: number };

export function getRemediationEvidencePage(engagementKey: string, caseId: number, offset: number) {
  return request<RemediationPageResult<RemediationEvidence>>(`${remediationBase(engagementKey)}/cases/${caseId}/evidence?limit=20&offset=${offset}`);
}

export function getRemediationEvidence(engagementKey: string, caseId: number, evidenceId: number) {
  return request<RemediationEvidence>(`${remediationBase(engagementKey)}/cases/${caseId}/evidence/${evidenceId}`);
}

export function getRemediationHistoryPage(engagementKey: string, caseId: number, offset: number) {
  return request<RemediationPageResult<Record<string, unknown>>>(`${remediationBase(engagementKey)}/cases/${caseId}/history?limit=20&offset=${offset}`);
}

export function getBackendReadiness() {
  return request<{ backend_runtime: { restart_required: boolean; changed_inputs: string[] } }>("/readyz");
}

export function updateRemediationFindings(engagementKey: string, caseId: number, findingIds: number[]) {
  return request<RemediationCase>(`${remediationBase(engagementKey)}/cases/${caseId}`, { method: "PATCH", body: JSON.stringify({ finding_ids: findingIds }) });
}

export type RemediationDiff = {
  text: string;
  truncated: boolean;
  bytes_total: number;
  base_revision: string;
  head_revision: string;
  review_digest: string;
};

export function getRemediationDiff(engagementKey: string, caseId: number) {
  return request<RemediationDiff>(`${remediationBase(engagementKey)}/cases/${caseId}/diff`);
}

export function updateRemediationVerificationPlan(engagementKey: string, caseId: number, verificationPlan: string) {
  return request<RemediationCase>(`${remediationBase(engagementKey)}/cases/${caseId}/verification-plan`, {
    method: "PATCH",
    body: JSON.stringify({ verification_plan: verificationPlan }),
  });
}

export function updateRemediationBaseline(engagementKey: string, caseId: number, baseline: RemediationBaseline) {
  return request<RemediationCase>(`${remediationBase(engagementKey)}/cases/${caseId}/baseline`, {
    method: "PATCH",
    body: JSON.stringify(baseline),
  });
}

export function updateRemediationReleasePlan(engagementKey: string, caseId: number, releasePlan: RemediationReleasePlan) {
  return request<RemediationCase>(`${remediationBase(engagementKey)}/cases/${caseId}/release-plan`, {
    method: "PATCH",
    body: JSON.stringify(releasePlan),
  });
}

export function approveRemediationCase(engagementKey: string, caseId: number, reviewer: string, expectedReviewDigest: string, approvalMethod: "ui" | "cli_instruction") {
  return request<{ id: number; reviewer: string; review_digest: string }>(`${remediationBase(engagementKey)}/cases/${caseId}/approve`, {
    method: "POST",
    body: JSON.stringify({ reviewer, expected_review_digest: expectedReviewDigest, approval_method: approvalMethod }),
  });
}

export type RemediationHumanVerificationInput = {
  actor: string;
  result: "passed" | "failed" | "blocked";
  observed_revision: string;
  notes: string;
};

export function recordRemediationHumanVerification(engagementKey: string, caseId: number, input: RemediationHumanVerificationInput) {
  return request<{ id: number; actor: string; result: RemediationHumanVerificationInput["result"]; observed_revision: string; notes: string }>(`${remediationBase(engagementKey)}/cases/${caseId}/human-verification`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function remediationEvidenceFileUrl(engagementKey: string, caseId: number, evidenceId: number): string {
  return resolveAppUrl(`${remediationBase(engagementKey)}/cases/${caseId}/evidence/${evidenceId}/file`);
}

// Read a bounded prefix on demand; render it as literal text, including HTML artifacts.
export async function readRemediationEvidenceText(engagementKey: string, caseId: number, evidenceId: number, signal: AbortSignal) {
  const response = await fetch(remediationEvidenceFileUrl(engagementKey, caseId, evidenceId), { signal });
  if (!response.ok) {
    const { message, body } = await readError(response);
    throw new ApiError(message, response.status, body);
  }
  if (!response.body) throw new Error("Evidence response has no readable body");
  const reader = response.body.getReader();
  const limit = 128 * 1024;
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return { text: text + decoder.decode(), truncated: false };
      const remaining = limit - bytes;
      text += decoder.decode(value.subarray(0, remaining), { stream: true });
      bytes += value.length;
      if (bytes > limit) {
        await reader.cancel();
        return { text: text + decoder.decode(), truncated: true };
      }
    }
  } finally { reader.releaseLock(); }
}

// ── Cross-engagement dashboard summary ──────────────────
// Mirrors DashboardSummaryResponse in orchestrator/backend/app/api/dashboard.py.
// Read-only aggregate across ALL engagements in the single DB. Optional on the
// caller side: an older backend without /dashboard/summary 404s, so the landing
// page must tolerate the fetch failing and hide the dashboard sections.

export type DashboardEngagementCounts = {
  total: number;
  by_status: Record<string, number>;
  by_type: Record<string, number>;
  by_phase: Record<string, number>;
};

export type DashboardFindingTotals = {
  total: number;
  by_severity: Record<string, number>;
};

export type DashboardEngagement = {
  key: string;
  target: string;
  status: string;
  current_phase: string;
  engagement_type: string | null;
  customer: string | null;
  updated_at: string;
  finding_count: number;
  finding_severities: Record<string, number>;
};

export type DashboardActivity = {
  id: number;
  engagement_key: string;
  actor_kind: string;
  actor_name: string;
  title: string;
  action: string;
  result: string;
  occurred_at: string;
  created_at: string;
};

export type DashboardSummary = {
  engagement_counts: DashboardEngagementCounts;
  finding_totals: DashboardFindingTotals;
  engagements: DashboardEngagement[];
  recent_activity: DashboardActivity[];
};

export function getDashboardSummary() {
  return request<DashboardSummary>("/dashboard/summary");
}

export function deleteEngagement(engagementKey: string) {
  const qs = new URLSearchParams({ confirm: engagementKey }).toString();
  return request<{ deleted: boolean; key: string; id: number }>(
    `/engagements/${encodeURIComponent(engagementKey)}?${qs}`,
    { method: "DELETE" },
  );
}

export function getAssessmentSummary(engagementKey: string) {
  return request<AssessmentSummary>(`/engagements/${engagementKey}/assessment/summary`);
}

function assessmentRunsPath(engagementKey: string): string {
  return `/engagements/${encodeURIComponent(engagementKey)}/assessment/assessment-runs`;
}

export function listAssessmentRuns(
  engagementKey: string,
  params: { limit?: number; offset?: number } = {},
) {
  const query = new URLSearchParams();
  if (params.limit != null) query.set("limit", String(params.limit));
  if (params.offset != null) query.set("offset", String(params.offset));
  const suffix = query.size ? `?${query.toString()}` : "";
  return request<AssessmentRun[]>(`${assessmentRunsPath(engagementKey)}${suffix}`);
}

export function getAssessmentRun(engagementKey: string, runId: number) {
  return request<AssessmentRun>(`${assessmentRunsPath(engagementKey)}/${runId}`);
}

export function listAssessmentRunChildren(
  engagementKey: string,
  runId: number,
  section: RunAuditSection,
  params: { limit?: number; offset?: number } = {},
) {
  const query = new URLSearchParams();
  if (params.limit != null) query.set("limit", String(params.limit));
  if (params.offset != null) query.set("offset", String(params.offset));
  const suffix = query.size ? `?${query.toString()}` : "";
  return request<AuditPage<AssessmentRunChild>>(
    `${assessmentRunsPath(engagementKey)}/${runId}/${section}${suffix}`,
  );
}

export function getAssessmentRunComparison(
  engagementKey: string,
  runId: number,
  baselineRunId?: number,
) {
  const query = new URLSearchParams();
  if (baselineRunId != null) query.set("baseline_run_id", String(baselineRunId));
  const suffix = query.size ? `?${query.toString()}` : "";
  return request<RunComparison>(
    `${assessmentRunsPath(engagementKey)}/${runId}/comparison${suffix}`,
  );
}

export function getReportReadiness(engagementKey: string) {
  return request<ReportReadiness>(`/engagements/${engagementKey}/assessment/report-readiness`);
}

export function listAssessmentSurfaces(
  engagementKey: string,
  params: { limit?: number; offset?: number } = {},
) {
  const query = new URLSearchParams();
  if (params.limit != null) query.set("limit", String(params.limit));
  if (params.offset != null) query.set("offset", String(params.offset));
  const qs = query.toString();
  return request<AssessmentSurface[]>(
    `/engagements/${engagementKey}/assessment/surfaces${qs ? `?${qs}` : ""}`,
  );
}

export type SurfaceRequestVariantLink = {
  id: number;
  engagement_id: number;
  surface_id: number;
  request_variant_id: number;
  relation: string;
  evidence_ref: string;
  created_at: string;
  updated_at: string;
};

export function listSurfaceRequestVariantLinks(engagementKey: string, surfaceId: number) {
  // Bounded bare list (default 1000). The Surfaces record renders the returned
  // array's own length as the surface's durable-variant count, so a capped
  // response would not merely hide rows — it would state a wrong total.
  return listAllPages<SurfaceRequestVariantLink>(
    `/engagements/${engagementKey}/assessment/surface-request-variant-links/by-surface/${surfaceId}`,
  );
}

export function listAssessmentFindings(engagementKey: string) {
  return request<AssessmentFindingDetail[]>(`/engagements/${engagementKey}/assessment/findings`);
}

/** A finding ledger row without its `details` payload (the list's bulk). */
export type AssessmentFindingSummary = Omit<AssessmentFindingDetail, "details">;

/** The finding ledger's rows without `details`, for views that list findings but never read their claims. */
export function listAssessmentFindingSummaries(engagementKey: string) {
  return request<AssessmentFindingSummary[]>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/findings?view=summary`);
}

export function getAssessmentFinding(engagementKey: string, findingSlug: string) {
  return request<AssessmentFindingDetail>(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/findings/${encodeURIComponent(findingSlug)}`,
  );
}

export function exportSubmissionVersion(
  engagementKey: string,
  findingSlug: string,
  input: SubmissionExportInput,
) {
  return request<SubmissionVersion>(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/submissions/` +
      `${encodeURIComponent(findingSlug)}/exports`,
    { method: "POST", body: JSON.stringify(input) },
  );
}

export function recoverSubmissionExports(
  engagementKey: string,
  actorSurface: "vigil-assess" | "web-ui",
  params: {
    failedVersionOffset?: number;
    failedVersionLimit?: number;
    orphanAfter?: string;
    orphanLimit?: number;
  } = {},
) {
  return request<SubmissionRecoveryResult>(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/submissions/recover`,
    {
      method: "POST",
      body: JSON.stringify({
        actor_surface: actorSurface,
        ...(params.failedVersionOffset != null
          ? { failed_version_offset: params.failedVersionOffset }
          : {}),
        ...(params.failedVersionLimit != null
          ? { failed_version_limit: params.failedVersionLimit }
          : {}),
        ...(params.orphanAfter != null ? { orphan_after: params.orphanAfter } : {}),
        ...(params.orphanLimit != null ? { orphan_limit: params.orphanLimit } : {}),
      }),
    },
  );
}

export function submissionVersionDownloadUrl(
  engagementKey: string,
  findingSlug: string,
  versionNumber: number,
) {
  return resolveAppUrl(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/submissions/` +
      `${encodeURIComponent(findingSlug)}/versions/${versionNumber}/download`,
  );
}

const FINDING_HISTORY_PAGE_SIZE = 500;

export async function listAssessmentFindingTransitions(
  engagementKey: string,
  findingSlug: string,
) {
  const transitions: AssessmentFindingTransitionSummary[] = [];
  let offset = 0;
  while (true) {
    const page = await request<AssessmentFindingTransitionSummary[]>(
      `/engagements/${engagementKey}/assessment/findings/${encodeURIComponent(findingSlug)}` +
        `/transitions?projection=summary&limit=${FINDING_HISTORY_PAGE_SIZE}&offset=${offset}`,
    );
    transitions.push(...page);
    if (page.length < FINDING_HISTORY_PAGE_SIZE) return transitions;
    offset += page.length;
  }
}

export function getAssessmentFindingTransition(
  engagementKey: string,
  findingSlug: string,
  transitionId: number,
) {
  return request<AssessmentFindingTransition>(
    `/engagements/${engagementKey}/assessment/findings/${encodeURIComponent(findingSlug)}` +
      `/transitions/${transitionId}`,
  );
}

export function listAssessmentFindingLinks(engagementKey: string) {
  // Bounded bare list. Its default page is the route ceiling precisely because
  // the findings view reads it whole — but a ceiling is still a cap, and this
  // response carries no total, so an engagement past it would quietly lose
  // relationships from every finding record and under-report the per-surface
  // finding counts in Surfaces. Walk it instead of trusting one page.
  return listAllPages<AssessmentFindingLink>(
    `/engagements/${engagementKey}/assessment/finding-links`,
  );
}

export function listAssessmentFindingGroups(engagementKey: string) {
  return request<AssessmentFindingGroup[]>(`/engagements/${engagementKey}/assessment/finding-groups`);
}

export function listAssessmentAttackChains(engagementKey: string) {
  return request<AssessmentAttackChainDetail[]>(`/engagements/${engagementKey}/assessment/attack-chains`);
}

export function listAssessmentAttackChainLinks(engagementKey: string) {
  return request<AssessmentAttackChainLink[]>(`/engagements/${engagementKey}/assessment/attack-chain-links`);
}

// ── Single-file report export ───────────────────────────

export type ReportExportMode = "draft" | "final";

export type ReportExportResult = {
  artifact_id: number;
  relative_path: string;
  mode: ReportExportMode;
  size_bytes: number;
};

// Generate a single-file HTML report and register it as an engagement
// artifact. mode=final enforces the same report-readiness gate as
// report-findings and returns 409 (readiness payload as the error) when the
// engagement is not ready.
export function exportReport(engagementKey: string, mode: ReportExportMode = "draft") {
  return request<ReportExportResult>(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/report-export`,
    { method: "POST", body: JSON.stringify({ mode }) },
  );
}

// Absolute, app-relative URL for the report download route. Used to point a
// hidden <a download> at the file so the browser saves it directly (the
// endpoint serves Content-Disposition: attachment).
export function reportDownloadUrl(engagementKey: string, artifactId: number): string {
  return resolveAppUrl(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/report-export/${artifactId}/download`,
  );
}

// ── Assessment command runs ─────────────────────────────
// Schema mirrors `assessment_command_runs` + `_serialize_command_run` in the
// backend: list rows elide the preview text (preview_chars counts + hashes
// remain so callers can decide whether to request the detail endpoint with
// full output).
export type CommandRunStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "timed_out"
  | "killed"
  | "lost";

// `GET /command-runs/{id}` (lib/commandsApi.ts `getCommandRunRecord`): the full
// run with its retained output previews, plus the server's "needs attention"
// rule and target. Artifact refs remain the authority for output that spilled
// beyond the preview.
export type AssessmentCommandRunDetail = {
  id: number;
  engagement_id: number;
  run_uuid: string;
  command: string;
  argv: string[];
  tool_name: string;
  tool_bin: string;
  route: string;
  agent_name: string;
  phase: string;
  audit_source: string;
  status: CommandRunStatus;
  return_code: number | null;
  timed_out: boolean;
  success: boolean;
  started_at: string;
  completed_at: string;
  output_recovery_observed_at: string | null;
  duration_ms: number;
  command_hash: string;
  stdout_sha256: string;
  stderr_sha256: string;
  stdout_preview: string;
  stderr_preview: string;
  // Length of the retained preview text.
  stdout_preview_chars?: number;
  stderr_preview_chars?: number;
  output_retention_status: string; // retained | artifact | suppressed | suppression_pending | suppression_deferred | preview_only | partially_measured | measurement_conflict | unmeasured | untrusted | integrity_failure | empty
  output_cleanup_status: string;
  output_cleanup_warning: string;
  output_integrity_status: string;
  output_integrity_warning: string;
  stdout_suppression_reason: string;
  stderr_suppression_reason: string;
  stdout_artifact_ref: string;
  stderr_artifact_ref: string;
  stdout_bytes: number;
  /** Where the complete stdout / stderr are stored on the engagement host; the previews are a part of them. */
  stdout_path?: string | null;
  stderr_path?: string | null;
  stderr_bytes: number;
  stdout_spill_device?: number | null;
  stdout_spill_inode?: number | null;
  stderr_spill_device?: number | null;
  stderr_spill_inode?: number | null;
  indexed_for_embeddings_at: string | null;
  notes: string;
  created_at: string;
  working_dir?: string | null;
  scope_version?: string | null;
  auth_context?: string | null;
  target_host?: string;
  superseded_by_id?: number | null;
  timeout_seconds_requested?: number | null;
  partial_results?: boolean;
  finding_id?: number | null;
  finding_slug?: string | null;
  // Command-metadata audit fields. All nullable — pre-migration rows
  // and calls that don't set the X-* headers land as null.
  technique?: string | null;
  intent?: string | null;
  probe_kind?: string | null;
  destructive?: boolean | null;
  /** The server's attention rule (`command_run_queries.py`) and its plain-language reasons. */
  needs_attention: boolean;
  attention_reasons: string[];
  /** The stored target host or, when none was stored, one inferred from the command. */
  target: string;
  target_source: "stored" | "inferred" | "none";
};

// ── HTTP traffic types ──────────────────────────────────
// Mirrors `assessment_request_variants` / `assessment_request_observations`
// in orchestrator/backend/app/db.py, as the inventory reads in lib/httpApi.ts
// return them; the schema_json fields are JSON-encoded strings the frontend
// parses for pretty display. All read-only — no mutation routes exist for these.

export type RequestVariant = {
  id: number;
  engagement_id: number;
  auth_context: string;
  scheme: string;
  host: string;
  port: number;
  method: string;
  normalized_path: string;
  path_template: string;
  canonical_url: string;
  content_type_family: string;
  query_schema_json: string;
  body_schema_json: string;
  path_schema_json: string;
  cookie_schema_json: string;
  header_schema_json: string;
  params_schema_hash: string;
  body_schema_hash: string;
  discovery_source: string;
  notes: string;
  first_seen_at: string;
  last_seen_at: string;
  /** Counts over ALL of the variant's observations (lib/httpApi.ts reads). */
  observation_count: number;
  /** Newest observation time; null when the variant has none. */
  last_observed_at: string | null;
};

export type RequestObservation = {
  id: number;
  engagement_id: number;
  request_variant_id: number;
  observed_url: string;
  source_name: string;
  response_status: number | null;
  evidence_ref: string;
  raw_payload: string;
  created_at: string;
};

// ── OAST (out-of-band) types ────────────────────────────
// Mirrors `assessment_oob_probes` / `assessment_oob_interactions` in
// orchestrator/backend/app/db.py. The list endpoint embeds a derived
// `interaction_count` + `last_interaction_at` per probe (LEFT JOIN rollup);
// the detail endpoint (by nonce) additionally returns the full
// `interactions[]` history. Read-only — `vigil oob mint`/`poll` own writes.

export type OobProbe = {
  id: number;
  engagement_id: number;
  nonce: string;
  target_url: string;
  param: string;
  technique: string;
  probe_kind: string;
  request_hash: string;
  oob_domain: string;
  client_name: string;
  client_payload_host: string;
  notes: string;
  status: string; // pending | fired | confirmed | expired | ignored
  created_at: string;
  updated_at: string;
  // Derived by list_oob_probes (not stored). Detail-by-nonce omits these.
  interaction_count?: number;
  last_interaction_at?: string;
};

export type OobInteraction = {
  id: number;
  engagement_id: number;
  probe_id: number;
  protocol: string;
  remote_address: string;
  query_type: string;
  raw_request: string;
  interaction_hash: string;
  observed_at: string;
  created_at: string;
};

export type OobVerdict = "confirmed" | "ignored";

/** The operator verdict behind a confirmed or ignored probe (lib/oastApi.ts `recordOobVerdict`). */
export type OobProbeVerdict = {
  verdict: OobVerdict;
  note: string;
  actor: string;
  recorded_at: string;
};

export type OobProbeDetail = OobProbe & {
  interactions: OobInteraction[];
  /** The latest verdict; null while the probe has none. */
  verdict?: OobProbeVerdict | null;
};

export function listOobProbes(engagementKey: string, status?: string) {
  const qs = status ? `?${new URLSearchParams({ status }).toString()}` : "";
  return request<OobProbe[]>(
    `/engagements/${engagementKey}/assessment/oob-probes${qs}`,
  );
}

export function getOobProbe(engagementKey: string, nonce: string) {
  return request<OobProbeDetail>(
    `/engagements/${engagementKey}/assessment/oob-probes/${encodeURIComponent(nonce)}`,
  );
}

// ── Phase-5 canonical HTTP flows ────────────────────────
// Mirrors `assessment_http_flows` in orchestrator/backend/app/db.py and the
// GET /http-flows serializer: header maps are parsed to objects and the
// *_truncated / host_mismatch INTEGER columns come back as booleans. Raw
// bodies are NOT inlined here — they live as engagement-local artifacts
// (request_body_artifact_path / response_body_artifact_path) and are only
// materialised through the HAR export. The row therefore carries body
// *metadata* (sha256 / byte size / truncation flag) which the flow drawer
// renders as the body "preview".
export type HttpFlow = {
  id: number;
  engagement_id: number;
  request_variant_id: number | null;
  flow_uid: string;
  method: string;
  scheme: string;
  host: string;
  port: number | null;
  url: string;
  path: string;
  response_status: number | null;
  request_content_type: string;
  response_content_type: string;
  content_type_family: string;
  auth_context: string;
  request_body_sha256: string;
  response_body_sha256: string;
  request_body_bytes: number;
  response_body_bytes: number;
  request_body_truncated: boolean;
  response_body_truncated: boolean;
  request_body_capture_status: string;
  response_body_capture_status: string;
  request_body_capture_error: string;
  response_body_capture_error: string;
  request_body_artifact_path: string | null;
  response_body_artifact_path: string | null;
  request_headers: Record<string, string>;
  response_headers: Record<string, string>;
  host_mismatch: boolean;
  url_authority: string;
  host_header: string;
  sni: string;
  timing_ms: number | null;
  started_at: string;
  created_at: string;
};

// Server-side filter axes for GET /http-flows + GET /http-flows/export-har.
// Names are kept 1:1 with the backend query params. `truncated` matches a
// flow truncated on EITHER side; `q` is a LIKE substring over url/path/host.
export type HttpFlowFilters = {
  flow_uid?: string;
  host?: string;
  method?: string;
  response_status?: number;
  content_type_family?: string;
  auth_context?: string;
  truncated?: boolean;
  q?: string;
  limit?: number;
  offset?: number;
};

// Per-engagement capture policy. Raw-body capture is OFF by default (the
// backend returns this shape from GET /capture-policy even when unset, and
// embeds the same object on each /engagements list row). content_type_allow /
// content_type_deny are the serialized forms of the *_json columns.
export type CapturePolicy = {
  enabled: boolean;
  capture_request_bodies: boolean;
  capture_response_bodies: boolean;
  max_body_bytes: number;
  content_type_allow: string[];
  content_type_deny: string[];
  retention: "until_engagement_deletion";
};

// PUT /capture-policy takes an all-optional partial (extra=forbid server-side),
// so keep the update payload strictly to known keys.
export type CapturePolicyUpdate = Partial<Omit<CapturePolicy, "retention">>;

function httpFlowParams(filters: HttpFlowFilters): URLSearchParams {
  const query = new URLSearchParams();
  if (filters.flow_uid) query.set("flow_uid", filters.flow_uid);
  if (filters.host) query.set("host", filters.host);
  if (filters.method) query.set("method", filters.method);
  if (filters.response_status != null)
    query.set("response_status", String(filters.response_status));
  if (filters.content_type_family)
    query.set("content_type_family", filters.content_type_family);
  if (filters.auth_context) query.set("auth_context", filters.auth_context);
  if (filters.truncated != null) query.set("truncated", filters.truncated ? "true" : "false");
  if (filters.q) query.set("q", filters.q);
  if (filters.limit != null) query.set("limit", String(filters.limit));
  if (filters.offset != null) query.set("offset", String(filters.offset));
  return query;
}

export function listHttpFlows(engagementKey: string, filters: HttpFlowFilters = {}) {
  const qs = httpFlowParams(filters).toString();
  return request<HttpFlow[]>(
    `/engagements/${engagementKey}/assessment/http-flows${qs ? `?${qs}` : ""}`,
  );
}

export function getHttpFlow(engagementKey: string, flowUid: string) {
  return request<HttpFlow>(
    `/engagements/${engagementKey}/assessment/http-flows/${encodeURIComponent(flowUid)}`,
  );
}

// App-relative URL for the HAR export honouring the active filter set. The
// endpoint serves the reconstructed HAR 1.2 document (bodies inlined from the
// engagement-local sidecars); a hidden <a download> points here so the browser
// saves the file directly.
export function exportHarUrl(engagementKey: string, filters: HttpFlowFilters = {}): string {
  const qs = httpFlowParams(filters).toString();
  return resolveAppUrl(
    `/engagements/${encodeURIComponent(engagementKey)}/assessment/http-flows/export-har${qs ? `?${qs}` : ""}`,
  );
}

export function getCapturePolicy(engagementKey: string) {
  return request<CapturePolicy>(`/engagements/${engagementKey}/assessment/capture-policy`);
}

export function setCapturePolicy(engagementKey: string, patch: CapturePolicyUpdate) {
  return request<CapturePolicy>(
    `/engagements/${engagementKey}/assessment/capture-policy`,
    { method: "PUT", body: JSON.stringify(patch) },
  );
}

export function engagementWebSocketUrl(engagementKey: string): string {
  const url = new URL(`ws/engagements/${encodeURIComponent(engagementKey)}`, appBaseUrl());
  url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

// ── Code analysis types ─────────────────────────────────

/** Whether a repository's structural index matches its current snapshot, and why not. */
export type StructuralIndexState = {
  current: boolean;
  reasons: Array<{
    code: "never_indexed" | "snapshot_mismatch" | "format_outdated" | "manifest_missing" | string;
    message: string;
  }>;
};

export type CodeRepo = {
  id: number;
  repo_key: string;
  name: string;
  language: string;
  repo_path: string;
  total_files: number;
  analyzable_files: number;
  total_loc: number;
  commit_hash: string;
  branch: string;
  active_generation: number;
  source_origin_path: string;
  source_kind: "git" | "directory" | "legacy";
  snapshot_manifest_path: string;
  snapshot_digest: string;
  source_manifest_version: string;
  source_manifest_digest: string;
  source_snapshot_quality: "verified" | "legacy-unverified";
  // `reference` repositories are readable for cross-file context but are never
  // handed analysis work and never enter the coverage denominator, so the UI
  // must say which a repo is rather than showing an empty analysis card.
  repo_role: "analysis" | "reference";
  worktree_dirty: boolean | null;
  lsp_config: {
    ctags?: {
      available?: boolean;
      tags_path?: string;
      universal?: boolean;
      repo_generation?: number;
      source_manifest_digest?: string;
    };
  };
  structural_index_schema: string;
  structural_index_generation: number | null;
  structural_index_manifest_path: string;
  structural_degraded_files: number;
  structural_degraded_file_paths: string[];
  structural_artifact_truncated_files: number;
  structural_artifact_truncated_file_paths: string[];
  structural_analysis_status_counts: {
    complete?: number;
    degraded?: number;
    unsupported?: number;
  };
  threat_model_generation: number | null;
  analysis_status: string;
  // Hydrated (parsed) fields — the backend also returns *_json raw strings but
  // these parsed objects are what the frontend should use.
  threat_model: Record<string, unknown>;
  git_churn: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  structural_index_state?: StructuralIndexState;
};

export type CodeModule = {
  id: number;
  repo_id: number;
  module_key: string;
  name: string;
  description: string;
  trust_boundary: string;
  file_count: number;
  critical_file_count: number;
  analysis_status: string;
  created_at: string;
  updated_at: string;
};

export type CodeQueueStats = {
  pending: number;
  processing: number;
  done: number;
  error: number;
  needs_context: number;
  total: number;
  historical_total: number;
  superseded_history: number;
  invalid_active_identity: number;
  invalid_active_history: number;
  // Rows the counts above leave out: a reference repository is never handed
  // work, so its rows can never drain. Named, not dropped.
  reference_repo_items: Array<{
    repo_id: number;
    repo_key: string;
    name: string;
    queue_items: number;
  }>;
};

export type CodeQueueStatus = "pending" | "processing" | "done" | "error" | "needs_context";

export type CodeQueueItem = {
  id: number;
  file_id: number;
  file_path: string;
  classification: string;
  analysis_priority: number;
  repo_id: number;
  repo_key: string;
  repo_role: "analysis" | "reference";
  status: CodeQueueStatus;
  queue_mode: "initial" | "reanalysis" | "trigger" | "metadata-refresh";
  priority: number;
  batch_theme: string;
  slot_types: string[];
  /** The server-only families the file's `client-bundle` tag makes optional; empty without the tag. */
  optional_vuln_classes?: string[];
  guidance_hypotheses: string[];
  cross_file_triggers: Array<Record<string, unknown>>;
  agent_name: string;
  lease_token: string;
  repo_generation: number;
  disposition: string;
  skip_reason: string;
  reanalysis_of_queue_item_id: number | null;
  consumed_at: string | null;
  last_heartbeat_at: string | null;
  lease_activity_at: string | null;
  heartbeat_age_seconds: number | null;
  current_result_count: number;
  adopted_leases: Array<{ agent_name: string; lease_token: string }>;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
};

export type CodeQueuePage = {
  total: number;
  offset: number;
  count: number;
  has_more: boolean;
  item_ids: number[];
  items: CodeQueueItem[];
};

export type CodeEffortGaps = {
  total: number;
  file_count: number;
  groups: Array<{
    classification: string;
    family: string;
    threshold: number;
    file_count: number;
    sample_file_paths: string[];
  }>;
  rows_omitted: number;
  full_list?: string;
};

/**
 * Critical/high file families below their effort floor that no depth-floor
 * lead tracks (their reviews closed before the backend raised one). Grouped
 * like `CodeEffortGaps`; `detail` is the backend's account of why and what to
 * do. A pointer; never a gate reason.
 */
export type CodeUntriggeredDepthShortfalls = CodeEffortGaps & { detail?: string };

/**
 * A critical or high file whose reviews produced signal (a finding or
 * suspicious conclusion, or a current finding located in it) but were all
 * wide. A pointer to where a deep pass is still to go; never a gate reason.
 */
export type CodeDepthAdvisory = {
  file_id: number;
  file_path: string;
  classification: string;
  passes: number;
  dispatches: number;
  signal_passes: number;
  findings: number;
};

/**
 * Classified files on an analysis repository whose classification recorded no
 * context tags, so they owe only their slot-type and language families. A
 * pointer for the architect; never a gate reason. `sample_paths` is a sample:
 * `omitted` files are left out and `full_list` names the read that lists them.
 */
export type CodeContextTagsUnrecorded = {
  count: number;
  by_classification: Record<string, number>;
  sample_paths: string[];
  omitted: number;
  full_list: string;
  paging: string;
  fix: string;
};

/**
 * The server-only vulnerability families a `client-bundle` context tag makes
 * optional on the files that carry it: never owed and never measured by the
 * effort harness or the depth floor, though a reviewer may still score them.
 * `by_family` counts the files each family is optional on, most files first.
 * `sample_paths` is a sample: `omitted` files are left out and `full_list`
 * names the reads that list them. A pointer; never a gate reason.
 */
export type CodeOptionalFamilies = {
  files: number;
  by_family: Record<string, number>;
  sample_paths: string[];
  omitted: number;
  detail: string;
  full_list: string;
};

export type CodeCoverage = {
  total_files: number;
  // The repositories deliberately excluded from every count in this object.
  // Named so a shrunken denominator is never a silent one — and unlike
  // `CodeQueueStats.reference_repo_items`, this lists a reference repo even
  // when it has no queue rows at all, which is the normal case.
  reference_repos: Array<{
    repo_id: number;
    repo_key: string;
    name: string;
    admitted_files: number;
  }>;
  // `analyzed_carried` is the part of `analyzed` whose current review
  // `code-carry` kept from an earlier source generation.
  by_classification: Record<string, { count: number; analyzed: number; analyzed_carried?: number }>;
  analyzed_carried?: number;
  by_status: Record<string, number>;
  findings_summary: {
    total_code_findings: number;
    by_severity: Record<string, number>;
    variant_count: number;
  };
  confidence: {
    critical_coverage_pct: number;
    high_coverage_pct: number;
    overall_loc_analyzed: number;
    unresolved_needs_context: number;
    active_queue_items: number;
    invalid_active_history: number;
    unprocessed_triggers: number;
    skip_reasons: Record<string, number>;
  };
  gate: {
    passed: boolean;
    reasons: string[];
    effort_warnings?: string[];
    // Family shortfalls grouped risk tier x family; `effort_warnings` carries
    // the same groups as text. Per-file rows are left out (`rows_omitted`) and
    // `full_list` names the read that lists them.
    effort_gaps?: CodeEffortGaps;
    coverage_integrity?: Array<{
      file_path?: string;
      warnings?: string[];
    }>;
    depth_advisories?: CodeDepthAdvisory[];
    context_tags_unrecorded?: CodeContextTagsUnrecorded | null;
    optional_families?: CodeOptionalFamilies | null;
    untriggered_depth_shortfalls?: CodeUntriggeredDepthShortfalls | null;
  };
  // Lead (trigger) counts by status, and open analysis leases. `pending`
  // counts every lead not yet followed; `depth_floor_pending` is the part of
  // it a critical/high closeout raised for a family left below its floor.
  trigger_summary?: Record<string, number>;
  open_leases_count?: number;
};

export type CodeReadinessTarget =
  | "classify-map"
  | "hunt"
  | "verify-variant"
  | "fuzz"
  | "complete";

export type CodeReadiness = {
  track?: "code";
  target_phase: CodeReadinessTarget;
  transition_ready: boolean;
  /** False for a web or blue engagement with no repository: its code blockers are not owed work. */
  track_enabled: boolean;
  structural_debt_count?: number;
  // Present only when requested with include_debt_paths=true.
  structural_debt?: Array<{
    repo_id: number;
    file_path: string;
    classification: string;
    structural_analysis_status: string;
    structural_artifact_truncated: boolean;
  }>;
  fuzz_completion?: {
    repos: Array<Record<string, unknown>>;
    pending_target_ids: number[];
    pending_finding_slugs: string[];
    applicability_ready: boolean;
    completion_ready: boolean;
  };
  blockers: Array<{
    code: string;
    message: string;
    overrideable: boolean;
    repo_id?: number;
  }>;
  quality_gate: {
    passed: boolean;
    warnings: string[];
  };
  // Present only when requested with include_coverage=true: the coverage
  // summary this readiness was computed from.
  coverage?: CodeCoverage;
};

// One analysis receipt as the results page lists it (lib/codeApi.ts reads).
export type CodeAnalysisResult = {
  id: number;
  queue_item_id: number | null;
  file_id: number;
  file_path?: string | null;
  agent_name: string;
  receipt_kind: "file" | "call_chain";
  receipt_binding_status: string;
  callable_refs: Array<{
    callable_key: string;
    file_id: number;
    file_path: string;
    name: string;
    qualified_name: string;
    start_line: number;
    end_line: number;
  }>;
  reviewed_spans: Array<{
    file_id: number;
    file_path: string;
    start_line: number;
    end_line: number;
    label: string;
  }>;
  function_name: string;
  hypothesis: string;
  evidence: string;
  disposition: string;
  confidence: string;
  finding_slug: string;
  cwe_id: string;
  slot_type: string;
  notes: string;
  finding_workflow_status?: string | null;
  finding_verification_status?: string | null;
  created_at: string;
  repo_id: number;
  callable_ref_count: number;
  /** The file still awaits a verdict on this suspicious review. */
  awaiting_verdict: boolean;
  superseded_at: string | null;
};

// ── Code analysis API functions ─────────────────────────

export function listCodeRepos(engagementKey: string) {
  return request<CodeRepo[]>(`/engagements/${engagementKey}/assessment/code/repos`);
}

export function listCodeModules(engagementKey: string, repoId?: number) {
  const qs = repoId != null ? `?repo_id=${repoId}` : "";
  return request<CodeModule[]>(`/engagements/${engagementKey}/assessment/code/modules${qs}`);
}

export function getCodeQueueStats(engagementKey: string) {
  return request<CodeQueueStats>(`/engagements/${engagementKey}/assessment/code/analysis-queue/stats`);
}

export function getCodeReadiness(
  engagementKey: string,
  targetPhase: CodeReadinessTarget,
  { includeCoverage = false }: { includeCoverage?: boolean } = {},
) {
  const query = new URLSearchParams({ target_phase: targetPhase, include_debt_paths: "true" });
  if (includeCoverage) query.set("include_coverage", "true");
  return request<CodeReadiness>(
    `/engagements/${engagementKey}/assessment/code/readiness?${query.toString()}`,
  );
}

// ── Intel types ─────────────────────────────────────────
// Every interface below mirrors an orchestrator response model in
// `orchestrator/backend/app/api/intel_schemas.py`. Keep these in lock-step
// with the pydantic response classes; the JSON schemas under
// `agent/schemas/intel-*.schema.json` are the request-side view of the
// same contract. The Phase B1 fetchers below are implemented, not stubs.

export type IntelProvenance = {
  agent_name?: string;
  artifact_ref?: string;
  captured_at?: string;
  evidence_quote?: string;
};

type IntelRowBase = {
  id: number;
  engagement_id: number;
  source_name: string;
  notes: string;
  provenance: IntelProvenance;
  // Populated when this row was replaced by a newer record via
  // `vigil assess supersede-intel`. The IntelTab renders superseded rows
  // distinctly (struck-through, link to the superseder).
  superseded_by_id: number | null;
  superseded_at: string | null;
  // Leaf of the supersede chain. Equal to ``id`` when this row is the
  // canonical record; otherwise points to the latest replacement so the
  // UI can chase to current state in a single hop.
  canonical_id: number | null;
  created_at: string;
  updated_at: string;
};

export type IntelTechComponent = IntelRowBase & {
  component: string;
  version: string;
  confidence: string;
  evidence_ref: string;
  first_seen_at: string;
  last_seen_at: string;
};

export type IntelPerson = IntelRowBase & {
  name: string;
  role: string;
  organization: string;
  email: string;
};

export type IntelEmail = IntelRowBase & {
  address: string;
  role_hint: string;
  linked_person_id: number | null;
};

export type IntelDomain = IntelRowBase & {
  identity: string;
  kind: "subdomain" | "ip" | "asn" | "nameserver" | "mx" | "ptr" | "domain";
  value: string;
  live_status: string;
};

export type IntelCve = IntelRowBase & {
  cve_id: string;
  affected_component: string;
  affected_version_range: string;
  cvss_score: number | null;
  cvss_vector: string;
  cwe_id: string;
  poc_available: boolean;
  validation_status: "unverified" | "version_match" | "ruled_out" | "exploited";
  linked_finding_slug: string;
};

export type IntelDnsRecord = IntelRowBase & {
  record_type: string;
  name: string;
  value: string;
  first_seen: string;
  last_seen: string;
};

export type IntelSocialProfile = IntelRowBase & {
  subject_kind: "person" | "org";
  subject_ref: string;
  platform: string;
  handle: string;
  url: string;
};

export type IntelBreachRecord = IntelRowBase & {
  subject: string;
  breach_name: string;
  breach_date: string;
  data_types: string;
};

export type IntelOrgFact = IntelRowBase & {
  fact_key: string;
  fact_value: string;
  authored_by: string;
  scope: string;
  validity_context: string;
};

export type IntelNote = IntelRowBase & {
  title: string;
  body_markdown: string;
  source_agent: string;
  tags: string[];
  lead_status: IntelLeadStatus | null;
  authored_by: string;
  scope: string;
  validity_context: string;
};

export type IntelLeadStatus = "open" | "in_progress" | "resolved" | "ruled_out";

export type IntelEntityType =
  | "tech_component"
  | "person"
  | "email"
  | "domain"
  | "cve"
  | "dns_record"
  | "social_profile"
  | "breach_record"
  | "org_fact"
  | "note";

export type IntelRecord =
  | IntelTechComponent
  | IntelPerson
  | IntelEmail
  | IntelDomain
  | IntelCve
  | IntelDnsRecord
  | IntelSocialProfile
  | IntelBreachRecord
  | IntelOrgFact
  | IntelNote;

export type ListIntelResponse<T = IntelRecord> = {
  entity_type: IntelEntityType;
  total: number;
  items: T[];
};

export type IntelSearchHit = {
  entity_type: IntelEntityType;
  source_id: number;
  key: string;
  body: string;
  source_name: string;
  rank: number | null;
  record: Record<string, unknown>;
};

export type IntelResolutionMatch = {
  id: number;
  entity_type: IntelEntityType;
  title: string;
  summary: string;
  status: string;
};

export type IntelResolutionResult = {
  requested_id: string | number;
  resolution: "resolved" | "missing" | "dangling" | "ambiguous" | "unsupported";
  matches: IntelResolutionMatch[];
};

export type IntelSummary = {
  counts: Record<string, number>;
};

export type IntelReadinessCve = {
  id: number;
  cve_id: string;
  cvss_score: number | null;
  affected_component: string;
  validation_status?: string;
};

export type IntelReadinessLead = {
  id: number;
  title: string;
  lead_status: IntelLeadStatus;
};

export type IntelReadinessDanglingLink = {
  id: number;
  cve_id: string;
  linked_finding_slug: string;
  reason: string;
  workflow_status: string | null;
};

export type IntelReadiness = {
  applicable: boolean;
  engagement_type: string;
  open_high_cves: IntelReadinessCve[];
  open_leads: IntelReadinessLead[];
  exploited_unlinked_cves: IntelReadinessCve[];
  dangling_links: IntelReadinessDanglingLink[];
};

export type IntelByUrlResponse = {
  domains: IntelDomain[];
  services: Record<string, unknown>[];
  surfaces: Record<string, unknown>[];
  request_variants: Record<string, unknown>[];
};

// ── Intel fetchers ──────────────────────────────────────
// The backend bodies these call are implemented in `app/api/intel.py`; an
// engagement with no intel returns 200 with zero counts, not an error. Callers
// still catch, so one failing intel fetch cannot block the rest of a refresh.

export function getIntelSummary(engagementKey: string) {
  return request<IntelSummary>(`/engagements/${engagementKey}/intel/summary`);
}

export function getIntelReadiness(engagementKey: string) {
  return request<IntelReadiness>(`/engagements/${engagementKey}/intel/readiness`);
}

const LIST_PAGE_SIZE = 500;

/**
 * Walk every page of a bounded BARE-LIST route and return the whole list.
 *
 * These routes answer with a JSON array and no envelope, so a capped response
 * is indistinguishable from a complete one: there is no `total` and no
 * `has_more` for a caller to check. A view that renders such a response
 * directly shows a silently short list — and, where it renders `.length`, a
 * confidently wrong count. Traversing to a short page is the only way to tell,
 * which is why every reader of one goes through here.
 *
 * Pages are taken over the service's own stable ordering, so a row cannot be
 * skipped between requests the way an unordered window would allow.
 */
async function listAllPages<T>(
  path: string,
  baseQuery: URLSearchParams = new URLSearchParams(),
  pageSize: number = LIST_PAGE_SIZE,
): Promise<T[]> {
  const items: T[] = [];
  let offset = 0;

  while (true) {
    const query = new URLSearchParams(baseQuery);
    query.set("limit", String(pageSize));
    query.set("offset", String(offset));
    const page = await request<unknown>(`${path}?${query.toString()}`);
    if (!Array.isArray(page)) {
      throw new Error(`Expected ${path} to return a JSON array`);
    }
    items.push(...(page as T[]));
    if (page.length < pageSize) return items;
    offset += page.length;
  }
}

export async function listIntel(
  engagementKey: string,
  entityType: IntelEntityType,
): Promise<ListIntelResponse> {
  const path = intelEntityPath(entityType);
  // Reader endpoints return bounded bare lists (see api/intel.py). Traverse
  // every page before publishing an exact total to the Intel cache.
  const items = await listAllPages<IntelRecord>(
    `/engagements/${engagementKey}/intel/${path}`,
  );
  return { entity_type: entityType, total: items.length, items };
}

export function listIntelCredentials(engagementKey: string) {
  // Credentials are a thin alias over assessment_credentials; shape is
  // "list of dict" at the contract layer — keep it loose.
  return listAllPages<Record<string, unknown>>(
    `/engagements/${engagementKey}/intel/credentials`,
  );
}

export function searchIntel(
  engagementKey: string,
  params: { q?: string; entity_type?: IntelEntityType | ""; limit?: number; offset?: number } = {},
) {
  const query = new URLSearchParams();
  if (params.q) query.set("q", params.q);
  if (params.entity_type) query.set("entity_type", params.entity_type);
  if (params.limit != null) query.set("limit", String(params.limit));
  if (params.offset != null) query.set("offset", String(params.offset));
  const qs = query.toString();
  const path = `/engagements/${engagementKey}/intel/search`;
  if (params.limit == null && params.offset == null) {
    return listAllPages<IntelSearchHit>(path, query);
  }
  return request<IntelSearchHit[]>(
    `${path}${qs ? `?${qs}` : ""}`,
  );
}

export function chunkIntelResolutionIds(
  ids: Array<string | number>,
  size = 100,
): Array<Array<string | number>> {
  const batches: Array<Array<string | number>> = [];
  for (let offset = 0; offset < ids.length; offset += size) {
    batches.push(ids.slice(offset, offset + size));
  }
  return batches;
}

export async function resolveIntelIds(engagementKey: string, ids: Array<string | number>) {
  const results: IntelResolutionResult[] = [];
  for (const batch of chunkIntelResolutionIds(ids)) {
    const query = new URLSearchParams();
    batch.forEach((id) => query.append("ids", String(id)));
    results.push(...await request<IntelResolutionResult[]>(
      `/engagements/${engagementKey}/intel/resolve?${query.toString()}`,
    ));
  }
  return results;
}

export function intelByUrl(engagementKey: string, url: string) {
  const qs = new URLSearchParams({ url }).toString();
  return request<IntelByUrlResponse>(
    `/engagements/${engagementKey}/intel/by-url?${qs}`,
  );
}

// `listSurfaces` is an alias over the existing assessment endpoint; the
// SurfacesTab imports this name for parity with §3b.
export const listSurfaces = listAssessmentSurfaces;

// ── Mutation helpers (CLI parity) ───────────────────────

export type SurfacePatchPayload = {
  status?: SurfaceStatus;
  rationale?: string;
  source_name?: string;
  evidence_ref?: string;
  followup_condition?: string;
};

export function patchAssessmentSurface(
  engagementKey: string,
  surfaceId: number,
  payload: SurfacePatchPayload,
) {
  return request<AssessmentSurface>(
    `/engagements/${engagementKey}/assessment/surfaces/${surfaceId}`,
    {
      method: "PATCH",
      body: JSON.stringify(payload),
    },
  );
}

function intelEntityPath(entityType: IntelEntityType): string {
  switch (entityType) {
    case "tech_component":
      return "tech-components";
    case "person":
      return "people";
    case "email":
      return "emails";
    case "domain":
      return "domains";
    case "cve":
      return "cves";
    case "dns_record":
      return "dns-records";
    case "social_profile":
      return "social-profiles";
    case "breach_record":
      return "breach-records";
    case "org_fact":
      return "org-facts";
    case "note":
      return "notes";
  }
}

/** Backend-derived readiness of one proof-work item or owed entry. */
export type ProofWorkQueueState = "unprepared" | "ready" | "needs_approval" | "in_progress" | "blocked" | "stale" | "done";
/** Verifier-authored runtime proof plan; untrusted text that grants no scope or approval. */
export type ProofNextTest = {
  hypothesis: string;
  confirm_if: string;
  falsify_if: string;
  route_hint: "local" | "live" | "unknown";
  prerequisites?: string | null;
};
export type ProofWork = {
  id: number;
  finding_slug: string;
  route: "code" | "web";
  objective: string;
  target_hosts: string[];
  status: "prepared" | "claimed" | "blocked" | "finished" | "stale" | "resolved";
  current: boolean;
  owed: boolean;
  approved: boolean;
  approval_required: boolean;
  approval_authenticator_required?: boolean;
  approval_authenticator_verified?: boolean;
  binding_digest?: string;
  approval_renewal_required: boolean;
  approval_revocation_work_id: number | null;
  owner_agent_id: string | null;
  owner_dispatch_id: number | null;
  owner_dispatch_status: string | null;
  blocker: string;
  run_ids: number[];
  queue_state: ProofWorkQueueState;
  next_test: ProofNextTest | null;
  created_at: string;
  updated_at: string;
  // Queue listing only: the finding as the operator knows it.
  finding_id?: number;
  finding_title?: string;
  finding_severity?: string;
  // Per linked run: enough to list it without the run ledger.
  runs?: ProofWorkRunSummary[];
  blocker_cause?: string | null;
  approval_decision?: "approved" | "revoked" | null;
  waiting_on_work_id?: number | null;
  event_count?: number;
};
export type ProofWorkRunSummary = {
  id: number;
  run_uuid: string;
  run_kind: string;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  proof_receipts: number;
};
/** A parked finding that still owes runtime proof. */
export type ProofOwedEntry = {
  finding_slug: string;
  finding_id: number;
  title: string;
  canonical_location: string;
  work_ids: number[];
  queue_state: ProofWorkQueueState;
  next_test: ProofNextTest | null;
  severity?: string;
  // The parking decision's own words, and when it was made.
  parked_reason?: string;
  parked_at?: string | null;
  // The finding is bound to a sealed source snapshot.
  source_bound?: boolean;
  // Admitted hosts a live proof could name (suggestions, not authority).
  suggested_hosts?: string[];
};
/** A finding whose verdict was reset after its runtime evidence changed. */
export type ProofReverification = {
  finding_slug: string;
  finding_id: number;
  title?: string;
  severity?: string;
  invalidating_transition_id: number;
  next_action: string;
  work_ids: number[];
};
export type ProofWorkList = {
  reverification_required: ProofReverification[];
  owed: ProofOwedEntry[];
  items: ProofWork[];
  // Nonzero queue-state counts only.
  queue_state_counts?: Partial<Record<ProofWorkQueueState, number>>;
};
export type ProofWorkPreparation = {finding_slug: string; route: "code" | "web"; objective: string; target_hosts: string[]};

export function listProofWork(engagementKey: string) {
  return request<ProofWorkList>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work`);
}
export function prepareProofWork(engagementKey: string, payload: ProofWorkPreparation) {
  return request<ProofWork>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work`, {method: "POST", body: JSON.stringify(payload)});
}
export type ProofWorkEvent = {id: number; action: string; created_at: string; details_json: string};
export function getProofWork(engagementKey: string, workId: number) {
  return request<ProofWork & {events: ProofWorkEvent[]}>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}`);
}
export function approveProofWork(engagementKey: string, workId: number, approved: boolean, reason?: string) {
  return request<ProofWork>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}/approval`, {method: "POST", body: JSON.stringify({approved, actor: "ui", human_confirmation: approved ? "Approved in the Vigil UI" : null, reason: approved ? null : reason})});
}
export type ProofWorkApprovalChallenge = {
  challenge_id: string;
  binding_digest: string;
  public_key: {
    challenge: string;
    rpId: string;
    allowCredentials: { id: string; type: "public-key" }[];
    timeout: number;
    userVerification: "required";
  };
};
export type ProofWorkAuthentication = {
  challenge_id: string;
  credential: {
    id: string;
    rawId: string;
    type: "public-key";
    response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string };
  };
};

export function startProofWorkApproval(engagementKey: string, workId: number, bindingDigest: string, signal: AbortSignal) {
  return request<ProofWorkApprovalChallenge>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}/approval/challenge`, {
    method: "POST",
    body: JSON.stringify({ binding_digest: bindingDigest }),
    signal,
  });
}
export function approveProofWorkWithAuthenticator(engagementKey: string, workId: number, webauthn: ProofWorkAuthentication) {
  return request<ProofWork>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}/approval`, {
    method: "POST",
    body: JSON.stringify({ approved: true, actor: "ui", webauthn }),
  });
}
export function reconcileProofWork(engagementKey: string, workId: number) {
  return request<ProofWork>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}/reconcile`, {method: "POST", body: "{}"});
}
export function releaseProofWork(engagementKey: string, workId: number, reason: string) {
  return request<ProofWork>(`/engagements/${encodeURIComponent(engagementKey)}/assessment/proof-work/${workId}/release`, {method: "POST", body: JSON.stringify({reason})});
}
