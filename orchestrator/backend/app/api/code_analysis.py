from __future__ import annotations

import functools
import logging
import os
from collections.abc import Callable
from typing import Annotated, Any, Literal, TypeAlias

import anyio
from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from ..services import activity as activity_service
# The API layer's one bulk-write ceiling, owned beside the five assessment
# models that already apply it. Imported rather than restated so the cap cannot
# drift between the two routers.
from .assessment import MAX_BULK_ASSESSMENT_WRITE_ITEMS
from .query_params import DeclaredQueryParamsRoute
from ..db import get_connection
from ..services import code_analysis
from ..services import code_analysis_support
from ..services import code_fuzz_completion
from ..services import code_generation_carry
from ..services.code_analysis_support import (
    STREAMING_FALLBACK_UNAVAILABLE_BASELINE,
    TOP_LEVEL_CALLABLE_NAME,
)
from ..services.engagements import get_engagement_or_404
from ..services.state_manager.finding_snapshots import CODE_SNAPSHOT_STALE_REASONS
from ..services.events import create_event_for_engagement
from ..ws import broadcaster

logger = logging.getLogger(__name__)

# Every list/fetch route refuses a query key it does not declare: FastAPI drops
# an undeclared key, so a mistyped filter would answer with the unfiltered rows.
router = APIRouter(
    prefix="/engagements/{engagement_key}/assessment/code",
    tags=["code-analysis"],
    route_class=DeclaredQueryParamsRoute,
)


CodeSlotType: TypeAlias = Literal[
    "NETWORK-INPUT",
    "URL-COMPONENT",
    "CMD-ARGUMENT",
    "FILE-CONTENT",
    "ENV-VARIABLE",
    "CALLBACK-DATA",
    "PROTOCOL-FIELD",
    "SERIALIZED-DATA",
    "EXEC-POLICY",
]
# What a file's job makes it owe beyond its slot types, recorded by the
# architect as structure; `code_analysis.CONTEXT_TAG_VULN_CLASSES` maps each to
# its families. The free-text `role` is descriptive and never read for one.
CodeContextTag: TypeAlias = Literal[
    "crypto",
    "authentication",
    "authorization",
    "error-handling",
    "allocator",
    "parser",
    "response-data",
    "ai-model",
    "value-transfer",
    "provider-callback",
    "one-time-secret",
    "client-bundle",
]
StrictPositiveId: TypeAlias = Annotated[int, Field(strict=True, gt=0)]
CodeClassification: TypeAlias = Literal["critical", "high", "medium", "low", "skip"]
CodeQueueStatus: TypeAlias = Literal[
    "pending", "processing", "done", "error", "needs_context"
]
CodeQueueMode: TypeAlias = Literal[
    "initial", "reanalysis", "trigger", "metadata-refresh"
]
# One repository-relative path prefix or glob; content rules (non-empty, not
# absolute) are the service's `_file_path_scope_sql` to enforce.
CodePathScope: TypeAlias = Annotated[str, Field(max_length=1024)]
MAX_PATH_SCOPE_VALUES = 50
StructuralAnalysisStatus: TypeAlias = Literal["complete", "degraded", "unsupported"]
StructuralAnalysisMode: TypeAlias = Literal[
    "tree_sitter",
    "lightweight_regex",
    "streaming_security_fallback",
    "none",
]
StructuralDimension: TypeAlias = Literal[
    "call_sites",
    "classes",
    "dataflow",
    "entry_points",
    "exports",
    "functions",
    "imports",
    "security_sinks",
    "security_sources",
]
# Declared when the sink and call-site readers returned nothing while a
# declaration header line they withhold carries a sink. The producer is
# `_unscanned_scope_dimensions` in `agent/scripts/assess/lib/treesitter_index.py`;
# keep the two in step.
_UNSCANNED_SCOPE_DEGRADATION_REASON = "unscanned_function_scope"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_REPO_KEY_BYTES = 255
_MAX_VARIANT_PARENT_FINDINGS = code_analysis.MAX_VARIANT_PARENT_FINDINGS


def _validate_repo_key(value: str) -> str:
    if (
        value in {".", ".."}
        or "/" in value
        or "\\" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ValueError("repo_key must be one safe path component")
    try:
        encoded = os.fsencode(value)
    except UnicodeEncodeError:
        raise ValueError("repo_key must be filesystem-encodable") from None
    if len(encoded) > _MAX_REPO_KEY_BYTES:
        raise ValueError(
            f"repo_key must be at most {_MAX_REPO_KEY_BYTES} filesystem-encoded bytes"
        )
    return value


RepoKey: TypeAlias = Annotated[
    str,
    Field(min_length=1, max_length=_MAX_REPO_KEY_BYTES),
    AfterValidator(_validate_repo_key),
]


# ---------------------------------------------------------------------------
# Pydantic request models
# ---------------------------------------------------------------------------

def _require_sorted_unique_canonical(values: list[str], *, field: str, message: str) -> None:
    """One rule: sorted, unique, canonical identifiers of at most 256 characters.

    ``message`` carries the caller's own wording for the per-entry refusal,
    which differs between the receipt models.
    """
    if values != sorted(set(values)):
        raise ValueError(f"{field} must be sorted and unique")
    if any(
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in values
    ):
        raise ValueError(message)


def _require_trimmed_nonempty(model: BaseModel, *field_names: str) -> None:
    for field_name in field_names:
        value = getattr(model, field_name)
        if value != value.strip() or not value.strip():
            raise ValueError(
                f"{field_name} must be nonempty and contain no surrounding whitespace"
            )


class CodeRepoCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_key: RepoKey
    name: str = Field(min_length=1, max_length=256)
    language: str = Field(default="", max_length=64)
    repo_path: str = Field(min_length=1, max_length=4096)
    # Omitted means "keep whatever this repository already declared", which is
    # what makes a routine re-ingest safe: forgetting the flag can never hand
    # the engagement a coverage obligation over a reference codebase. A repo
    # that has never declared a role is `analysis`, so existing state is
    # unchanged. See ``code_analysis.CODE_REPO_ROLES``.
    repo_role: Literal["analysis", "reference"] | None = None
    source_origin_path: str = Field(default="", max_length=4096)
    source_kind: Literal["git", "directory", "legacy"] = "legacy"
    snapshot_manifest_path: str = Field(default="", max_length=4096)
    snapshot_digest: str = Field(default="", max_length=128)
    source_manifest_version: Literal["v1"] = "v1"
    source_snapshot_quality: Literal["verified", "legacy-unverified"] = "legacy-unverified"
    worktree_dirty: bool | None = None
    total_files: int = Field(default=0, ge=0)
    analyzable_files: int = Field(default=0, ge=0)
    total_loc: int = Field(default=0, ge=0)
    commit_hash: str = Field(default="", max_length=64)
    branch: str = Field(default="", max_length=256)
    git_churn: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_verified_snapshot_identity(self) -> CodeRepoCreateRequest:
        problem = code_analysis.verified_snapshot_identity_problem(self.model_dump())
        if problem is not None:
            raise ValueError(problem)
        return self


class CodeFileRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(min_length=1, max_length=4096)
    language: str = Field(default="", max_length=64)
    loc: int = Field(default=0, ge=0)
    file_hash: str = Field(pattern=_SHA256_PATTERN)
    header_snippet: str = Field(default="", max_length=8192)
    git_churn_score: int = Field(default=0, ge=0)
    has_past_cve_fix: bool = False


class CodeRepoRefreshFilesRequest(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=128)
    files: list[CodeFileRecord] = Field(min_length=1)


class CodeRepoRefreshPreviewRequest(BaseModel):
    repo_key: RepoKey
    files: list[CodeFileRecord]


class CodeRepoRefreshCommitRequest(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=128)
    manifest_complete: Literal[True]


class CodeRepoLspConfigPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    lsp_config: dict[str, Any]


class CodeFileClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_id: StrictPositiveId
    classification: str = Field(min_length=1, max_length=32)  # critical/high/medium/low/skip
    # Omitted (or null) keeps the role, slot types or tags the file already
    # records, each named on the response's ``derived`` list, exactly as an
    # omitted ``language`` keeps the stored one: a missing field never clears
    # one. On a file with no tags recorded an omitted ``context_tags`` records
    # none, and coverage names the file until they are. An empty value records
    # that none applies.
    role: str | None = Field(default=None, max_length=128)
    slot_types: list[CodeSlotType] | None = None
    context_tags: list[CodeContextTag] | None = None
    language: str | None = Field(default=None, max_length=64)
    # Omitted (or null), the backend computes it (`computed_analysis_priority`):
    # the tier base, the file's churn rank, `entry_point_hops` and its security
    # history, capped inside the tier. A supplied value must sit in the tier's band.
    analysis_priority: int | None = Field(default=None, strict=True, ge=0, le=100)
    entry_point_hops: int | None = Field(
        default=None,
        strict=True,
        ge=0,
        le=2,
        description=(
            "Call hops from the nearest entry point: 0 is the entry itself (+15), "
            "1 one hop (+10), 2 two hops (+5); omitted or null is farther (+0)."
        ),
    )
    security_history: Literal["cve_id", "security_commit"] | None = Field(
        default=None,
        description=(
            "cve_id: a code-history commit that changed the file names a CVE or GHSA id "
            "(+20); security_commit: another security-relevant commit changed it (+10). "
            "Omitted, the ingest's has_past_cve_fix flag scores +10."
        ),
    )
    # Required by the service when classification='skip' and refused otherwise:
    # classifying a file `skip` is the same exclusion `code-dispatch done
    # skipped` makes later, and coverage only accounts a skip that says why.
    skip_reason: str = Field(default="", max_length=512)


class CodeFilesBulkClassifyRequest(BaseModel):
    # The only bulk assessment write model that carried no cap, and the one whose
    # payload scales with the repository: an operator's whole classification pass
    # arrived as one request, one ``BEGIN IMMEDIATE`` and one response budget, so
    # a large repo timed out with the operator unable to tell whether it had
    # committed. Bounded at the SAME cap its five siblings use, which is also the
    # chunk size `code-classify` now sends, so the shipped path is unaffected and
    # an unchunked caller is refused instead of being allowed to build a
    # transaction nobody can wait out.
    classifications: list[CodeFileClassification] = Field(
        min_length=1, max_length=MAX_BULK_ASSESSMENT_WRITE_ITEMS
    )
    recorded_by_agent_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description=(
            "The dispatch agent_id of the specialist recording this classification (its "
            "Runtime Identity). The audit entry records it with that dispatch's role; an id "
            "no dispatch of this engagement holds is refused. Omitted (or `operator`), the "
            "classification is the operator's."
        ),
    )


class CodeModuleRecord(BaseModel):
    module_key: str = Field(min_length=1, max_length=256)
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4096)
    trust_boundary: str = Field(default="", max_length=1024)
    files: list[str] = Field(default_factory=list)
    file_ids: list[StrictPositiveId] = Field(default_factory=list)


class CodeModulesBulkCreateRequest(BaseModel):
    repo_id: StrictPositiveId
    modules: list[CodeModuleRecord]


class QueueItemRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_id: StrictPositiveId
    # Omitted (or null), the row takes the file's stored analysis_priority, the
    # value classification computed or accepted. A supplied value must equal it.
    priority: int | None = Field(default=None, strict=True, ge=0, le=100)
    batch_theme: str = Field(default="", max_length=256)
    slot_types: list[CodeSlotType] = Field(default_factory=list)
    guidance_hypotheses: list[str] = Field(default_factory=list)
    supersedes: StrictPositiveId | None = None


class QueueItemsBulkCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["initial", "reanalysis"] = "initial"
    reason: str = Field(default="", max_length=2000)
    items: list[QueueItemRecord] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def require_reanalysis_reason(self) -> QueueItemsBulkCreateRequest:
        self.reason = self.reason.strip()
        if self.mode == "reanalysis" and not self.reason:
            raise ValueError("reason is required when mode=reanalysis")
        if self.mode == "initial" and any(
            item.supersedes is not None for item in self.items
        ):
            raise ValueError("initial queue items must not set supersedes")
        return self


class QueueFetchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=10, ge=1, le=100)
    agent_name: str = Field(min_length=1, max_length=128)
    repo_id: StrictPositiveId | None = None
    classification: CodeClassification | None = None
    batch_theme: str | None = Field(default=None, max_length=256)
    queue_mode: CodeQueueMode | None = None
    item_ids: list[StrictPositiveId] | None = Field(default=None, min_length=1, max_length=1000)
    path_prefix: list[CodePathScope] | None = Field(default=None, min_length=1, max_length=MAX_PATH_SCOPE_VALUES)
    path_glob: list[CodePathScope] | None = Field(default=None, min_length=1, max_length=MAX_PATH_SCOPE_VALUES)


class QueueCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_ids: list[StrictPositiveId] = Field(min_length=1, max_length=1)
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)
    disposition: str = Field(min_length=1, max_length=64)
    notes: str = Field(default="", max_length=20000)
    cwe_coverage: list[dict[str, Any]] = Field(default_factory=list)
    # C50: structured reason when disposition='skipped'. Required at the
    # service layer when skipping; ignored for other dispositions.
    skip_reason: str = Field(default="", max_length=512)
    # Runs every check the close runs and writes nothing (no state, no audit row).
    dry_run: bool = False


class QueueErrorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_ids: list[StrictPositiveId] = Field(min_length=1, max_length=1)
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)
    notes: str = Field(default="", max_length=20000)


class QueueNeedsContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_ids: list[StrictPositiveId] = Field(min_length=1, max_length=1)
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)
    expansion_request: dict[str, Any] = Field(default_factory=dict)


class QueueResetStaleRequest(BaseModel):
    """The destructive sweep, scoped to one lane.

    Every predicate here is one `GET /analysis-queue?stale_minutes=N` already
    takes, so `code-dispatch list --stale-minutes N` previews exactly the rows
    this call discards. `minutes` is bounded identically to
    `QueueAdoptLeaseRequest.stale_minutes`: both describe the same abandonment
    window.
    """

    model_config = ConfigDict(extra="forbid")

    minutes: int = Field(default=10, ge=1, le=1440)
    repo_id: StrictPositiveId | None = None
    batch_theme: str | None = Field(default=None, max_length=256)
    queue_mode: CodeQueueMode | None = None
    path_prefix: list[CodePathScope] | None = Field(
        default=None, min_length=1, max_length=MAX_PATH_SCOPE_VALUES
    )
    path_glob: list[CodePathScope] | None = Field(
        default=None, min_length=1, max_length=MAX_PATH_SCOPE_VALUES
    )


class QueueRetryErrorRequest(BaseModel):
    """C5.1: recover status='error' queue items back to 'pending' by id."""

    model_config = ConfigDict(extra="forbid")

    item_ids: list[StrictPositiveId] = Field(min_length=1)
    reason: str = Field(default="", max_length=2000)


class QueueRetryNeedsContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_ids: list[StrictPositiveId] = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=2000)


class QueueWithdrawRequest(BaseModel):
    """Take back pending directed attempts no lease has claimed (`code-dispatch withdraw`)."""

    model_config = ConfigDict(extra="forbid")

    item_ids: list[StrictPositiveId] = Field(min_length=1, max_length=10000)
    reason: str = Field(min_length=1, max_length=2000)


class QueueHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: StrictPositiveId
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)


class QueueAdoptLeaseRequest(BaseModel):
    """B9: compare-and-swap one abandoned analysis lease onto a replacement.

    `expected_agent` / `expected_lease_token` are the identity the caller
    observed, so the swap can only land on the lease it looked at.
    `stale_minutes` is the caller's explicit assertion that the lease is dead;
    it is bounded exactly like `QueueResetStaleRequest.minutes` because both
    describe the same abandonment window, and the service re-checks it on the
    database clock inside the swapping transaction.
    """

    model_config = ConfigDict(extra="forbid")

    item_id: StrictPositiveId
    expected_agent: str = Field(min_length=1, max_length=128)
    expected_lease_token: str = Field(min_length=1, max_length=128)
    agent_name: str = Field(min_length=1, max_length=128)
    stale_minutes: int = Field(default=10, ge=1, le=1440)
    reason: str = Field(min_length=1, max_length=2000)


class QueueReleaseRequest(BaseModel):
    """Hand one claimed row back to the pending rotation with no verdict.

    Authorized by the lease rather than by a staleness window: the holder
    presents the identity it was given, so `release` is the owner standing down
    and never a way to take somebody else's work. There is deliberately no
    disposition field — a released row carries no verdict at all.
    """

    model_config = ConfigDict(extra="forbid")

    item_id: StrictPositiveId
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=2000)


class SourceLineSpan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_line: int = Field(strict=True, ge=1)
    end_line: int = Field(strict=True, ge=1)

    @model_validator(mode="after")
    def validate_order(self) -> SourceLineSpan:
        if self.end_line < self.start_line:
            raise ValueError("end_line cannot precede start_line")
        return self


class StructuralCallableRecord(SourceLineSpan):
    name: str = Field(min_length=1, max_length=512)
    qualified_name: str = Field(min_length=1, max_length=1024)


class StructuralCallableReference(SourceLineSpan):
    file_id: StrictPositiveId
    name: str = Field(min_length=1, max_length=512)
    qualified_name: str = Field(min_length=1, max_length=1024)


class ReviewedSourceSpan(SourceLineSpan):
    file_id: StrictPositiveId
    label: str = Field(default="", max_length=512)


class AnalysisResultRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue_item_id: StrictPositiveId
    file_id: StrictPositiveId | None = None
    agent_name: str = Field(min_length=1, max_length=128)
    lease_token: str = Field(min_length=1, max_length=128)
    receipt_kind: Literal["file", "call_chain"] = "file"
    callable_refs: list[StructuralCallableReference] = Field(
        default_factory=list,
        max_length=10000,
    )
    reviewed_spans: list[ReviewedSourceSpan] = Field(
        default_factory=list,
        max_length=10000,
    )
    empty_file_reviewed: bool = False
    hypothesis: str = Field(default="", max_length=20000)
    evidence: str = Field(default="", max_length=20000)
    evidence_ref: str = Field(default="", max_length=4096)
    disposition: str = Field(min_length=1, max_length=64)
    confidence: str = Field(default="medium", max_length=32)
    finding_slug: str = Field(default="", max_length=256)
    cwe_id: str = Field(default="", max_length=32)
    slot_type: str = Field(default="", max_length=128)
    notes: str = Field(default="", max_length=20000)
    audit_metadata: dict[str, Any] = Field(default_factory=dict)
    cwe_coverage: list[dict[str, Any]] = Field(default_factory=list)
    cross_file_triggers: list[dict[str, Any]] = Field(default_factory=list)
    assessment_run_id: StrictPositiveId | None = None
    assessment_source_id: StrictPositiveId | None = None
    supersedes: StrictPositiveId | None = None


class RequeueItemRecord(BaseModel):
    """One trigger input. Exactly one selector; the service enforces that."""

    model_config = ConfigDict(extra="forbid")

    file_id: StrictPositiveId | None = None
    trigger_id: StrictPositiveId | None = None
    file_path: str = Field(default="", max_length=4096)
    repo_id: StrictPositiveId | None = None
    priority: int | None = Field(default=None, strict=True, ge=0, le=100)
    batch_theme: str = Field(default="", max_length=256)
    slot_types: list[CodeSlotType] = Field(default_factory=list)
    guidance_hypotheses: list[str] = Field(default_factory=list)
    reason: str = Field(default="", max_length=20000)
    trigger_context: dict[str, Any] = Field(default_factory=dict)


class RequeueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[RequeueItemRecord]


TriggerResolutionStatus: TypeAlias = Literal[
    "external_context_unavailable",
    "source_equivalent_analyzed",
    "not_applicable",
    # depth_floor triggers only (`code_analysis.resolve_code_triggers`).
    "reviewed_at_sufficient_depth",
]


class TriggerResolutionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trigger_id: StrictPositiveId | None = None
    id: StrictPositiveId | None = None
    file_path: str = Field(default="", max_length=4096)
    target_file_path: str = Field(default="", max_length=4096)
    repo_id: StrictPositiveId | None = None
    vuln_class: str = Field(default="", max_length=128)


class TriggerResolveRequest(BaseModel):
    """Resolve pending triggers, or with ``amend`` correct closed ones' notes.

    A resolution moves each addressed pending trigger to ``resolution_status``.
    An amendment appends ``resolution_note`` as a dated line to each named
    closed trigger's note and changes nothing else, so it takes no status and
    addresses triggers by id only.
    """

    model_config = ConfigDict(extra="forbid")

    items: list[TriggerResolutionItem] = Field(min_length=1)
    resolution_status: TriggerResolutionStatus | None = None
    resolution_note: str = Field(min_length=1, max_length=20000)
    amend: bool = False

    @model_validator(mode="after")
    def validate_mode(self) -> TriggerResolveRequest:
        if self.amend:
            if self.resolution_status is not None:
                raise ValueError(
                    "amend appends to the resolution note and keeps the status; "
                    "omit resolution_status"
                )
            if any(item.trigger_id is None and item.id is None for item in self.items):
                raise ValueError("amend addresses each trigger by trigger_id")
        elif self.resolution_status is None:
            raise ValueError("resolution_status is required unless amend is set")
        return self


class StructuralSignalCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_points: int = Field(ge=0)
    imports: int = Field(ge=0)
    security_sinks: int = Field(ge=0)
    security_sources: int = Field(ge=0)


class StructuralAnalysisStatusCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    complete: int = Field(ge=0)
    degraded: int = Field(ge=0)
    unsupported: int = Field(ge=0)


class StructuralMetadataItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_id: StrictPositiveId
    source_sha256: str = Field(pattern=_SHA256_PATTERN)
    indexed_language: str = Field(max_length=64)
    total_functions: int = Field(ge=0)
    # File-scope segments published as `<top-level>` callables. Reported apart
    # from `total_functions`, which counts the callables the parser found.
    total_top_level_segments: int = Field(default=0, ge=0)
    total_entry_points: int = Field(ge=0)
    total_sinks: int = Field(ge=0)
    total_exports: int = Field(ge=0)
    structural_analysis_status: StructuralAnalysisStatus
    structural_analysis_mode: StructuralAnalysisMode
    structural_degradation_reason: str | None = Field(max_length=128)
    structural_source_size: int = Field(ge=0)
    structural_bytes_scanned: int = Field(ge=0)
    structural_unavailable_dimensions: list[StructuralDimension]
    structural_artifact_truncated: bool
    structural_truncated_dimensions: list[StructuralDimension]
    structural_signal_counts: StructuralSignalCounts
    callables: list[StructuralCallableRecord] = Field(
        default_factory=list,
        max_length=10000,
    )

    @model_validator(mode="after")
    def validate_structural_coverage_metadata(self) -> StructuralMetadataItem:
        for field_name in (
            "structural_unavailable_dimensions",
            "structural_truncated_dimensions",
        ):
            dimensions = getattr(self, field_name)
            if dimensions != sorted(set(dimensions)):
                raise ValueError(f"{field_name} must be sorted and unique")
        if self.structural_bytes_scanned > self.structural_source_size:
            raise ValueError("structural_bytes_scanned cannot exceed structural_source_size")
        if self.structural_bytes_scanned != self.structural_source_size:
            raise ValueError(
                "structural analysis must account for every source byte"
            )
        if self.structural_analysis_status == "complete":
            if self.structural_analysis_mode not in {"tree_sitter", "lightweight_regex"}:
                raise ValueError("complete structural analysis requires a full analysis mode")
            if self.structural_degradation_reason or self.structural_unavailable_dimensions:
                raise ValueError("complete structural analysis cannot claim unavailable dimensions")
        elif self.structural_analysis_status == "degraded":
            if self.structural_analysis_mode == "streaming_security_fallback":
                if not self.structural_degradation_reason:
                    raise ValueError("degraded structural analysis requires a degradation reason")
                if not self.structural_unavailable_dimensions:
                    raise ValueError(
                        "streaming fallback analysis must name unavailable dimensions"
                    )
                missing_baseline = sorted(
                    STREAMING_FALLBACK_UNAVAILABLE_BASELINE
                    - set(self.structural_unavailable_dimensions)
                )
                if missing_baseline:
                    raise ValueError(
                        "streaming fallback analysis is missing baseline unavailable "
                        "dimensions: " + ", ".join(missing_baseline)
                    )
            elif self.structural_analysis_mode in {"tree_sitter", "lightweight_regex"}:
                if not (
                    self.structural_artifact_truncated
                    or self.structural_unavailable_dimensions
                ):
                    raise ValueError(
                        "bounded parser degradation requires a truncated artifact "
                        "or an unavailable dimension"
                    )
                # Truncation is the louder debt -- it dropped records the parser
                # did read -- so it owns the reason when both apply.
                expected_reason = (
                    "artifact_signal_limit"
                    if self.structural_artifact_truncated
                    else _UNSCANNED_SCOPE_DEGRADATION_REASON
                )
                if self.structural_degradation_reason != expected_reason:
                    raise ValueError(
                        f"bounded parser degradation requires reason={expected_reason}"
                    )
            else:
                raise ValueError("degraded structural analysis requires an explicit degraded mode")
        else:
            if self.structural_analysis_mode != "none":
                raise ValueError("unsupported structural analysis requires analysis_mode=none")
            if self.structural_degradation_reason != "unsupported_language":
                raise ValueError(
                    "unsupported structural analysis requires reason=unsupported_language"
                )
            if not self.structural_unavailable_dimensions:
                raise ValueError(
                    "unsupported structural analysis must name unavailable dimensions"
                )
            if any(
                (
                    self.total_functions,
                    self.total_entry_points,
                    self.total_sinks,
                    self.total_exports,
                    *self.structural_signal_counts.model_dump().values(),
                )
            ):
                raise ValueError(
                    "unsupported structural analysis requires zero structural totals and signals"
                )
        represented_dimension_values = {
            "functions": self.total_functions,
            "exports": self.total_exports,
            "entry_points": self.total_entry_points,
            "imports": self.structural_signal_counts.imports,
            "security_sinks": self.total_sinks,
            "security_sources": self.structural_signal_counts.security_sources,
        }
        unavailable_with_values = sorted(
            dimension
            for dimension in self.structural_unavailable_dimensions
            if represented_dimension_values.get(dimension, 0)
        )
        if unavailable_with_values:
            raise ValueError(
                "unavailable structural dimensions require zero totals/signals: "
                + ", ".join(unavailable_with_values)
            )
        if self.structural_artifact_truncated != bool(self.structural_truncated_dimensions):
            raise ValueError(
                "structural_artifact_truncated must match structural_truncated_dimensions"
            )
        if self.structural_artifact_truncated and self.structural_analysis_status != "degraded":
            raise ValueError("truncated structural artifacts must be marked degraded")
        if self.total_entry_points != self.structural_signal_counts.entry_points:
            raise ValueError("total_entry_points must match structural_signal_counts.entry_points")
        if self.total_sinks != self.structural_signal_counts.security_sinks:
            raise ValueError("total_sinks must match structural_signal_counts.security_sinks")
        function_dimension_incomplete = "functions" in {
            *self.structural_unavailable_dimensions,
            *self.structural_truncated_dimensions,
        }
        top_level = [
            callable_record
            for callable_record in self.callables
            if TOP_LEVEL_CALLABLE_NAME
            in {callable_record.name, callable_record.qualified_name}
        ]
        if any(
            callable_record.name != callable_record.qualified_name
            for callable_record in top_level
        ):
            raise ValueError(
                f"{TOP_LEVEL_CALLABLE_NAME} callables must use it as name and qualified_name"
            )
        functions = len(self.callables) - len(top_level)
        if (
            "callables" in self.model_fields_set
            and not function_dimension_incomplete
            and functions != self.total_functions
        ):
            raise ValueError(
                "callables must exactly match total_functions when the function "
                "dimension is complete"
            )
        if functions > self.total_functions:
            raise ValueError("callables cannot exceed total_functions")
        if len(top_level) != self.total_top_level_segments:
            raise ValueError(
                f"{TOP_LEVEL_CALLABLE_NAME} callables must exactly match "
                "total_top_level_segments"
            )
        if top_level and function_dimension_incomplete:
            raise ValueError(
                f"{TOP_LEVEL_CALLABLE_NAME} callables require a complete function dimension"
            )
        identities = [
            (
                callable_record.qualified_name,
                callable_record.start_line,
                callable_record.end_line,
            )
            for callable_record in self.callables
        ]
        if len(identities) != len(set(identities)):
            raise ValueError("callables must have unique qualified-name/source-span identities")
        return self


class BulkStructuralMetadataRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_id: StrictPositiveId
    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    structural_index_schema: str = Field(min_length=1, max_length=128)
    structural_input_digest: str = Field(pattern=_SHA256_PATTERN)
    structural_index_manifest_path: str = Field(min_length=1, max_length=4096)
    degraded_files: int = Field(ge=0)
    degraded_file_paths: list[str]
    artifact_truncated_files: int = Field(ge=0)
    artifact_truncated_file_paths: list[str]
    analysis_status_counts: StructuralAnalysisStatusCounts
    updates: list[StructuralMetadataItem]

    @model_validator(mode="after")
    def validate_structural_aggregate_metadata(self) -> BulkStructuralMetadataRequest:
        for count_field, path_field in (
            ("degraded_files", "degraded_file_paths"),
            ("artifact_truncated_files", "artifact_truncated_file_paths"),
        ):
            paths = getattr(self, path_field)
            if paths != sorted(set(paths)):
                raise ValueError(f"{path_field} must be sorted and unique")
            if getattr(self, count_field) != len(paths):
                raise ValueError(f"{count_field} must match {path_field}")
        status_counts = self.analysis_status_counts
        if status_counts.degraded != self.degraded_files:
            raise ValueError("degraded_files must match analysis_status_counts.degraded")
        if status_counts.complete + status_counts.degraded + status_counts.unsupported != len(
            self.updates
        ):
            raise ValueError("analysis_status_counts must account for every structural update")
        return self


class ThreatModelRecordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_id: StrictPositiveId
    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    # An authored model, or `carried_from_generation` to re-record the model of
    # an earlier generation for the active one (`code-record threat-model
    # --carried-from G`); exactly one of the two.
    threat_model: dict[str, Any] | None = None
    carried_from_generation: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _one_source(self) -> ThreatModelRecordRequest:
        if (self.threat_model is None) == (self.carried_from_generation is None):
            raise ValueError(
                "send exactly one of threat_model (an authored model) or "
                "carried_from_generation (re-record that generation's model)"
            )
        return self

    @field_validator("threat_model")
    @classmethod
    def _not_the_request_envelope(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        # A model holding a nested `threat_model` beside the request's identity
        # keys is the whole request pasted into this field; stored as sent, the
        # real model would sit one level down, where nothing reads it.
        if value is None:
            return value
        envelope = sorted(
            key for key in ("repo_id", "repo_generation", "source_manifest_digest")
            if key in value
        )
        if "threat_model" in value and envelope:
            raise ValueError(
                "threat_model holds the request envelope (a nested threat_model beside "
                f"{', '.join(envelope)}); send the inner threat_model object as "
                "threat_model, with the identity in the request's own repo_id, "
                "repo_generation and source_manifest_digest"
            )
        return value


class VariantCheckReceiptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dispatch_id: StrictPositiveId
    file_id: StrictPositiveId
    repo_id: StrictPositiveId
    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    file_sha256: str = Field(pattern=_SHA256_PATTERN)
    parent_finding_slugs: list[str] = Field(max_length=_MAX_VARIANT_PARENT_FINDINGS)
    status: Literal["completed"]
    evidence_ref: str = Field(min_length=1, max_length=4096)
    rationale: str = Field(min_length=1, max_length=20000)

    @model_validator(mode="after")
    def validate_parent_finding_slugs(self) -> VariantCheckReceiptRequest:
        _require_sorted_unique_canonical(
            self.parent_finding_slugs,
            field="parent_finding_slugs",
            message="parent_finding_slugs entries must be canonical, trimmed strings up to 256 characters",
        )
        _require_trimmed_nonempty(self, "evidence_ref", "rationale")
        return self


class FuzzDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_id: StrictPositiveId
    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    decision: Literal["required", "not_required"]
    target_ids: list[str] = Field(
        default_factory=list,
        max_length=code_fuzz_completion.MAX_FUZZ_TARGETS,
    )
    evidence_ref: str = Field(min_length=1, max_length=4096)
    rationale: str = Field(min_length=1, max_length=20000)

    @model_validator(mode="after")
    def validate_target_ids(self) -> FuzzDecisionRequest:
        _require_sorted_unique_canonical(
            self.target_ids,
            field="target_ids",
            message="target_ids entries must be canonical strings up to 256 characters",
        )
        if self.decision == "not_required" and self.target_ids:
            raise ValueError("not_required fuzz decisions cannot declare target_ids")
        if self.decision == "required" and not self.target_ids:
            raise ValueError("required fuzz decisions must declare at least one target_id")
        _require_trimmed_nonempty(self, "evidence_ref", "rationale")
        return self


class FuzzCampaignReceiptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dispatch_id: StrictPositiveId
    repo_id: StrictPositiveId
    repo_generation: int = Field(ge=1)
    source_manifest_digest: str = Field(pattern=_SHA256_PATTERN)
    target_id: str = Field(min_length=1, max_length=256)
    covered_finding_slugs: list[str] = Field(
        default_factory=list,
        max_length=code_fuzz_completion.MAX_FUZZ_FINDINGS,
    )
    engine: str = Field(min_length=1, max_length=128)
    sanitizers: list[str] = Field(min_length=1, max_length=32)
    run_budget_seconds: int = Field(ge=1, le=31_536_000)
    executions: int = Field(ge=0)
    outcome: Literal[
        "completed_no_crash",
        "completed_crashes_triaged",
        "build_failed",
        "campaign_failed",
    ]
    crash_count: int = Field(ge=0)
    triage_summary: str = Field(min_length=1, max_length=20000)
    evidence_ref: str = Field(min_length=1, max_length=4096)
    rationale: str = Field(min_length=1, max_length=20000)

    @model_validator(mode="after")
    def validate_campaign_outcome(self) -> FuzzCampaignReceiptRequest:
        for field_name, values in (
            ("covered_finding_slugs", self.covered_finding_slugs),
            ("sanitizers", self.sanitizers),
        ):
            _require_sorted_unique_canonical(
                values,
                field=field_name,
                message=f"{field_name} entries must be canonical strings up to 256 characters",
            )
        if self.target_id != self.target_id.strip() or any(
            ord(character) < 32 or ord(character) == 127
            for character in self.target_id
        ):
            raise ValueError("target_id must be a canonical string")
        if self.engine != self.engine.strip() or any(
            ord(character) < 32 or ord(character) == 127
            for character in self.engine
        ):
            raise ValueError("engine must be a canonical string")
        _require_trimmed_nonempty(self, "triage_summary", "evidence_ref", "rationale")
        if self.outcome == "completed_no_crash" and self.crash_count != 0:
            raise ValueError("completed_no_crash requires crash_count=0")
        if self.outcome == "completed_crashes_triaged" and self.crash_count < 1:
            raise ValueError("completed_crashes_triaged requires crash_count>=1")
        if (
            self.outcome
            in code_fuzz_completion.COVERING_FUZZ_CAMPAIGN_OUTCOMES
            and self.executions < 1
        ):
            raise ValueError("completed fuzz campaigns require at least one execution")
        return self


class CodeLeadBindRequest(BaseModel):
    """Bind one tracked intel lead to one place in the reviewed source.

    ``file_path`` rather than a file id: prior art names a path, and the
    backend is the only side that can resolve it against the repository's
    current sealed generation. Lines are optional - a whole-file binding is a
    legitimate "the bug class lives in this file" claim.
    """

    model_config = ConfigDict(extra="forbid")

    note_id: StrictPositiveId
    repo_id: StrictPositiveId
    file_path: str = Field(min_length=1, max_length=4096)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    prior_art_ref: str = Field(default="", max_length=512)
    rationale: str = Field(default="", max_length=4096)
    bound_by: str = Field(default="", max_length=128)


class CodeLeadUnbindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1024)


# ---------------------------------------------------------------------------
# Broadcast helper
# ---------------------------------------------------------------------------

async def _broadcast(engagement_key: str, record_type: str, payload: dict[str, Any]) -> None:
    await broadcaster.publish(
        engagement_key,
        {
            "type": "code_analysis.updated",
            "engagement_key": engagement_key,
            "record_type": record_type,
            "payload": payload,
        },
    )


def _mutate_with_audit(
    mutation: Callable[[], dict[str, Any]],
    audit: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    # Nested service contexts reuse this worker's connection. Publish the state
    # and its audit with one commit, rather than waiting for the writer again
    # after another lane has observed the state and acquired it.
    with get_connection():
        record = mutation()
        if not record.get("already_applied", False):
            audit(record)
        return record


async def _code_mutation(
    engagement_key: str,
    record_type: str | None,
    service_call: Callable[[int], Any],
    *,
    audit: Callable[[int, dict[str, Any]], None] | None = None,
    broadcast_payload: Callable[[Any], dict[str, Any]] | None = None,
) -> Any:
    """Resolve the engagement, run the service call on a worker thread, broadcast.

    The one scaffolding every code mutation route shares. ``audit`` nests the
    call inside `_mutate_with_audit` so the state and its audit commit together;
    ``record_type`` of None skips the broadcast for the routes that publish
    nothing or publish it themselves.
    """
    engagement = await anyio.to_thread.run_sync(lambda: get_engagement_or_404(engagement_key))
    if audit is None:
        record = await anyio.to_thread.run_sync(lambda: service_call(engagement.id))
    else:
        audit_call = audit
        record = await anyio.to_thread.run_sync(
            lambda: _mutate_with_audit(
                lambda: service_call(engagement.id),
                lambda value: audit_call(engagement.id, value),
            )
        )
    if record_type is not None:
        payload = record if broadcast_payload is None else broadcast_payload(record)
        await _broadcast(engagement.key, record_type, payload)
    return record


def _audit_code_mutation(
    engagement_id: int,
    *,
    title: str,
    action: str,
    actor_name: str = "vigil-assess",
    result: str = "",
    metadata: dict[str, Any] | None = None,
) -> None:
    with get_connection() as connection:
        connection.execute("SAVEPOINT code_activity_audit")
        try:
            activity_service.record_activity_entry(
                engagement_id,
                actor_kind="system",
                actor_name=actor_name or "vigil-assess",
                title=title,
                action=action,
                result=result,
                metadata=metadata or {},
            )
        except Exception as exc:  # noqa: BLE001 - audit is best effort
            connection.execute("ROLLBACK TO SAVEPOINT code_activity_audit")
            connection.execute("RELEASE SAVEPOINT code_activity_audit")
            logger.exception("code-analysis activity audit failed for %s", title)
            summary = f"Activity audit failed for code mutation: {type(exc).__name__}: {exc}"
            try:
                create_event_for_engagement(
                    engagement_id,
                    event_type="code_analysis.audit_failed",
                    phase="code-analysis",
                    task_name=title,
                    agent_name=actor_name or "vigil-assess",
                    summary=summary[:512],
                )
            except Exception:  # noqa: BLE001 - logging is the last truthful surface
                logger.exception(
                    "failed to persist code-analysis activity-audit failure for %s",
                    title,
                )
        else:
            connection.execute("RELEASE SAVEPOINT code_activity_audit")


# ---------------------------------------------------------------------------
# Repository endpoints
# ---------------------------------------------------------------------------

@router.post("/repos/refresh/start", status_code=status.HTTP_201_CREATED)
async def start_repo_refresh(engagement_key: str, request: CodeRepoCreateRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "repo_refresh_started",
        lambda engagement_id: code_analysis.start_code_repo_refresh(
            engagement_id,
            request.model_dump(exclude_unset=True),
        ),
    )


@router.post("/repos/refresh/preview")
async def preview_repo_refresh(
    engagement_key: str, request: CodeRepoRefreshPreviewRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        None,
        lambda engagement_id: code_analysis.preview_code_repo_refresh(
            engagement_id,
            repo_key=request.repo_key,
            files=[item.model_dump() for item in request.files],
        ),
    )


@router.post("/repos/{repo_id}/refresh/files")
async def stage_repo_refresh_files(
    engagement_key: str, repo_id: int, request: CodeRepoRefreshFilesRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        None,
        lambda engagement_id: code_analysis.stage_code_repo_refresh_files(
            engagement_id,
            repo_id,
            refresh_token=request.refresh_token,
            files=[item.model_dump() for item in request.files],
        ),
    )


@router.post("/repos/{repo_id}/refresh/commit")
async def commit_repo_refresh(
    engagement_key: str, repo_id: int, request: CodeRepoRefreshCommitRequest
) -> dict[str, Any]:
    def commit(engagement_id: int) -> dict[str, Any]:
        receipt = code_analysis.commit_code_repo_refresh(
            engagement_id,
            repo_id,
            refresh_token=request.refresh_token,
            manifest_complete=request.manifest_complete,
        )
        # The replaced generation's attempts that were terminal at promotion,
        # which `code-carry` judges; 0 when the generation did not change.
        prospect = (
            code_generation_carry.carry_prospect(engagement_id, repo_id)
            if receipt["generation_changed"] else None
        )
        return {
            **receipt,
            "carry_candidates": int(prospect["prior_terminal_attempts"]) if prospect else 0,
        }

    return await _code_mutation(engagement_key, "repo_refresh_committed", commit)


class CodeCarryRequest(BaseModel):
    """`code-carry`: preview or apply carrying byte-identical review forward."""

    model_config = ConfigDict(extra="forbid")

    # Defaults to the generation before the active one.
    from_generation: int | None = Field(default=None, ge=1)
    dry_run: bool
    # The dispatch recording the apply, else the operator (`recorded_by`).
    agent_id: str | None = Field(default=None, max_length=256)


CodeCarrySet: TypeAlias = Literal[code_generation_carry.CARRY_SETS]  # type: ignore[valid-type]
# A carry refusal reason filters `set=refused`, an owed reason `set=owed`, a
# stale reason `set=findings`; `carry_page` refuses any other pairing with a
# 400 naming each set's values.
CodeCarryReason: TypeAlias = Literal[  # type: ignore[valid-type]
    code_generation_carry.CARRY_REFUSAL_REASONS
    + code_generation_carry.OWED_REASONS
    + CODE_SNAPSHOT_STALE_REASONS
]


@router.post("/repos/{repo_id}/carry")
async def carry_repo_review(
    engagement_key: str, repo_id: int, request: CodeCarryRequest
) -> dict[str, Any]:
    if request.dry_run:
        return await _code_mutation(
            engagement_key,
            None,
            lambda engagement_id: code_generation_carry.carry_repository_review(
                engagement_id,
                repo_id,
                from_generation=request.from_generation,
                dry_run=True,
                agent_id=request.agent_id,
            ),
        )
    return await _code_mutation(
        engagement_key,
        "generation_carry",
        lambda engagement_id: code_generation_carry.carry_repository_review(
            engagement_id,
            repo_id,
            from_generation=request.from_generation,
            dry_run=False,
            agent_id=request.agent_id,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title=(
                f"Carried review from generation {record['from_generation']} to "
                f"{record['to_generation']}"
            ),
            action="code_generation_carry",
            actor_name=request.agent_id or "vigil-assess",
            result=(
                f"repo {record['repo_id']}: kept {record['review']['kept']}, refused "
                f"{record['review']['refused']['total']}, owed {record['review']['owed']['total']}"
            ),
            metadata={
                "repo_id": record["repo_id"],
                "run_id": record["run_id"],
                "from_generation": record["from_generation"],
                "to_generation": record["to_generation"],
                "review": record["review"],
            },
        ),
        broadcast_payload=lambda record: {
            "repo_id": record["repo_id"],
            "run_id": record["run_id"],
            "from_generation": record["from_generation"],
            "to_generation": record["to_generation"],
            "review": record["review"],
        },
    )


@router.get("/repos/{repo_id}/carry")
def get_repo_carry_set(
    engagement_key: str,
    repo_id: int,
    set_name: CodeCarrySet = Query(alias="set"),
    from_generation: int | None = Query(default=None, ge=1),
    reason: CodeCarryReason | None = Query(default=None),
    limit: int = Query(
        default=code_generation_carry.DEFAULT_CARRY_PAGE,
        ge=1,
        le=code_generation_carry.MAX_CARRY_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_generation_carry.carry_page(
        engagement.id,
        repo_id,
        from_generation=from_generation,
        set_name=set_name,
        reason=reason,
        limit=limit,
        offset=offset,
    )


def _with_structural_index_state(repo: dict[str, Any]) -> dict[str, Any]:
    return {**repo, "structural_index_state": code_analysis_support.structural_index_state(repo)}


@router.get("/repos")
def list_repos(engagement_key: str) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return [
        _with_structural_index_state(repo)
        for repo in code_analysis.list_code_repos(engagement.id)
    ]


@router.get("/repos/review-progress")
def list_repo_review_progress(
    engagement_key: str,
    repo_id: int | None = Query(default=None, ge=1, description="Only this repository's row."),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    with get_connection() as connection:
        return code_analysis_support.repo_review_progress(
            connection, engagement.id, repo_id=repo_id
        )


@router.get("/repos/{repo_id}")
def get_repo(engagement_key: str, repo_id: int) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return _with_structural_index_state(code_analysis.get_code_repo(engagement.id, repo_id))


@router.patch("/repos/{repo_id}")
async def update_repo(engagement_key: str, repo_id: int, request: dict[str, Any]) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "repo",
        lambda engagement_id: code_analysis.update_code_repo(engagement_id, repo_id, **request),
    )


@router.post("/repos/{repo_id}/lsp-config")
async def publish_repo_lsp_config(
    engagement_key: str,
    repo_id: int,
    request: CodeRepoLspConfigPublishRequest,
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "repo_lsp_config",
        lambda engagement_id: code_analysis.publish_code_repo_lsp_config(
            engagement_id,
            repo_id,
            repo_generation=request.repo_generation,
            source_manifest_digest=request.source_manifest_digest,
            lsp_config=request.lsp_config,
        ),
    )


# ---------------------------------------------------------------------------
# File endpoints
# ---------------------------------------------------------------------------

CodeFileSort: TypeAlias = Literal[
    "analysis_priority", "file_path", "loc", "git_churn_score", "id"
]
CodeSortOrder: TypeAlias = Literal["asc", "desc"]
CodeFilePath: TypeAlias = Annotated[str, Field(min_length=1, max_length=4096)]


class CodeFileLookupRequest(BaseModel):
    repo_id: StrictPositiveId
    file_paths: list[CodeFilePath] = Field(min_length=1, max_length=1000)


@router.get("/files")
def list_files(
    engagement_key: str,
    repo_id: int | None = Query(default=None),
    file_path: list[CodeFilePath] | None = Query(default=None, max_length=1000),
    module_id: int | None = Query(default=None),
    classification: str | None = Query(default=None),
    analysis_status: str | None = Query(default=None),
    search: str | None = Query(
        default=None,
        description="Substring match anywhere in the repository-relative path.",
    ),
    path_prefix: list[CodePathScope] | None = Query(
        default=None,
        max_length=MAX_PATH_SCOPE_VALUES,
        description=(
            "Repeatable; a repository-relative directory or file path matched by"
            " whole segments, the predicate `analysis-queue/fetch` claims with."
        ),
    ),
    path_glob: list[CodePathScope] | None = Query(
        default=None,
        max_length=MAX_PATH_SCOPE_VALUES,
        description="Repeatable; a case-sensitive fnmatch pattern over the whole path.",
    ),
    sort: CodeFileSort | None = Query(
        default=None,
        description="Column to order by; defaults to analysis_priority.",
    ),
    order: CodeSortOrder | None = Query(
        default=None, description="Sort direction; defaults to desc."
    ),
    limit: int = Query(default=100, ge=1, le=10000),
    offset: int = Query(default=0, ge=0),
    include_header_snippet: bool = Query(default=False),
    context_tags_recorded: bool | None = Query(
        default=None,
        description=(
            "false: classified files on an analysis repository whose classification "
            "recorded no context tags, the set coverage's context_tags_unrecorded "
            "counts; true: files with recorded tags (an empty list included)."
        ),
    ),
    context_tag: CodeContextTag | None = Query(
        default=None, description="Files whose recorded context tags include this tag."
    ),
    client_bundle_conflict: bool | None = Query(
        default=None,
        description=(
            "true: client-bundle files whose language or other tags imply server code, "
            "the set coverage's client_bundle_conflicts counts."
        ),
    ),
    accounting: Literal["unclassified", "unqueued", "unaccounted"] | None = Query(
        default=None,
        description=(
            "The files the readiness blocker of that name counts (files_unclassified, "
            "admitted_files_unqueued, admitted_files_unaccounted)."
        ),
    ),
    structural_debt: Literal["unreviewed", "reviewed"] | None = Query(
        default=None,
        description=(
            "Files whose structural index is degraded, unsupported or a truncated "
            "artifact: unreviewed is the structural debt readiness counts; reviewed "
            "is coverage's reviewed_structural_debt."
        ),
    ),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_code_files(
        engagement.id,
        file_paths=file_path,
        repo_id=repo_id,
        module_id=module_id,
        classification=classification,
        analysis_status=analysis_status,
        search=search,
        path_prefix=path_prefix,
        path_glob=path_glob,
        sort=sort,
        order=order,
        limit=limit,
        offset=offset,
        include_header_snippet=include_header_snippet,
        context_tags_recorded=context_tags_recorded,
        context_tag=context_tag,
        client_bundle_conflict=client_bundle_conflict,
        accounting=accounting,
        structural_debt=structural_debt,
    )


@router.post("/files/lookup")
def lookup_files(engagement_key: str, request: CodeFileLookupRequest) -> dict[str, Any]:
    """Read exact file facts when their paths do not fit in a query string."""
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_code_files(
        engagement.id, repo_id=request.repo_id, file_paths=request.file_paths,
        limit=1000, offset=0,
    )


@router.get("/files/skip-accounting")
def list_skip_accounting(
    engagement_key: str,
    repo_id: int | None = Query(default=None, gt=0),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Preview how current skip classifications are accounted for."""
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_skip_accounting(
        engagement.id, repo_id=repo_id, limit=limit, offset=offset
    )


@router.get("/files/{file_id}")
def get_file(engagement_key: str, file_id: int) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.get_code_file(engagement.id, file_id)


@router.post("/files/bulk-classify")
async def bulk_classify_files(engagement_key: str, request: CodeFilesBulkClassifyRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "file_classification",
        lambda engagement_id: code_analysis.bulk_classify_code_files(
            engagement_id,
            classifications=[c.model_dump() for c in request.classifications],
            recorded_by_agent_id=request.recorded_by_agent_id,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-record classify",
            action=(
                f"updated={record.get('updated', 0)} total={record.get('total', 0)} "
                f"obligation_changes={len(record.get('obligation_changes', []))}"
            ),
            actor_name=_classification_actor(record),
            metadata={
                "recorded_by": record.get("recorded_by"),
                # What each tag or tier change moved: families added and
                # removed, triggers raised and retired, directed attempts
                # withdrawn. The retired triggers stay readable; this is where
                # the change that retired them is kept.
                "obligation_changes": record.get("obligation_changes", []),
                "derived": record.get("derived", []),
                "language_changes": record.get("language_changes", []),
            },
        ),
    )


@router.patch("/files/{file_id}")
async def update_file(engagement_key: str, file_id: int, request: dict[str, Any]) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "file",
        lambda engagement_id: code_analysis.update_code_file(engagement_id, file_id, **request),
        audit=_audit_file_obligation_change,
    )


def _classification_actor(record: dict[str, Any]) -> str:
    """The audit actor of a classification: the recording dispatch, else the operator."""
    recorder = record.get("recorded_by") if isinstance(record, dict) else None
    if isinstance(recorder, dict) and recorder.get("agent_id"):
        return str(recorder["agent_id"])
    return "operator"


def _audit_file_obligation_change(engagement_id: int, record: dict[str, Any]) -> None:
    """Audit a file patch whose tag or tier change moved what the file owes."""
    change = record.get("obligation_change") if isinstance(record, dict) else None
    if not change:
        return
    _audit_code_mutation(
        engagement_id,
        title="code-record classify",
        action=f"file_id={record.get('id')} obligation_changes=1",
        actor_name=_classification_actor(record),
        metadata={
            "recorded_by": record.get("recorded_by"),
            "obligation_changes": [change],
            "derived": record.get("derived", []),
        },
    )


@router.post("/files/bulk-structural-metadata")
async def bulk_structural_metadata(
    engagement_key: str,
    request: BulkStructuralMetadataRequest,
) -> dict[str, Any]:
    def sync(engagement_id: int) -> dict[str, Any]:
        result = code_analysis.bulk_update_structural_metadata(
            engagement_id,
            repo_id=request.repo_id,
            repo_generation=request.repo_generation,
            source_manifest_digest=request.source_manifest_digest,
            structural_index_schema=request.structural_index_schema,
            structural_input_digest=request.structural_input_digest,
            structural_index_manifest_path=request.structural_index_manifest_path,
            degraded_files=request.degraded_files,
            degraded_file_paths=request.degraded_file_paths,
            artifact_truncated_files=request.artifact_truncated_files,
            artifact_truncated_file_paths=request.artifact_truncated_file_paths,
            analysis_status_counts=request.analysis_status_counts.model_dump(),
            updates=[u.model_dump(exclude_unset=True) for u in request.updates],
        )
        # What `code-carry` has to judge now that this generation's index is
        # synced, so `code-index sync` names the next step from the backend.
        return {
            **result,
            "carry_prospect": code_generation_carry.carry_prospect(
                engagement_id, request.repo_id
            ),
        }

    return await _code_mutation(engagement_key, "structural_metadata", sync)


# ---------------------------------------------------------------------------
# Module endpoints
# ---------------------------------------------------------------------------

@router.post("/modules", status_code=status.HTTP_201_CREATED)
async def bulk_create_modules(engagement_key: str, request: CodeModulesBulkCreateRequest) -> list[dict[str, Any]]:
    return await _code_mutation(
        engagement_key,
        "modules",
        lambda engagement_id: code_analysis.bulk_create_code_modules(
            engagement_id,
            repo_id=request.repo_id,
            modules=[m.model_dump() for m in request.modules],
        ),
        broadcast_payload=lambda records: {"count": len(records)},
    )


@router.get("/modules")
def list_modules(
    engagement_key: str,
    repo_id: int | None = Query(default=None),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_code_modules(engagement.id, repo_id=repo_id)


# ---------------------------------------------------------------------------
# Analysis queue endpoints
# ---------------------------------------------------------------------------

@router.post("/analysis-queue", status_code=status.HTTP_201_CREATED)
async def bulk_create_queue_items(engagement_key: str, request: QueueItemsBulkCreateRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "analysis_queue",
        lambda engagement_id: code_analysis.bulk_create_queue_items(
            engagement_id,
            items=[i.model_dump() for i in request.items],
            mode=request.mode,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_carried_triggers(
            engagement_id, record, reason=request.reason
        ),
    )


def _audit_carried_triggers(
    engagement_id: int, record: dict[str, Any], *, reason: str | None
) -> None:
    """Audit each trigger a reanalysis moved from the file's suspended verdict.

    The trigger resolution changes hands without a requeue or resolve call, so
    this is the record of it beside `requeue-triggers` and `resolve-triggers`.
    """
    carried = [
        {
            "trigger_id": entry["trigger_id"],
            "from_queue_item_id": entry["from_queue_item_id"],
            "to_queue_item_id": outcome.get("queue_item_id"),
        }
        for outcome in record.get("outcomes", [])
        for entry in outcome.get("carried_triggers", [])
    ]
    if not carried:
        return
    _audit_code_mutation(
        engagement_id,
        title="code-dispatch reanalyze",
        action=f"carried_triggers={len(carried)}",
        result=reason or "",
        metadata={"carried_triggers": carried},
    )


@router.get("/analysis-queue")
def list_queue_items(
    engagement_key: str,
    status_filter: CodeQueueStatus | None = Query(default=None, alias="status"),
    agent_name: str | None = Query(default=None, max_length=128),
    item_id: list[Annotated[int, Field(gt=0)]] | None = Query(default=None, max_length=1000),
    repo_id: int | None = Query(default=None),
    classification: CodeClassification | None = Query(default=None),
    batch_theme: str | None = Query(default=None, max_length=256),
    queue_mode: CodeQueueMode | None = Query(default=None),
    stale_minutes: int | None = Query(default=None, ge=1, le=1440),
    current_only: bool = Query(
        default=False,
        description="Only the latest attempt per file that analysis-queue/stats counts in its status lane.",
    ),
    path_prefix: list[CodePathScope] | None = Query(
        default=None,
        max_length=MAX_PATH_SCOPE_VALUES,
        description="Repeatable; a repository-relative directory or file path matched by whole segments.",
    ),
    path_glob: list[CodePathScope] | None = Query(
        default=None,
        max_length=MAX_PATH_SCOPE_VALUES,
        description="Repeatable; a case-sensitive fnmatch pattern over the repository-relative path.",
    ),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_queue_items(
        engagement.id,
        item_ids=item_id,
        status_filter=status_filter,
        agent_name=agent_name,
        repo_id=repo_id,
        classification=classification,
        batch_theme=batch_theme,
        queue_mode=queue_mode,
        stale_minutes=stale_minutes,
        current_only=current_only,
        path_prefix=path_prefix,
        path_glob=path_glob,
        limit=limit,
        offset=offset,
    )


@router.get("/analysis-queue/stats")
def get_queue_stats(
    engagement_key: str,
    repo_id: int | None = Query(
        default=None, ge=1, description="Count only this published repository's queue rows."
    ),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.queue_stats(engagement.id, repo_id=repo_id)


@router.post("/analysis-queue/fetch")
async def fetch_queue_items(engagement_key: str, request: QueueFetchRequest) -> list[dict[str, Any]]:
    return await _code_mutation(
        engagement_key,
        "queue_fetch",
        lambda engagement_id: code_analysis.fetch_queue_items(
            engagement_id,
            limit=request.limit,
            agent_name=request.agent_name,
            repo_id=request.repo_id,
            classification=request.classification,
            batch_theme=request.batch_theme,
            queue_mode=request.queue_mode,
            item_ids=request.item_ids,
            path_prefix=request.path_prefix,
            path_glob=request.path_glob,
        ),
        broadcast_payload=lambda records: {"count": len(records)},
    )


@router.post("/analysis-queue/done")
async def complete_queue_items(engagement_key: str, request: QueueCompleteRequest) -> dict[str, Any]:
    def close(engagement_id: int) -> dict[str, Any]:
        return code_analysis.complete_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            agent_name=request.agent_name,
            lease_token=request.lease_token,
            disposition=request.disposition,
            notes=request.notes,
            cwe_coverage=request.cwe_coverage,
            skip_reason=request.skip_reason,
            dry_run=request.dry_run,
        )

    if request.dry_run:
        return await _code_mutation(engagement_key, None, close)
    return await _code_mutation(
        engagement_key,
        "queue_done",
        close,
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch done",
            action=f"item_ids={request.item_ids} disposition={request.disposition}",
            actor_name=request.agent_name,
            result=request.notes,
            metadata={
                "item_ids": request.item_ids,
                "disposition": request.disposition,
                "lease_token": request.lease_token,
            },
        ),
    )


@router.post("/analysis-queue/error")
async def error_queue_items(engagement_key: str, request: QueueErrorRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_error",
        lambda engagement_id: code_analysis.error_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            agent_name=request.agent_name,
            lease_token=request.lease_token,
            notes=request.notes,
        ),
    )


@router.post("/analysis-queue/needs-context")
async def needs_context_queue_items(engagement_key: str, request: QueueNeedsContextRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_needs_context",
        lambda engagement_id: code_analysis.needs_context_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            agent_name=request.agent_name,
            lease_token=request.lease_token,
            expansion_request=request.expansion_request,
        ),
    )


@router.post("/analysis-queue/reset-stale")
async def reset_stale_queue_items(engagement_key: str, request: QueueResetStaleRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_reset_stale",
        lambda engagement_id: code_analysis.reset_stale_queue_items(
            engagement_id,
            minutes=request.minutes,
            repo_id=request.repo_id,
            batch_theme=request.batch_theme,
            queue_mode=request.queue_mode,
            path_prefix=request.path_prefix,
            path_glob=request.path_glob,
        ),
    )


@router.post("/analysis-queue/heartbeat")
async def heartbeat_queue_item(engagement_key: str, request: QueueHeartbeatRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_heartbeat",
        lambda engagement_id: code_analysis.heartbeat_queue_item(
            engagement_id,
            item_id=request.item_id,
            agent_name=request.agent_name,
            lease_token=request.lease_token,
        ),
    )


@router.post("/analysis-queue/adopt-lease")
async def adopt_queue_lease(
    engagement_key: str, request: QueueAdoptLeaseRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_adopt_lease",
        lambda engagement_id: code_analysis.adopt_queue_lease(
            engagement_id,
            item_id=request.item_id,
            expected_agent=request.expected_agent,
            expected_lease_token=request.expected_lease_token,
            agent_name=request.agent_name,
            stale_minutes=request.stale_minutes,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch adopt-lease",
            action=(
                f"item_id={request.item_id} from={request.expected_agent} "
                f"to={request.agent_name} stale_minutes={request.stale_minutes}"
            ),
            actor_name=request.agent_name,
            result=request.reason,
            metadata={
                "item_id": request.item_id,
                "previous_agent_name": request.expected_agent,
                "previous_owner_dispatch_id": record["previous_owner_dispatch_id"],
                "previous_lease_token": request.expected_lease_token,
                "owner_dispatch_id": record["item"]["owner_dispatch_id"],
                "lease_token": record["item"]["lease_token"],
                "stale_minutes": request.stale_minutes,
                "preserved_result_count": record["preserved_result_count"],
            },
        ),
    )


@router.post("/analysis-queue/release")
async def release_queue_lease(
    engagement_key: str, request: QueueReleaseRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_release",
        lambda engagement_id: code_analysis.release_queue_lease(
            engagement_id,
            item_id=request.item_id,
            agent_name=request.agent_name,
            lease_token=request.lease_token,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch release",
            action=f"item_id={request.item_id} agent={request.agent_name}",
            actor_name=request.agent_name,
            result=request.reason,
            metadata={
                "item_id": request.item_id,
                "file_path": record["file_path"],
                "previous_agent_name": record["previous_agent_name"],
                "previous_owner_dispatch_id": record["previous_owner_dispatch_id"],
                "previous_lease_token": record["previous_lease_token"],
                "discarded_result_count": record["discarded_result_count"],
            },
        ),
    )


@router.get("/analysis-queue/{item_id}/progress")
def get_queue_item_progress(engagement_key: str, item_id: int) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.queue_item_progress(engagement.id, item_id)


@router.post("/analysis-queue/retry-error")
async def retry_error_queue_items(engagement_key: str, request: QueueRetryErrorRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_retry_error",
        lambda engagement_id: code_analysis.retry_error_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch retry-error",
            action=f"item_ids={request.item_ids} reason={request.reason}",
            result="",
            metadata={"item_ids": request.item_ids, "reason": request.reason},
        ),
    )


@router.post("/analysis-queue/retry-needs-context")
async def retry_needs_context_queue_items(
    engagement_key: str, request: QueueRetryNeedsContextRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_retry_needs_context",
        lambda engagement_id: code_analysis.retry_needs_context_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch retry-needs-context",
            action=f"item_ids={request.item_ids} reason={request.reason}",
            metadata={"item_ids": request.item_ids, "reason": request.reason},
        ),
    )


@router.post("/analysis-queue/withdraw")
async def withdraw_queue_items(engagement_key: str, request: QueueWithdrawRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_withdraw",
        lambda engagement_id: code_analysis.withdraw_queue_items(
            engagement_id,
            item_ids=request.item_ids,
            reason=request.reason,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch withdraw",
            action=(
                f"withdrew={len(record.get('withdrawn', []))} "
                f"refused={len(record.get('refused', []))}"
            ),
            result=request.reason,
            metadata={
                "item_ids": request.item_ids,
                "reason": request.reason,
                # What each deleted row was and where its triggers went, so the
                # audit trail keeps the attempt the queue no longer holds.
                "withdrawn": record.get("withdrawn", []),
                "refused": record.get("refused", []),
            },
        ),
    )


@router.post("/analysis-queue/requeue", status_code=status.HTTP_201_CREATED)
async def requeue_triggered_files(engagement_key: str, request: RequeueRequest) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "queue_requeue",
        lambda engagement_id: code_analysis.requeue_triggered_files(
            engagement_id,
            items=[item.model_dump() for item in request.items],
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch requeue-triggers",
            action=f"count={len(request.items)}",
            metadata={"count": len(request.items)},
        ),
    )


@router.get("/triggers")
def list_code_triggers(
    engagement_key: str,
    status_filter: str | None = Query(default=None, alias="status"),
    repo_id: int | None = Query(default=None),
    include_superseded: bool = Query(default=False),
    origin: Literal["cross_file", "depth_floor"] | None = Query(default=None),
    supersession_reason: list[
        Literal[
            "source_generation_replaced", "file_review_reopened",
            "family_no_longer_required", "tier_floor_lowered",
        ]
    ] | None = Query(
        default=None,
        description=(
            "Repeatable: the rows superseded for one of these reasons, in the active "
            "source generation (every generation with include_superseded)."
        ),
    ),
    limit: int = Query(
        default=code_analysis.TRIGGER_PAGE_DEFAULT, ge=1, le=code_analysis.TRIGGER_PAGE_MAX
    ),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_code_triggers(
        engagement.id,
        status_filter=status_filter,
        repo_id=repo_id,
        include_superseded=include_superseded,
        origin=origin,
        supersession_reasons=supersession_reason or (),
        limit=limit,
        offset=offset,
    )


@router.post("/triggers/resolve")
async def resolve_code_triggers(engagement_key: str, request: TriggerResolveRequest) -> dict[str, Any]:
    if request.amend:
        trigger_ids = [int(item.trigger_id or item.id or 0) for item in request.items]
        return await _code_mutation(
            engagement_key,
            "triggers_resolve",
            lambda engagement_id: code_analysis.amend_code_trigger_notes(
                engagement_id,
                trigger_ids=trigger_ids,
                amendment=request.resolution_note,
            ),
            audit=lambda engagement_id, record: _audit_code_mutation(
                engagement_id,
                title="code-dispatch resolve-triggers --amend",
                action=f"amend count={len(trigger_ids)}",
                result=request.resolution_note,
                metadata={
                    "count": len(trigger_ids),
                    # Each amended trigger with the status it kept: an
                    # amendment never moves one.
                    "amended": record.get("amended", []) if isinstance(record, dict) else [],
                    "not_resolved": (
                        record.get("not_resolved", []) if isinstance(record, dict) else []
                    ),
                },
            ),
        )
    return await _code_mutation(
        engagement_key,
        "triggers_resolve",
        lambda engagement_id: code_analysis.resolve_code_triggers(
            engagement_id,
            items=[item.model_dump() for item in request.items],
            # Set whenever amend is not: `TriggerResolveRequest.validate_mode`.
            resolution_status=str(request.resolution_status),
            resolution_note=request.resolution_note,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-dispatch resolve-triggers",
            action=f"status={request.resolution_status} count={len(request.items)}",
            result=request.resolution_note,
            metadata={"count": len(request.items), "resolution_status": request.resolution_status},
        ),
    )


# ---------------------------------------------------------------------------
# Analysis results endpoints
# ---------------------------------------------------------------------------

@router.post("/analysis-results", status_code=status.HTTP_201_CREATED)
async def create_analysis_result(engagement_key: str, request: AnalysisResultRecord) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "analysis_result",
        lambda engagement_id: code_analysis.create_analysis_result(
            engagement_id, request.model_dump()
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-record analysis",
            action=(
                f"file_id={record['file_id']} receipt={request.receipt_kind} "
                f"callables={len(request.callable_refs)} spans={len(request.reviewed_spans)}"
            ),
            actor_name=request.agent_name,
            result=request.disposition,
            metadata={
                "file_id": record["file_id"],
                "result_id": record["id"],
                "producer_dispatch_id": record["producer_dispatch_id"],
                "queue_item_id": request.queue_item_id,
                "finding_slug": request.finding_slug,
                "disposition": request.disposition,
                "receipt_kind": request.receipt_kind,
                "callable_count": len(request.callable_refs),
                "reviewed_span_count": len(request.reviewed_spans),
            },
        ),
    )


@router.get("/analysis-results")
def list_analysis_results(
    engagement_key: str,
    file_id: int | None = Query(default=None),
    queue_item_id: int | None = Query(default=None, ge=1),
    lease_token: str | None = Query(default=None, min_length=1, max_length=128),
    function_name: str | None = Query(default=None, max_length=512),
    disposition: str | None = Query(default=None),
    include_superseded: bool = Query(default=False),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_analysis_results(
        engagement.id,
        file_id=file_id,
        queue_item_id=queue_item_id,
        lease_token=lease_token,
        function_name=function_name,
        disposition=disposition,
        include_superseded=include_superseded,
    )


def _analysis_result_filters(
    scope: code_analysis_support.AnalysisResultScope = Query(
        default="current",
        description="current receipts, or the receipts behind files awaiting a verdict on a suspicious review",
    ),
    disposition: Annotated[list[str] | None, Query()] = None,
    confidence: Annotated[list[str] | None, Query()] = None,
    workflow_status: Annotated[list[str] | None, Query()] = None,
    cwe: str | None = Query(default=None, max_length=256),
    agent: str | None = Query(default=None, max_length=256),
    slot: str | None = Query(default=None, max_length=256),
    file: str | None = Query(default=None, max_length=1024),
    function: str | None = Query(default=None, max_length=512),
    q: Annotated[list[str] | None, Query()] = None,
) -> code_analysis_support.AnalysisResultFilters:
    return code_analysis_support.AnalysisResultFilters(
        scope=scope,
        dispositions=tuple(disposition or ()),
        confidences=tuple(confidence or ()),
        workflow_statuses=tuple(workflow_status or ()),
        cwe=cwe,
        agent=agent,
        slot=slot,
        file=file,
        function=function,
        terms=tuple(q or ()),
    )


@router.get("/analysis-results/page")
def list_analysis_result_page(
    engagement_key: str,
    filters: Annotated[code_analysis_support.AnalysisResultFilters, Depends(_analysis_result_filters)],
    limit: int = Query(
        default=code_analysis_support.DEFAULT_ANALYSIS_RESULT_PAGE,
        ge=1,
        le=code_analysis_support.MAX_ANALYSIS_RESULT_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Analysis receipts for the operator view: paged, filtered, and compact.

    ``{scope, total, file_total, offset, count, has_more, items, facets,
    awaiting_verdict: {files, results}, not_listed: [{code, count, message}]}``.
    ``GET /analysis-results`` stays the complete listing the assess CLI reads.
    """
    engagement = get_engagement_or_404(engagement_key)
    with get_connection() as connection:
        return code_analysis_support.analysis_result_page(
            connection, engagement.id, filters, limit=limit, offset=offset
        )


@router.get("/analysis-results/{result_id}/position")
def get_analysis_result_position(
    engagement_key: str,
    result_id: int,
    filters: Annotated[code_analysis_support.AnalysisResultFilters, Depends(_analysis_result_filters)],
) -> dict[str, Any]:
    """``{index, total, previous, next}``: the receipt's place in the page order
    under these filters and the page rows beside it (``index`` null when the
    receipt is not in the filtered results)."""
    engagement = get_engagement_or_404(engagement_key)
    with get_connection() as connection:
        return code_analysis_support.analysis_result_position(
            connection, engagement.id, result_id, filters
        )


@router.get("/analysis-results/{result_id}")
def get_analysis_result(engagement_key: str, result_id: int) -> dict[str, Any]:
    """One receipt by id, superseded or not, with its standing (``current``,
    ``awaiting_verdict``, ``queue_status``, ``latest_attempt``)."""
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.get_analysis_result(engagement.id, result_id)


@router.post("/variant-checks", status_code=status.HTTP_201_CREATED)
async def create_variant_check_receipt(
    engagement_key: str,
    request: VariantCheckReceiptRequest,
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "variant_check_receipt",
        lambda engagement_id: code_analysis.record_variant_check_receipt(
            engagement_id,
            dispatch_id=request.dispatch_id,
            file_id=request.file_id,
            repo_id=request.repo_id,
            repo_generation=request.repo_generation,
            source_manifest_digest=request.source_manifest_digest,
            file_sha256=request.file_sha256,
            parent_finding_slugs=request.parent_finding_slugs,
            status_value=request.status,
            evidence_ref=request.evidence_ref,
            rationale=request.rationale,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-record variant-check",
            action=(
                f"dispatch_id={request.dispatch_id} file_id={request.file_id} "
                f"receipt_id={record['id']}"
            ),
            actor_name=record["dispatch_agent_id"],
            result="current" if record["current"] else "historical",
            metadata={
                "dispatch_id": request.dispatch_id,
                "file_id": request.file_id,
                "receipt_id": record["id"],
                "receipt_fingerprint": record["receipt_fingerprint"],
                "agent_id": record["dispatch_agent_id"],
                "agent_role": record["dispatch_agent_role"],
            },
        ),
    )


@router.get("/variant-checks")
def list_variant_check_receipts(
    engagement_key: str,
    file_id: int | None = Query(default=None, gt=0),
    repo_id: int | None = Query(default=None, gt=0),
    include_stale: bool = Query(default=False),
    limit: int = Query(
        default=code_analysis.DEFAULT_VARIANT_RECEIPT_PAGE,
        ge=1,
        le=code_analysis.MAX_VARIANT_RECEIPT_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_variant_check_receipts(
        engagement.id,
        file_id=file_id,
        repo_id=repo_id,
        include_stale=include_stale,
        limit=limit,
        offset=offset,
    )


@router.get("/variant-parents")
def get_variant_parent_set(
    engagement_key: str,
    repo_id: int = Query(gt=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.current_variant_parent_set(engagement.id, repo_id)


@router.post("/fuzz/decision", status_code=status.HTTP_201_CREATED)
async def create_fuzz_decision(
    engagement_key: str,
    request: FuzzDecisionRequest,
    response: Response,
) -> dict[str, Any]:
    engagement = await anyio.to_thread.run_sync(
        lambda: get_engagement_or_404(engagement_key)
    )
    record = await anyio.to_thread.run_sync(
        functools.partial(
            _mutate_with_audit,
            functools.partial(
                code_fuzz_completion.record_fuzz_decision,
                engagement.id,
                repo_id=request.repo_id,
                repo_generation=request.repo_generation,
                source_manifest_digest=request.source_manifest_digest,
                decision=request.decision,
                target_ids=request.target_ids,
                evidence_ref=request.evidence_ref,
                rationale=request.rationale,
            ),
            lambda record: _audit_code_mutation(
                engagement.id,
                title="code-record fuzz-decision",
                action=f"repo_id={request.repo_id} decision={request.decision}",
                metadata={
                    "repo_id": request.repo_id,
                    "repo_generation": request.repo_generation,
                    "decision_id": record["id"],
                    "decision_fingerprint": record["decision_fingerprint"],
                },
            ) if record["created"] else None,
        )
    )
    if not record["created"]:
        response.status_code = status.HTTP_200_OK
    else:
        await _broadcast(engagement.key, "fuzz_decision", record)
    return record


@router.get("/fuzz/decisions")
def list_fuzz_decisions(
    engagement_key: str,
    repo_id: int | None = Query(default=None, gt=0),
    include_stale: bool = Query(default=False),
    limit: int = Query(
        default=code_fuzz_completion.DEFAULT_FUZZ_HISTORY_PAGE,
        ge=1,
        le=code_fuzz_completion.MAX_FUZZ_HISTORY_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return code_fuzz_completion.list_fuzz_decisions(
        engagement.id,
        repo_id=repo_id,
        include_stale=include_stale,
        limit=limit,
        offset=offset,
    )


@router.get("/fuzz/state")
def get_fuzz_state(
    engagement_key: str,
    repo_id: int = Query(gt=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_fuzz_completion.get_fuzz_state(engagement.id, repo_id)


@router.post("/fuzz/campaign-receipts", status_code=status.HTTP_201_CREATED)
async def create_fuzz_campaign_receipt(
    engagement_key: str,
    request: FuzzCampaignReceiptRequest,
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "fuzz_campaign_receipt",
        lambda engagement_id: code_fuzz_completion.record_fuzz_campaign_receipt(
            engagement_id,
            dispatch_id=request.dispatch_id,
            repo_id=request.repo_id,
            repo_generation=request.repo_generation,
            source_manifest_digest=request.source_manifest_digest,
            target_id=request.target_id,
            covered_finding_slugs=request.covered_finding_slugs,
            engine=request.engine,
            sanitizers=request.sanitizers,
            run_budget_seconds=request.run_budget_seconds,
            executions=request.executions,
            outcome=request.outcome,
            crash_count=request.crash_count,
            triage_summary=request.triage_summary,
            evidence_ref=request.evidence_ref,
            rationale=request.rationale,
        ),
        audit=lambda engagement_id, record: _audit_code_mutation(
            engagement_id,
            title="code-record fuzz-campaign",
            action=(
                f"dispatch_id={request.dispatch_id} repo_id={request.repo_id} "
                f"target_id={request.target_id} receipt_id={record['id']}"
            ),
            actor_name=record["dispatch_agent_id"],
            result="covering" if record["covering"] else "non-covering",
            metadata={
                "dispatch_id": request.dispatch_id,
                "repo_id": request.repo_id,
                "receipt_id": record["id"],
                "receipt_fingerprint": record["receipt_fingerprint"],
                "outcome": request.outcome,
            },
        ),
    )


@router.get("/fuzz/campaign-receipts")
def list_fuzz_campaign_receipts(
    engagement_key: str,
    repo_id: int | None = Query(default=None, gt=0),
    include_stale: bool = Query(default=False),
    limit: int = Query(
        default=code_fuzz_completion.DEFAULT_FUZZ_HISTORY_PAGE,
        ge=1,
        le=code_fuzz_completion.MAX_FUZZ_HISTORY_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> list[dict[str, Any]]:
    engagement = get_engagement_or_404(engagement_key)
    return code_fuzz_completion.list_fuzz_campaign_receipts(
        engagement.id,
        repo_id=repo_id,
        include_stale=include_stale,
        limit=limit,
        offset=offset,
    )


# ---------------------------------------------------------------------------
# Threat model endpoints
# ---------------------------------------------------------------------------

@router.post("/threat-model")
async def create_threat_model(engagement_key: str, request: ThreatModelRecordRequest) -> dict[str, Any]:
    if request.carried_from_generation is not None:
        carried_from = request.carried_from_generation
        return await _code_mutation(
            engagement_key,
            "threat_model",
            lambda engagement_id: code_generation_carry.record_carried_threat_model(
                engagement_id,
                request.repo_id,
                repo_generation=request.repo_generation,
                source_manifest_digest=request.source_manifest_digest,
                carried_from_generation=carried_from,
            ),
            audit=lambda engagement_id, record: _audit_code_mutation(
                engagement_id,
                title=f"Threat model carried from generation {carried_from}",
                action="code_threat_model_carry",
                result=(
                    f"repo {request.repo_id} generation {request.repo_generation} "
                    f"carries the model of generation {carried_from}"
                ),
                metadata={
                    "repo_id": request.repo_id,
                    "repo_generation": request.repo_generation,
                    "carried_from_generation": carried_from,
                },
            ),
        )
    threat_model = request.threat_model or {}
    return await _code_mutation(
        engagement_key,
        "threat_model",
        lambda engagement_id: code_analysis.record_threat_model(
            engagement_id,
            repo_id=request.repo_id,
            repo_generation=request.repo_generation,
            source_manifest_digest=request.source_manifest_digest,
            threat_model=threat_model,
        ),
    )


@router.get("/threat-model/{repo_id}")
def get_threat_model(engagement_key: str, repo_id: int) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.get_threat_model(engagement.id, repo_id)


@router.get("/readiness")
def get_readiness(
    engagement_key: str,
    target_phase: Literal["classify-map", "hunt", "verify-variant", "fuzz", "complete"] = Query(),
    include_debt_paths: bool = False,
    include_coverage: bool = False,
    full_lists: bool = Query(
        default=False,
        description=(
            "Lift the cap on every blocker's sample_paths / sample_slugs / "
            "sample_item_ids list (omitted is then 0)."
        ),
    ),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.code_readiness(
        engagement.id,
        target_phase=target_phase,
        include_debt_paths=include_debt_paths,
        include_coverage=include_coverage,
        full_lists=full_lists,
    )


# ---------------------------------------------------------------------------
# Prior-art lead bindings
# ---------------------------------------------------------------------------

@router.post("/lead-bindings", status_code=status.HTTP_201_CREATED)
async def bind_code_lead(
    engagement_key: str, request: CodeLeadBindRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "lead_binding",
        lambda engagement_id: code_analysis.bind_code_lead(
            engagement_id,
            note_id=request.note_id,
            repo_id=request.repo_id,
            file_path=request.file_path,
            line_start=request.line_start,
            line_end=request.line_end,
            prior_art_ref=request.prior_art_ref,
            rationale=request.rationale,
            bound_by=request.bound_by,
        ),
    )


@router.get("/lead-bindings")
def list_code_lead_bindings(
    engagement_key: str,
    note_id: int | None = Query(default=None, ge=1),
    repo_id: int | None = Query(default=None, ge=1),
    lead_status: Literal["open", "in_progress", "resolved", "ruled_out"] | None = Query(
        default=None
    ),
    include_superseded: bool = Query(default=False),
    limit: int = Query(
        default=code_analysis.DEFAULT_LEAD_BINDING_PAGE,
        ge=1,
        le=code_analysis.MAX_LEAD_BINDING_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.list_code_lead_bindings(
        engagement.id,
        note_id=note_id,
        repo_id=repo_id,
        lead_status=lead_status,
        include_superseded=include_superseded,
        limit=limit,
        offset=offset,
    )


@router.post("/lead-bindings/{binding_id}/unbind")
async def unbind_code_lead(
    engagement_key: str, binding_id: int, request: CodeLeadUnbindRequest
) -> dict[str, Any]:
    return await _code_mutation(
        engagement_key,
        "lead_binding",
        lambda engagement_id: code_analysis.unbind_code_lead(
            engagement_id,
            binding_id,
            reason=request.reason,
        ),
    )


# ---------------------------------------------------------------------------
# Coverage endpoint
# ---------------------------------------------------------------------------

@router.get("/coverage")
def get_coverage(
    engagement_key: str,
    repo_id: int | None = Query(default=None),
    detail: str | None = Query(default=None),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    if detail == "cwe":
        return code_analysis.code_coverage_cwe_detail(engagement.id, repo_id=repo_id)
    return code_analysis.code_coverage_summary(engagement.id, repo_id=repo_id)


@router.get("/coverage/by-path")
def get_coverage_by_path(
    engagement_key: str,
    repo_id: int | None = Query(default=None),
    depth: int = Query(
        default=code_analysis.DEFAULT_COVERAGE_PATH_DEPTH,
        ge=1,
        le=code_analysis.MAX_COVERAGE_PATH_DEPTH,
        description="Directory segments below the repository root each row groups by.",
    ),
    path_prefix: list[CodePathScope] | None = Query(
        default=None,
        max_length=MAX_PATH_SCOPE_VALUES,
        description="Repeatable; a repository-relative directory or file path matched by whole segments.",
    ),
    limit: int = Query(
        default=code_analysis.DEFAULT_COVERAGE_PATH_PAGE,
        ge=1,
        le=code_analysis.MAX_COVERAGE_PATH_PAGE,
    ),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    engagement = get_engagement_or_404(engagement_key)
    return code_analysis.code_coverage_by_path(
        engagement.id,
        repo_id=repo_id,
        depth=depth,
        path_prefix=path_prefix,
        limit=limit,
        offset=offset,
    )
