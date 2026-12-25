from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Collection
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException, status

from ..code_security_policy import NATIVE_MEMORY_SAFETY_DEFECT_FAMILIES
from ..events import _engagement_or_404
from ..search import (
    canonical_finding_alias,
    is_canonical_finding_slug,
)
from . import _common, finding_change_policy, run_accounting
from ._common import (
    DUPLICATE_LINK_KIND,
    FINDING_NOTES_MAX_LENGTH,
    ROOT_CAUSE_LINK_KIND,
    SEVERITY_RANK,
    VERIFICATION_STATUSES,
    WORKFLOW_STATUS_RANK,
    WORKFLOW_STATUSES,
    SubmissionStatus,
    VerificationStatus,
    WorkflowStatus,
    _finding_confidence_tuple,
    _finding_not_found,
    _json_object,
    _json_text,
    _merge_object_text,
    _normalize_severity,
    _require_severity,
    _normalize_submission_status,
    _normalize_verification_status,
    _normalize_workflow_status,
    _require_canonical_finding_slug,
    _resolve_existing_finding_slug,
    _row_verification_status,
    _row_workflow_status,
    _serialize_finding_record,
    _stronger_severity,
)
from .cvss import CvssVectorError, base_score, versioned_vector
from .finding_details import (
    BLOCK_REASON_MAX_CHARS,
    validate_finding_details,
)
from .links import (
    _active_finding_link,
    _is_root_cause_link,
    _relationship_change,
    _require_editing_dispatch,
    _upsert_finding_link,
    finding_link_state,
    finding_links_by_finding,
)
from .proofs import (
    OPERATOR_AUTHORITY_KIND,
    OPERATOR_AUTHORITY_PROVENANCE_KEY,
    SUPERSEDED_OPERATOR_AUTHORITY_PROVENANCE_KEY,
    TERMINAL_VERIFICATION_STATUSES,
    _apply_live_evidence_health,
    _capture_current_proof_receipts_for_finding,
    finding_write_connection,
    _verification_receipts,
    operator_authority_stamp,
    proof_receipts_for_finding,
    record_finding_verification_evidence,
    verification_audit_by_transition,
    verification_audit_for_finding,
)

from .finding_next_tests import (
    PENDING_RUNTIME_PROOF,
    current_next_test,
    next_tests_by_transition,
    record_next_test,
    runtime_proof_owed_sql,
)
from .finding_snapshots import (
    StaleReasonReads,
    CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY,
    CODE_SNAPSHOT_PROVENANCE_KEY,
    CODE_SNAPSHOT_REBIND_WRITE_MODE,
    CODE_SNAPSHOT_STALE_REASON_DETAILS,
    CODE_SNAPSHOT_WRITE_MODES,
    SUPERSEDED_CODE_SNAPSHOT_PROVENANCE_KEY,
    _code_snapshot_attestation,
    _code_snapshot_binding,
    _provenance_update_preserving_author,
    _require_current_code_snapshot,
    _require_record_author_dispatch,
    _resolve_dispatch_id,
    _serialize_finding_with_code_snapshot_status,
    _serialize_findings_with_code_snapshot_status,
    cited_source_comparison,
    code_snapshot_attestation_status,
    finding_code_snapshot_metadata,
    finding_code_snapshot_status,
    finding_has_current_code_snapshot as finding_has_current_code_snapshot,
    is_file_finding,
    load_code_repo_snapshot_states as load_code_repo_snapshot_states,
    require_cited_file_location,
)
from ..sql_like import like_contains

# The modes the general finding write path takes; the rebind route owns rebind.
_CODE_SNAPSHOT_WRITE_MODES = CODE_SNAPSHOT_WRITE_MODES - {CODE_SNAPSHOT_REBIND_WRITE_MODE}


def finding_mode_sql(mode: str | None, *, location_sql: str = 'canonical_location') -> str:
    """The canonical candidate mode used by finding and proof-memory reads."""
    if mode == 'code':
        return f" AND {location_sql} LIKE 'file:%'"
    if mode == 'web':
        return f" AND COALESCE({location_sql}, '') NOT LIKE 'file:%'"
    return ''


_FINDING_PREFIX_BY_SOURCE = {
    "exploit-developer": "EX",
    "vulnerability-analyst": "VA",
    "source-analyzer": "SA",
    "recon-specialist": "RE",
    "fuzzer": "FZ",
    "osint-analyst": "OS",
    "code-architect": "CA",
    "code-vuln-hunter": "CH",
    "code-variant-hunter": "CV",
    "code-vuln-verifier": "VF",
    "surface-collector": "SC",
    "code-fuzz-engineer": "CF",
    "operator": "OP",
    "operator-review": "OR",
}

def _coalesce_workflow_status(existing: str, incoming: str, *, explicit_workflow_override: bool = False) -> WorkflowStatus:
    existing_normalized = _normalize_workflow_status(existing)
    incoming_normalized = _normalize_workflow_status(incoming)
    if existing_normalized == "merged":
        return existing_normalized
    if explicit_workflow_override:
        return incoming_normalized
    if incoming_normalized == "merged":
        return incoming_normalized
    if incoming_normalized == "false_positive":
        return incoming_normalized
    if existing_normalized == "false_positive" and not explicit_workflow_override:
        # Keep prior verifier suppression sticky for semantic rediscovery so the same
        # location/family does not silently resurrect as a new live finding.
        return existing_normalized
    return (
        incoming_normalized
        if WORKFLOW_STATUS_RANK[incoming_normalized] >= WORKFLOW_STATUS_RANK[existing_normalized]
        else existing_normalized
    )

def _coalesce_verification_status(
    existing: str,
    incoming: str,
    *,
    explicit_override: bool = False,
) -> VerificationStatus:
    existing_normalized = _normalize_verification_status(existing)
    incoming_normalized = _normalize_verification_status(incoming)
    if explicit_override:
        return incoming_normalized
    return existing_normalized

def _raise_stale_finding_conflict() -> None:
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="finding changed since it was loaded; refetch and retry",
    )


# I-21 (clobber guard): the dedup UPSERT in ``_semantic_finding_match`` matches a
# net-new record onto an existing finding by the
# ``(defect_family + root_cause_key + auth_context + canonical_location)`` tuple
# (excluding ``merged``), NOT by slug. When that match lands on a load-bearing
# finding (already ``reported`` or ``active``) under a DIFFERENT slug, a silent
# overwrite destroys a reported finding. Refuse unless the caller named that
# exact existing slug — the ``--update <slug>`` CLI opt-in, or an explicit slug
# on the raw POST. ``draft`` (still being shaped) and ``false_positive`` /
# ``merged`` (intentionally sticky) stay outside the guard so the historical
# dedup upsert behavior is preserved for them. Mirrored CLI-side in
# ``record_finding.py`` so a CLI bypass cannot defeat this HTTP enforcement.
_CLOBBER_GUARDED_WORKFLOW_STATUSES: frozenset[WorkflowStatus] = frozenset(
    {WorkflowStatus.ACTIVE, WorkflowStatus.REPORTED}
)


def _raise_finding_clobber_conflict(
    existing: dict[str, Any],
    *,
    defect_family: str,
    root_cause_key: str,
    auth_context: str,
    canonical_location: str,
) -> None:
    existing_slug = str(existing.get("slug", ""))
    existing_status = _row_workflow_status(existing)
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            f"Refusing to clobber {existing_status} finding '{existing_slug}': this record's "
            f"dedup tuple (defect_family={defect_family!r}, root_cause_key={root_cause_key!r}, "
            f"auth_context={auth_context!r}, canonical_location={canonical_location!r}) matches "
            f"it under a different slug, and merging would silently overwrite a {existing_status} "
            f"finding. If this is a distinct sibling on the same root cause, give it a DISTINCT "
            f"root_cause_key/defect_family and attach it with "
            f"`vigil assess finding link <new-slug> --root-cause {existing_slug}`; to "
            f"intentionally modify '{existing_slug}', re-record with --update {existing_slug} "
            f"(or POST with slug={existing_slug!r})."
        ),
    )


# D4 (kill re-mint guard): a KILLED (``false_positive``) finding is deliberately
# OUTSIDE the reported/active clobber-guard set above, and the sticky-FP coalesce
# (``_coalesce_workflow_status``) only fires on the EXACT dedup tuple. So two
# agents that express the SAME underlying defect at DIFFERENT canonical_locations
# — a source-line ``file:x:42`` vs a runtime endpoint URL — miss the tuple, and
# one silently RE-MINTS a finding the other already DISPROVED, with no flag.
# Guard it with a BROADER match than the exact tuple: same ``defect_family``
# (technique) AND a shared endpoint/canonical-location signal. Refuse-with-
# override — the operator either reopens the real prior kill with ``finding update``
# (the earlier kill was wrong), or forces an intentional distinct re-mint with
# ``--allow-remint`` / ``--force`` (a genuinely new finding that only coincidentally
# shares the endpoint + technique). ``merged`` stays out (it is a different concept
# — a duplicate folded elsewhere, reachable via its canonical target).
def _canonical_location_endpoint(location: str) -> str:
    """Normalize a canonical_location to a comparable endpoint signal.

    URL locations collapse to ``netloc + path`` (query/fragment/trailing-slash
    stripped) so ``/api/fetch?url=…`` and ``/api/fetch`` share a signal; ``file:``
    locations collapse to the file path (a trailing ``:line[:col]`` stripped) so two
    source findings in the same file share a signal; anything else compares by its
    stripped/lower-cased self. Empty in → empty out (an empty signal never matches).
    """
    text = (location or "").strip().lower()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        parts = urlsplit(text)
        path = parts.path.rstrip("/")
        combined = f"{parts.netloc}{path}"
        return combined or text
    if text.startswith("file:"):
        segments = text[len("file:"):].split(":")
        while len(segments) > 1 and segments[-1].isdigit():
            segments.pop()
        return "file:" + ":".join(segments)
    return text


ORIGINAL_CANONICAL_LOCATION_PROVENANCE_KEY = "original_canonical_location"
# The caller's citation of the audited run this write was performed under. Not a
# service stamp — the author asserts it — but a pointer, so it resolves at the
# door like the ``details`` run citations do.
COMMAND_RUN_PROVENANCE_KEY = "command_run_id"


def _normalize_file_location(
    connection: sqlite3.Connection,
    engagement_id: int,
    location: str,
    *,
    repo_id: int | None = None,
) -> str:
    """Re-emit a ``file:`` location repo-relative.

    ``canonical_location`` is the primary dedup key, and it was stored as
    author-supplied free text: ``file:<origin-root>/pkg/x.rb:12`` and
    ``file:pkg/x.rb:12`` describe one line of one file and collided in NOTHING —
    not the dedup tuple, not the title tier, not the killed-remint guard. The repo
    root is knowable at write time, so the normalisation was always available and
    simply never applied.

    Two properties keep it from misrouting, which matters because normalisation
    changes the dedup key:

    * The candidate prefix is a contiguous SUFFIX of a real repo root's path
      segments (longest first), so it strips the origin root the author echoed,
      not an arbitrary leading directory. The roots are the recorded
      ``repo_path``, the sealed copy it names under the engagement's current
      root (`_engagement_local_sealed_paths`), and ``source_origin_path``.
    * A one-segment candidate — the repo's own directory name — is accepted ONLY
      when the backend's file inventory corroborates it: the stripped form must
      name a known ``code_files`` path and the authored form must not. Without
      that, a repository whose directory happens to be called ``src`` would eat
      the ``src/`` of every correctly-authored path in it.

    Deliberately scoped to ``file:`` locations. URL locations keep their query
    strings, which the exact-tuple dedup tier depends on.
    """

    text = str(location or "").strip()
    if not text.startswith("file:"):
        return text
    body = text[len("file:"):].lstrip("/")
    while body.startswith("./"):
        body = body[2:]
    if not body:
        return text
    # Imported here: code_analysis_support imports this module.
    from ..code_analysis_support import _engagement_local_sealed_paths

    rows = connection.execute(
        """
        SELECT id, repo_key, snapshot_digest, repo_path, source_origin_path
        FROM code_repos
        WHERE engagement_id = ?
        """,
        (engagement_id,),
    ).fetchall()
    engagement_row = connection.execute(
        "SELECT engagement_root FROM engagements WHERE id = ?", (engagement_id,)
    ).fetchone()
    engagement_root = None if engagement_row is None else engagement_row["engagement_root"]
    candidates: list[tuple[int, str]] = []
    for row in rows:
        if repo_id is not None and int(row["id"]) != repo_id:
            continue
        # After the engagement moves, the recorded repo_path names the old
        # location; the sealed copy is read under the current root, so a path
        # copied from either one names the same file.
        located = dict(row)
        _engagement_local_sealed_paths(located, engagement_root)
        roots = dict.fromkeys(
            (located["repo_path"], row["repo_path"], row["source_origin_path"])
        )
        for raw_root in roots:
            segments = [part for part in str(raw_root or "").split("/") if part]
            for depth in range(len(segments), 0, -1):
                prefix = "/".join(segments[-depth:]) + "/"
                if body.startswith(prefix) and len(body) > len(prefix):
                    candidates.append((depth, prefix))
                    break
    if not candidates:
        return f"file:{body}"
    depth, prefix = max(candidates)
    stripped = body[len(prefix):]
    if depth == 1 and not _stripped_path_is_the_known_one(
        connection, engagement_id, body, stripped, repo_id=repo_id
    ):
        return f"file:{body}"
    return f"file:{stripped}"


def _file_path_only(location_body: str) -> str:
    """Drop a trailing ``:line[:col]`` so the body can be matched against a path."""

    segments = location_body.split(":")
    while len(segments) > 1 and segments[-1].isdigit():
        segments.pop()
    return ":".join(segments)


def _stripped_path_is_the_known_one(
    connection: sqlite3.Connection,
    engagement_id: int,
    body: str,
    stripped: str,
    *,
    repo_id: int | None,
) -> bool:
    """Does the ingested file inventory agree that ``stripped`` is the real path?"""

    params: list[Any] = [engagement_id, _file_path_only(body), _file_path_only(stripped)]
    repo_clause = ""
    if repo_id is not None:
        repo_clause = " AND repo_id = ?"
        params.append(int(repo_id))
    row = connection.execute(
        f"""
        SELECT
            SUM(CASE WHEN file_path = ? THEN 1 ELSE 0 END) AS authored,
            SUM(CASE WHEN file_path = ? THEN 1 ELSE 0 END) AS stripped
        FROM code_files
        WHERE engagement_id = ?{repo_clause}
        """,
        (params[1], params[2], params[0], *params[3:]),
    ).fetchone()
    if row is None:
        return False
    return int(row["stripped"] or 0) > 0 and int(row["authored"] or 0) == 0


# A file of at most this many lines is one line of code (a minified bundle
# behind a license comment): a line number inside it locates nothing.
SINGLE_LINE_FILE_MAX_LOC = 3
# Nor does a line of a file whose lines the structural index measured at this
# many bytes on average: every line carries many statements, so a five-line,
# twenty-megabyte webpack chunk is as line-unbound as a one-line one. Twice the
# ingest's long-line mark, so a multi-thousand-line chunk of ordinary statements
# keeps its line numbers.
LINE_UNBOUND_AVERAGE_LINE_BYTES = 1024
# The structured `details` keys that place a finding inside a file a line
# cannot locate in, in the order a match is named.
_IN_FILE_ANCHOR_KEYS = ("source_anchor", "function")


def _file_location_is_line_bound(
    connection: sqlite3.Connection, engagement_id: int, location: str
) -> bool:
    """Whether a line number in this ``file:`` location names one place in the file.

    Not in a minified bundle: one at most ``SINGLE_LINE_FILE_MAX_LOC`` lines long,
    or one whose structural index measured ``structural_source_size`` over the
    sealed ``loc`` at ``LINE_UNBOUND_AVERAGE_LINE_BYTES`` or more. Only measured
    copies of the path decide (a copy the index has not scanned says nothing
    about its line shape), and every one of them must be line-unbound. A
    location that is not ``file:``, or names no measured file, is line-bound, so
    every guard keyed on the location keeps its full strength there.
    """
    if not location.startswith("file:"):
        return True
    rows = connection.execute(
        """
        SELECT files.loc AS loc, files.structural_source_size AS size
        FROM code_files AS files
        JOIN code_repos AS repos
          ON repos.id = files.repo_id AND repos.engagement_id = files.engagement_id
        WHERE files.engagement_id = ? AND files.file_path = ?
          AND files.retired_at IS NULL AND repos.active_generation > 0
        """,
        (engagement_id, _file_path_only(location[len("file:"):])),
    ).fetchall()
    measured: list[bool] = []
    for row in rows:
        loc = int(row["loc"] or 0)
        size = int(row["size"] or 0)
        if loc <= SINGLE_LINE_FILE_MAX_LOC:
            measured.append(True)
        elif size > 0:
            measured.append(size / loc >= LINE_UNBOUND_AVERAGE_LINE_BYTES)
    return not (measured and all(measured))


def _anchor_text(details: dict[str, Any], key: str) -> str:
    return str(details.get(key, "") or "").strip()


def _shared_in_file_anchor(mine: dict[str, Any], theirs: dict[str, Any]) -> str:
    """The first anchor key both findings carry with an equal value, or ''."""
    for key in _IN_FILE_ANCHOR_KEYS:
        value = _anchor_text(mine, key)
        if value and value == _anchor_text(theirs, key):
            return key
    return ""


def _in_file_anchors_differ(mine: dict[str, Any], theirs: dict[str, Any]) -> bool:
    """Whether both findings place themselves in the file, and nowhere alike.

    Read only where a line locates nothing: two records there that carry an
    anchor key in common, with no anchor equal, name two places in the file.
    """
    if _shared_in_file_anchor(mine, theirs):
        return False
    return any(
        _anchor_text(mine, key) and _anchor_text(theirs, key)
        for key in _IN_FILE_ANCHOR_KEYS
    )


def _duplicate_advisories(
    connection: sqlite3.Connection,
    engagement_id: int,
    *,
    finding_id: int,
    finding_slug: str,
    canonical_location: str,
    root_cause_key: str,
    defect_family: str,
    auth_context: str,
    details: dict[str, Any],
) -> list[dict[str, Any]]:
    """Siblings this record probably duplicates, submitted ones first.

    Advisory, never a refusal: a legitimate variant shares an endpoint with its
    root by definition, and the exact-tuple clobber guard already owns the refusal
    semantics. What was missing is any signal at all — ``root_cause_key`` is
    author-invented free text with no collision surface, so a rediscovery landed
    silently beside the finding it repeats. A FILED sibling is linked as a
    duplicate. An unsubmitted live sibling is the common case — two lanes deriving
    one defect independently — and the second lane's work belongs on the first
    finding as corroboration, with the operator folding the second row in.
    Merged and false_positive siblings are not live findings to fold into.
    In a file whose lines locate nothing (a minified bundle,
    ``_file_location_is_line_bound``), a location match counts only with an
    equal ``source_anchor`` or ``function``.
    """

    entry_point = str(details.get("entry_point", "") or "").strip()
    parameter = str(details.get("parameter", "") or "").strip()
    root_key = str(root_cause_key or "").strip()
    location = str(canonical_location or "").strip()
    location_is_line_bound = _file_location_is_line_bound(
        connection, engagement_id, location
    )
    rows = connection.execute(
        """
        SELECT slug, title, submission_status, submission_ref, canonical_location,
               root_cause_key, details_json
        FROM assessment_findings
        WHERE engagement_id = ?
          AND id != ?
          AND (
            submission_status != 'none'
            OR status NOT IN ('merged', 'false_positive')
          )
          AND defect_family = ? AND auth_context = ?
        ORDER BY CASE WHEN submission_status != 'none' THEN 0 ELSE 1 END, id DESC
        """,
        (engagement_id, finding_id, defect_family, auth_context),
    )
    advisories: list[dict[str, Any]] = []
    for row in rows:
        sibling_details = _json_object(row["details_json"])
        reasons: list[str] = []
        if location and str(row["canonical_location"] or "").strip() == location:
            if location_is_line_bound:
                reasons.append("canonical_location")
            elif shared := _shared_in_file_anchor(details, sibling_details):
                reasons.append(f"canonical_location+{shared}")
        if root_key and str(row["root_cause_key"] or "").strip() == root_key:
            reasons.append("root_cause_key")
        if (
            entry_point
            and parameter
            and str(sibling_details.get("entry_point", "") or "").strip() == entry_point
            and str(sibling_details.get("parameter", "") or "").strip() == parameter
        ):
            reasons.append("entry_point+parameter")
        if not reasons:
            continue
        sibling_slug = str(row["slug"])
        submission_status = str(row["submission_status"] or "")
        if submission_status != "none":
            detail = (
                f"{sibling_slug} is already submission_status="
                f"'{submission_status}' and matches on "
                f"{', '.join(reasons)}. If this is the same defect, link it: "
                f"`vigil assess finding link <slug> --link-kind {DUPLICATE_LINK_KIND} "
                f"--target-kind finding --target-ref {sibling_slug}`."
            )
        else:
            detail = (
                f"{sibling_slug} (not yet submitted) matches on {', '.join(reasons)}. "
                "If this is the same defect, credit your independent derivation on it "
                f"with `vigil assess finding corroborate {sibling_slug} --dispatch <your "
                "agent_id> --reason '<what you re-derived>'` and report the duplicate; "
                f"the operator folds this record in with `vigil assess finding merge "
                f"{finding_slug} {sibling_slug} '<reason>'`."
            )
        advisories.append(
            {
                "slug": sibling_slug,
                "title": str(row["title"] or ""),
                "submission_status": submission_status,
                "submission_ref": str(row["submission_ref"] or ""),
                "matched_on": reasons,
                "detail": detail,
            }
        )
        if len(advisories) == 10:
            break
    return advisories


def _find_killed_remint_collision(
    connection,
    engagement_id: int,
    *,
    defect_family: str,
    root_cause_key: str,
    auth_context: str,
    canonical_location: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Return a WITHDRAWN finding this net-new record would silently re-mint, or None.

    Broader than the exact dedup tuple: matches an existing withdrawn finding that
    shares the same (non-empty) ``defect_family`` AND either the exact tuple OR a
    shared endpoint/canonical-location signal. Same ``defect_family`` is REQUIRED
    so a genuinely-different vuln class at the same endpoint is NOT caught.

    Two states count as withdrawn. ``false_positive`` is the evidence-backed kill:
    a completed counter-check and a decision receipt. ``disputed`` is the cheap
    one — it needs only a reason, and already leaves both the unreviewed queue and
    the report — and it is what an author reaches for when their own claim does not
    hold up. Without it here, a refuted finding fell back to ``unreviewed`` with no
    mark on it, which is indistinguishable from never having been looked at, so the
    next sweep re-filed the claim its own author had withdrawn.

    In a file whose lines locate nothing (``_file_location_is_line_bound``) the
    file is a whole bundle, so sharing it is no signal: there a withdrawn finding
    matches on an equal ``source_anchor``/``function``, or on the exact tuple
    unless the two anchors name different places. The returned row carries
    ``remint_matched_on``, the signal that matched.
    """
    family = (defect_family or "").strip()
    if not family:
        # No technique to key on; the exact-tuple sticky-FP upsert (handled by the
        # normal ``_semantic_finding_match`` path) is the only backstop here.
        return None
    new_endpoint = _canonical_location_endpoint(canonical_location)
    line_bound = _file_location_is_line_bound(
        connection, engagement_id, str(canonical_location or "").strip()
    )
    mine = details if isinstance(details, dict) else {}
    rows = connection.execute(
        """
        SELECT *
        FROM assessment_findings
        WHERE engagement_id = ?
          AND (status = 'false_positive' OR verification_status = 'disputed')
        ORDER BY id ASC
        """,
        (engagement_id,),
    ).fetchall()
    for row in rows:
        existing = dict(row)
        if str(existing.get("defect_family") or "").strip() != family:
            continue
        exact_tuple = (
            str(existing.get("root_cause_key") or "") == (root_cause_key or "")
            and str(existing.get("auth_context") or "") == (auth_context or "")
            and str(existing.get("canonical_location") or "") == (canonical_location or "")
        )
        existing_endpoint = _canonical_location_endpoint(
            str(existing.get("canonical_location") or "")
        )
        same_endpoint = bool(
            new_endpoint and existing_endpoint and new_endpoint == existing_endpoint
        )
        if line_bound:
            if exact_tuple:
                return {**existing, "remint_matched_on": "the exact dedup tuple"}
            if same_endpoint:
                return {**existing, "remint_matched_on": "the canonical-location endpoint"}
            continue
        if not same_endpoint:
            continue
        theirs = _json_object(existing.get("details_json"))
        shared = _shared_in_file_anchor(mine, theirs)
        if shared:
            return {
                **existing,
                "remint_matched_on": f"an equal details.{shared} in the same file",
            }
        if exact_tuple and not _in_file_anchors_differ(mine, theirs):
            return {**existing, "remint_matched_on": "the exact dedup tuple"}
    return None


def _raise_killed_remint_conflict(
    killed: dict[str, Any],
    *,
    defect_family: str,
    canonical_location: str,
    line_bound: bool = True,
) -> None:
    killed_slug = str(killed.get("slug", ""))
    killed_location = str(killed.get("canonical_location", ""))
    matched_on = str(killed.get("remint_matched_on", "") or "")
    # In a bundle a line cannot locate in, the guard matched on something finer
    # than the file, and a distinct finding there says where it is instead.
    where = (
        ""
        if line_bound
        else (
            " The file is a bundle a line number cannot locate in, so the guard "
            "keys on details.source_anchor (the verbatim sink expression) or "
            "details.function; a distinct defect there that carries its own "
            "anchor is not held."
        )
    )
    # The two withdrawals have different recovery routes. A kill is a suppressed
    # workflow, so it is REOPENED. A dispute is a live finding whose claim was
    # withdrawn, so `--status draft` would say nothing about the dispute — the
    # route is to re-record onto the same slug, or to settle the dispute with a
    # fresh verification.
    if _row_workflow_status(killed) == "false_positive":
        state = "killed (false_positive)"
        recovery = (
            f"If the earlier kill was WRONG and this should re-open, run `vigil assess "
            f"finding update {killed_slug} --status draft --reason \"...\"`."
        )
    else:
        state = "withdrawn (disputed)"
        recovery = (
            f"If this is the same defect, re-record onto it with `vigil assess finding "
            f"record --update {killed_slug} ...`, or settle the dispute with `vigil "
            f"assess finding verify {killed_slug} --status <disposition> --reason \"...\"`."
        )
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            f"Refusing to re-mint withdrawn finding '{killed_slug}': it was {state} "
            f"for defect_family={defect_family!r} at canonical_location "
            f"{killed_location!r}, and this net-new record targets the SAME technique + "
            f"endpoint at {canonical_location!r} under a different location/slug"
            + (f" (matched on {matched_on})" if matched_on else "")
            + f" — minting it would silently resurrect a withdrawn finding as a fresh "
            f"duplicate.{where} {recovery} "
            f"If this is a genuinely NEW finding that only coincidentally shares the "
            f"endpoint + technique, re-record with --allow-remint (a.k.a. --force) to override."
        ),
    )


# CR-31 (slug atomicity): the (engagement_id, slug) UNIQUE index in db.py is the
# hard DB-level backstop against two concurrent finding record lanes minting the
# same auto-assigned slug (e.g. both VA-012). ``BEGIN IMMEDIATE`` serializes the
# MAX-scan + INSERT so the second lane normally sees the first's committed slug,
# but we still treat the constraint as authoritative: an auto-generated slug that
# collides is retried (recomputed against the now-larger MAX), never surfaced as
# an unhandled IntegrityError / HTTP 500. The retry cap bounds the loop so a
# genuinely stuck writer fails loudly instead of spinning.
_SLUG_INSERT_MAX_ATTEMPTS = 8


def _is_slug_unique_violation(exc: sqlite3.IntegrityError) -> bool:
    message = str(exc).lower()
    return "unique" in message and "slug" in message

def _finding_state_snapshot(row: dict[str, Any] | Any) -> dict[str, str]:
    if isinstance(row, dict):
        severity_value = row.get("severity", "info")
    else:
        severity_value = row["severity"]
    return {
        "workflow_status": _row_workflow_status(row),
        "verification_status": _row_verification_status(row),
        "severity": _normalize_severity(str(severity_value)),
    }

# Columns every UPDATE of a finding row moves whether or not its content did.
_WRITE_STAMP_COLUMNS = frozenset({"row_version", "updated_at", "last_seen_at"})


def _stored_row_changed(before: Any, after: Any) -> bool:
    """Whether an UPDATE moved any stored column besides its own write stamps."""
    before_row = dict(before)
    return any(
        before_row.get(key) != after[key]
        for key in after.keys()
        if key not in _WRITE_STAMP_COLUMNS
    )


def _finding_state_changed(before: dict[str, str] | None, after: dict[str, str]) -> bool:
    if before is None:
        return True
    return any(before[key] != after[key] for key in after)


_NOTES_HISTORY_STATUS_KEY = "notes_history_status"
_NOTES_HISTORY_STATUSES = frozenset(
    {"recorded", "unchanged", "initial", "historical_gap"}
)


def _finding_content_snapshot(row: dict[str, Any] | Any) -> dict[str, str]:
    """The mutable CONTENT axes the lifecycle snapshot does not cover.

    A details / notes / canonical-location write moves none of the four lifecycle
    axes, so before this existed a details patch wrote no transition row at all
    and a clobbered key's prior value survived nowhere. Kept SEPARATE from
    ``_finding_state_snapshot`` so the lifecycle transition vocabulary and
    ``_infer_transition_action``'s inference stay exactly as they were.
    """

    if isinstance(row, dict):
        get = row.get
    else:
        def get(key: str, default: str = "") -> Any:
            return row[key] if key in row.keys() else default

    return {
        "title": str(get("title", "") or ""),
        "summary": str(get("summary", "") or ""),
        "canonical_location": str(get("canonical_location", "") or ""),
        "details_json": str(get("details_json", "{}") or "{}"),
        "evidence_ref": str(get("evidence_ref", "") or ""),
        "evidence_type": str(get("evidence_type", "") or ""),
        "notes": str(get("notes", "") or ""),
        # A rebind moves ONLY this. Without it in the snapshot, the one write
        # whose purpose is to change the source binding emitted no ledger row.
        "provenance_json": str(get("provenance_json", "{}") or "{}"),
    }

def _resolved_details(
    existing_details_json: str,
    details: dict[str, Any] | None,
    details_mode: str,
) -> str:
    """Apply the requested details mode to the stored column."""

    if details_mode == "replace":
        return _json_text(details)
    if details_mode == "append":
        return _common._append_object_text(existing_details_json, details, path="details")
    return _merge_object_text(existing_details_json, details)


# Reproduction additions a verdict's own verifier may make without another review,
# and the evidence fills that qualify alone.
_ENRICHMENT_REVIEW_AXES = frozenset({"details.steps_to_reproduce", "details.repro_runs"})
_ENRICHMENT_AXES = _ENRICHMENT_REVIEW_AXES | {"evidence_ref.fill", "evidence_type.fill"}


def _same_verifier_enrichment(
    connection, engagement_id, before, after, dispatch_agent_id,
    change: finding_change_policy.FindingChange,
) -> str | None:
    """Permit attributed reproduction additions without consuming another receipt.

    The canonical verifier of the current verdict may append reproduction steps and
    run IDs, retaining each original list as an exact prefix. Any other claim-review
    or invalidating axis, and an existing claim-review event, keeps its normal path.

    Returns ``None`` when the write is no enrichment candidate (the verdict is not
    claim-reviewed, or the write touches no enrichment axis), ``""`` when it
    qualifies, and otherwise the condition it missed, which a claim-review
    response names so the writer knows what would have kept the verdict.
    """
    if _row_verification_status(before) not in (
        finding_change_policy.CLAIM_REVIEW_VERIFICATION_STATUSES
    ):
        return None
    if not set(change.changed_axes) & _ENRICHMENT_AXES:
        return None
    if not dispatch_agent_id:
        return (
            "the write names no dispatch_agent_id (`--agent-id`), so it cannot be "
            "attributed to the verifier of the current verdict"
        )
    outside = [
        axis
        for axis, effect in change.axes
        if effect is not finding_change_policy.Effect.KEEP and axis not in _ENRICHMENT_REVIEW_AXES
    ]
    if outside:
        return (
            f"it also changes {', '.join(outside)}; only appending to "
            f"{', '.join(sorted(_ENRICHMENT_REVIEW_AXES))} (and filling an empty "
            "evidence_ref or evidence_type) is exempt"
        )
    pending = _claim_review_status(connection, engagement_id, before)['claim_transition_id']
    if pending is not None:
        return (
            f"a claim review is already pending on this verdict (transition {pending}); "
            "it settles through an independent claim_equivalence review first"
        )
    old_details, new_details = _json_object(before['details_json']), _json_object(after['details_json'])
    for axis in sorted(_ENRICHMENT_REVIEW_AXES & set(change.changed_axes)):
        key = axis.removeprefix("details.")
        previous, current = old_details.get(key, []), new_details.get(key)
        if key == "repro_runs":
            previous = finding_change_policy.comparable_run_ids(previous)
            current = finding_change_policy.comparable_run_ids(current)
        if not isinstance(previous, list) or not isinstance(current, list):
            return f"{axis} is not a list on both sides of the write"
        if current[:len(previous)] != previous:
            return (
                f"{axis} does not keep the stored list as an exact prefix; only appending "
                "is exempt, and replacing, reordering or deleting an entry needs review"
            )
    rows = connection.execute(
        "SELECT DISTINCT d.agent_id FROM assessment_finding_proof_receipts l "
        "JOIN assessment_proof_receipts p ON p.id=l.proof_receipt_id AND p.engagement_id=l.engagement_id "
        "JOIN assessment_runs r ON r.id=p.run_id AND r.producer_dispatch_id=p.producer_dispatch_id "
        "AND r.engagement_id=p.engagement_id "
        "JOIN assessment_dispatches d ON d.id=p.producer_dispatch_id AND d.engagement_id=p.engagement_id "
        "WHERE l.engagement_id=? AND l.finding_id=? AND l.transition_id=("
        "SELECT MAX(id) FROM assessment_finding_transitions WHERE engagement_id=? AND finding_id=? "
        "AND action IN ('verified_confirmed','verified_downgraded'))",
        (engagement_id, before['id'], engagement_id, before['id']),
    ).fetchall()
    verifiers = sorted(str(row['agent_id']) for row in rows)
    if verifiers == [dispatch_agent_id]:
        return ""
    if len(verifiers) == 1:
        return (
            f"dispatch {dispatch_agent_id} is not {verifiers[0]}, whose proof receipts "
            "back the current verdict; only that verifier may enrich it without review"
        )
    return (
        "the current verdict's proof receipts name "
        + (f"several dispatches ({', '.join(verifiers)})" if verifiers else "no dispatch")
        + ", so no single verifier may enrich it without review"
    )


# Detail keys whose values are command-run ids in this engagement. ``repro_runs``
# names the runs behind the authored reproduction steps; ``replay_commands`` names
# the subset a reader is told to re-execute. Both are citations, so both resolve at
# write time: an id that names nothing points at a transcript nobody can fetch.
_COMMAND_RUN_CITATION_DETAIL_KEYS = ("repro_runs", "replay_commands")


def _validate_authored_command_run_citations(
    connection, engagement_id: int, authored_details: dict[str, Any]
) -> None:
    for key in _COMMAND_RUN_CITATION_DETAIL_KEYS:
        if key not in authored_details:
            continue
        for entry in authored_details[key]:
            if type(entry) is int:
                run_id = entry
            elif isinstance(entry, str) and entry.strip().isdigit():
                run_id = int(entry.strip())
            else:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"details.{key} entry {entry!r} is not a command-run id",
                )
            if run_id < 1 or connection.execute(
                "SELECT 1 FROM assessment_command_runs WHERE engagement_id = ? AND id = ?",
                (engagement_id, run_id),
            ).fetchone() is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"details.{key} command-run id {run_id} does not belong to this "
                        "engagement; list the engagement's runs with "
                        "`vigil assess command-run list`"
                    ),
                )


def _superseded_operator_authority_provenance(
    provenance_json: str, *, supersede: bool
) -> str:
    """Move an operator-authority stamp aside once a proof-backed verdict lands.

    Deleting it would erase how the earlier verdict was reached; leaving it where
    it was would read as the authority behind the NEW one. Same treatment a
    superseded code-snapshot binding gets, for the same reason.
    """

    if not supersede:
        return provenance_json
    stamp = operator_authority_stamp(provenance_json)
    if stamp is None:
        return provenance_json
    merged = _json_object(provenance_json)
    merged.pop(OPERATOR_AUTHORITY_PROVENANCE_KEY, None)
    merged[SUPERSEDED_OPERATOR_AUTHORITY_PROVENANCE_KEY] = stamp
    return _json_text(merged)


_OPERATOR_AUTHORITY_REMEDY = (
    "record a waiver with `vigil assess finding verify <slug> "
    "--operator-authority --intel-id <id>` instead of authoring either key"
)

# The provenance blocks the SERVICE stamps, and what a caller should do instead.
# Canonical owner of the rule: the guard below reads this mapping, the merge path
# reads the untransferable set derived from it, and ``FindingProvenance`` declares
# every key so a STORED row validates against the same vocabulary. Declared is not
# authorable — the request schema cannot forbid what a stored record carries, so
# the service is the only place the distinction can live.
_SERVICE_STAMPED_PROVENANCE_REMEDIES: dict[str, str] = {
    OPERATOR_AUTHORITY_PROVENANCE_KEY: (
        "is stamped by the verification that resolves the cited intel row; "
        + _OPERATOR_AUTHORITY_REMEDY
    ),
    SUPERSEDED_OPERATOR_AUTHORITY_PROVENANCE_KEY: (
        "is stamped by the proof-backed verdict that replaces an earlier waiver, "
        "so an authored one fabricates a waiver nobody granted; "
        + _OPERATOR_AUTHORITY_REMEDY
    ),
    CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY: (
        "is stamped by the write that asserts provenance.code_snapshot, and "
        "records who asserted that binding under which audited run; send the "
        "binding and the service stamps its own attestation over it"
    ),
    SUPERSEDED_CODE_SNAPSHOT_PROVENANCE_KEY: (
        "is stamped by an audited relocation out of `file:`, which reserves the "
        "binding whose bytes were reviewed; move the finding with `vigil assess "
        "finding relocate <slug> --canonical-location <location>` instead of "
        "authoring the record of a review that did not happen"
    ),
    ORIGINAL_CANONICAL_LOCATION_PROVENANCE_KEY: (
        "is stamped when a normalisation or an audited relocation moves the "
        "location, and is the record of what the author actually wrote; an "
        "authored one plants an as-authored location nobody wrote. Record the "
        "finding at the location you reviewed"
    ),
}


# The subset a merge must not carry from the source onto the surviving target:
# each is a record ABOUT the finding it was stamped on, so the source's copy
# asserts history the target never had. ``code_snapshot_attestation`` is absent
# because it travels with the binding it attests — the merge drops it exactly
# when the target has a binding of its own. ``superseded_code_snapshot`` is
# absent because it names its own slug and is the only record of which bytes a
# relocated finding reviewed; dropping it would delete reviewed-source history.
_UNTRANSFERABLE_SERVICE_PROVENANCE_KEYS = (
    OPERATOR_AUTHORITY_PROVENANCE_KEY,
    SUPERSEDED_OPERATOR_AUTHORITY_PROVENANCE_KEY,
    ORIGINAL_CANONICAL_LOCATION_PROVENANCE_KEY,
)


def _refuse_authored_service_provenance(
    provenance: dict[str, Any] | None,
    *,
    own_verification: bool = False,
    restamps_attestation: bool = False,
) -> None:
    """Refuse a caller-authored service stamp on a provenance door.

    Every key here is written by the service and none is authorable. Each is also
    load-bearing for a reader who cannot re-derive it:

    * The operator-authority stamp is the record that an intel row resolved and a
      reason was given, so an authored one makes the waiver forgeable by anybody
      who can write provenance. Its superseded twin grants no authority at all,
      which is precisely why it matters: a forged one fabricates HISTORY, telling
      every later reader that a waiver was granted and replaced when neither
      happened.
    * The code-snapshot attestation is the record of WHO asserted the binding and
      under which audited work — the block ``code_snapshot_attestation_status``
      reads to call a binding attested, unattested or copied, and report
      readiness blocks on the last two.
    * The superseded binding asserts which bytes were reviewed before an audited
      relocation out of ``file:``.
    * The original canonical location is the location as AUTHORED, kept so a
      normalisation cannot rewrite the audit trail; authoring one plants a
      fabricated as-authored location.

    Every route that merges caller provenance onto a finding owes this refusal,
    not just the record/patch funnel: a guard on one door and not another is not
    a guard. Two exceptions, both narrow:

    ``own_verification`` — the verification that resolves the cited intel row is
    the one write that authors the live operator-authority stamp. Nothing authors
    the superseded record.

    ``restamps_attestation`` plus an incoming ``provenance.code_snapshot`` — that
    is the copied-binding case the detection exists for. The record funnel
    restamps the attestation on every write that asserts a binding and reads the
    incoming one only to record ``copied_from_finding_slug``, so nothing authored
    survives there; refusing it would delete the detection instead of hardening
    it. Both halves are required: without a binding nothing restamps, and a door
    that does not restamp at all (the relocation) would store the authored block
    verbatim.
    """

    payload = provenance or {}
    authored = [
        key
        for key in _SERVICE_STAMPED_PROVENANCE_REMEDIES
        if key in payload
        and not (key == OPERATOR_AUTHORITY_PROVENANCE_KEY and own_verification)
        and not (
            key == CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY
            and restamps_attestation
            and CODE_SNAPSHOT_PROVENANCE_KEY in payload
        )
    ]
    if not authored:
        return
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="; ".join(
            f"provenance.{key} {_SERVICE_STAMPED_PROVENANCE_REMEDIES[key]}"
            for key in authored
        ),
    )


def _validate_authored_command_run_provenance(
    connection, engagement_id: int, provenance: dict[str, Any] | None
) -> None:
    """Resolve ``provenance.command_run_id``, or refuse it.

    The same rule the ``details`` run citations get: the id names the audited run
    this write was performed under, and one that names nothing points at a
    transcript nobody can fetch. It is additionally folded into the code-snapshot
    attestation, which resolves it against a real row — so an unresolvable id
    stored on the record is a run id a reader is invited to follow and cannot.

    Typed stricter than the ``details`` citations on purpose: the attestation
    reads an ``int``, so a digit STRING would be stored on the record and
    silently ignored by the one consumer that resolves it. ``None`` is the
    field's own default — the API doors drop it before the call, and a direct
    caller that spells it out is not citing a run.
    """

    run_id = (provenance or {}).get(COMMAND_RUN_PROVENANCE_KEY)
    if run_id is None:
        return
    if type(run_id) is not int:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"provenance.{COMMAND_RUN_PROVENANCE_KEY} {run_id!r} is not a "
                "command-run id"
            ),
        )
    if run_id < 1 or connection.execute(
        "SELECT 1 FROM assessment_command_runs WHERE engagement_id = ? AND id = ?",
        (engagement_id, run_id),
    ).fetchone() is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"provenance.{COMMAND_RUN_PROVENANCE_KEY} command-run id {run_id} "
                "does not belong to this engagement; list the engagement's runs "
                "with `vigil assess command-run list`"
            ),
        )


def _require_resolvable_intel_row(
    connection, engagement_id: int, intel_id: int
) -> str | None:
    """Resolve an operator-authority citation, or refuse it.

    Intel tables allocate ids independently, so ``intel_search_index`` is the
    engagement's canonical id space — the same rows ``intel.resolve_intel_ids``
    reads. One numeric id can legitimately name several entity types, and an
    index row can outlive the record it points at, so neither "it is in the
    index" nor "some table has that id" is enough. A citation that resolves to
    nothing, or to several things, names no evidence, and the stamp would assert
    an authority no reader can follow.

    Returns the resolved row's CLI/API type (``note``, ``tech-component``, …),
    which the stamp carries: ``intel get`` takes the type as a required
    positional over ten independently numbered tables, so an id with no type
    names no table and every surface that prints a read command would have to
    guess one. ``None`` only when the index names a type this backend no longer
    maps, in which case the stamp states the id alone rather than a spelling the
    CLI cannot take.
    """

    from ..intel import _ENTITY_TO_TABLE, _INTEL_FTS_ENTITY_TYPE

    indexed = connection.execute(
        """
        SELECT entity_type FROM intel_search_index
        WHERE engagement_id = ? AND source_id = ?
        ORDER BY entity_type
        """,
        (engagement_id, intel_id),
    ).fetchall()
    live: list[str] = []
    for row in indexed:
        entity_type = str(row["entity_type"])
        table = _ENTITY_TO_TABLE.get(entity_type)
        if table is None:
            continue
        if connection.execute(
            f"SELECT 1 FROM {table} WHERE engagement_id = ? AND id = ?",
            (engagement_id, intel_id),
        ).fetchone() is not None:
            live.append(entity_type)
    if len(live) == 1:
        # Inverted from intel's own forward map so the two cannot disagree about
        # how a type is spelled on the command line.
        return {
            entity: cli_type
            for cli_type, entity in _INTEL_FTS_ENTITY_TYPE.items()
        }.get(live[0])
    if not live:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"operator authority cites intel id {intel_id}, which resolves to no "
                "live intel row in this engagement; record the out-of-snapshot "
                "evidence with `vigil assess intel record note <file.json>` and cite "
                "the id it returns"
            ),
        )
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=(
            f"operator authority cites intel id {intel_id}, which resolves to "
            f"several intel rows ({', '.join(live)}); intel tables allocate ids "
            "independently, so cite an id that names exactly one row"
        ),
    )


def _current_claim_decisions(
    connection, engagement_id: int, row, transition_id: int
) -> list[dict[str, Any]]:
    """Equivalence decisions for this claim edit that still match the stored claim.

    Each decision is compared at the digest version it was recorded with, so a
    decision recorded before the digest was versioned stays valid exactly as long
    as the claim it reviewed is unchanged.
    """
    rows = connection.execute(
        """
        SELECT payload_json FROM assessment_dispatch_decisions
        WHERE engagement_id = ? AND kind = 'claim_equivalence'
          AND json_valid(payload_json)
          AND json_extract(payload_json, '$.finding_slug') = ?
          AND json_extract(payload_json, '$.claim_transition_id') = ?
          AND superseded_by_id IS NULL
        ORDER BY id DESC
        """,
        (engagement_id, str(row["slug"]), transition_id),
    ).fetchall()
    digests: dict[int, str] = {}
    matching = []
    for decision in rows:
        payload = _json_object(decision["payload_json"])
        version = finding_change_policy.recorded_digest_version(payload)
        if version not in digests:
            digests[version] = finding_change_policy.claim_digest(row, version=version)
        if payload.get("new_claim_sha256") == digests[version]:
            matching.append(payload)
    return matching


def _claim_review_status(connection, engagement_id: int, row) -> dict[str, Any]:
    digest = finding_change_policy.claim_digest(row)
    audit = {
        "claim_review_pending": False,
        "claim_transition_id": None,
        "current_claim_sha256": digest,
        "claim_digest_version": finding_change_policy.CLAIM_DIGEST_VERSION,
    }
    if _row_verification_status(row) not in (
        finding_change_policy.CLAIM_REVIEW_VERIFICATION_STATUSES
    ):
        return audit
    latest_verification = connection.execute(
        """
        SELECT COALESCE(MAX(id), 0) AS id
        FROM assessment_finding_transitions
        WHERE engagement_id = ? AND finding_id = ?
          AND action IN ('verified_confirmed', 'verified_downgraded')
        """,
        (engagement_id, int(row["id"])),
    ).fetchone()
    latest_pending = connection.execute(
        """
        SELECT id FROM assessment_finding_transitions
        WHERE engagement_id = ? AND finding_id = ?
          AND action = 'claim_review_pending' AND id > ?
        ORDER BY id DESC LIMIT 1
        """,
        (engagement_id, int(row["id"]), int(latest_verification["id"])),
    ).fetchone()
    transition_id = int(latest_pending["id"]) if latest_pending else None
    pending = transition_id is not None
    if pending:
        decisions = _current_claim_decisions(connection, engagement_id, row, transition_id)
        if decisions:
            pending = decisions[0].get("verdict") != "equivalent"
    audit["claim_review_pending"] = pending
    audit["claim_transition_id"] = transition_id
    return audit


def _claim_editors(connection, engagement_id: int, finding_id: int) -> set[str]:
    """Dispatches that raised a claim review since the latest verification.

    The current claim is the sum of those edits, so each editor is a party to
    the claim an equivalence decision rules on. Only the validated
    ``dispatch_agent_id`` attribution names an editor: a transition's actor can
    be the caller's free-text ``source_name``, so an edit with no attributed
    dispatch contributes nothing, which leaves only the author excluded.
    """
    rows = connection.execute(
        """
        SELECT metadata_json FROM assessment_finding_transitions
        WHERE engagement_id = ? AND finding_id = ?
          AND action = 'claim_review_pending'
          AND id > (
            SELECT COALESCE(MAX(id), 0) FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ?
              AND action IN ('verified_confirmed', 'verified_downgraded')
          )
        """,
        (engagement_id, finding_id, engagement_id, finding_id),
    ).fetchall()
    editors: set[str] = set()
    for transition in rows:
        editor = _json_object(transition["metadata_json"]).get("dispatch_agent_id")
        if isinstance(editor, str) and editor.strip():
            editors.add(editor.strip())
    return editors


def validate_claim_equivalence_decision(
    connection, engagement_id: int, payload: dict[str, Any]
) -> None:
    required = (
        "finding_slug", "verdict", "claim_transition_id",
        "new_claim_sha256", "verifier_dispatch_agent_id", "reason",
    )
    if any(not payload.get(field) for field in required):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"claim_equivalence requires {', '.join(required)}",
        )
    for field in (
        "finding_slug", "verdict", "new_claim_sha256",
        "verifier_dispatch_agent_id", "reason",
    ):
        if not isinstance(payload[field], str) or not payload[field].strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"claim_equivalence {field} must be non-empty text",
            )
    if type(payload["claim_transition_id"]) is not int:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_equivalence claim_transition_id must be an integer",
        )
    if payload["verdict"] not in {"equivalent", "changed"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_equivalence verdict must be equivalent or changed",
        )
    slug = str(payload["finding_slug"])
    row = connection.execute(
        "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
        (engagement_id, slug),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="claim_equivalence finding not found",
        )
    audit = _claim_review_status(connection, engagement_id, row)
    if (
        type(payload["claim_transition_id"]) is not int
        or payload["claim_transition_id"] != audit["claim_transition_id"]
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="claim_equivalence transition is not the current claim edit",
        )
    version = payload.setdefault(
        "claim_digest_version", finding_change_policy.CLAIM_DIGEST_VERSION
    )
    if version != audit["claim_digest_version"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "claim_equivalence claim_digest_version must be "
                f"{audit['claim_digest_version']}, the version current_claim_sha256 is computed at"
            ),
        )
    if payload["new_claim_sha256"] != audit["current_claim_sha256"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="claim_equivalence digest does not match the current finding claim",
        )
    verifier_agent_id = str(payload["verifier_dispatch_agent_id"])
    verifier = connection.execute(
        "SELECT agent_role FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
        (engagement_id, verifier_agent_id),
    ).fetchone()
    if verifier is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_equivalence verifier dispatch does not exist",
        )
    if verifier["agent_role"] not in {
        "vulnerability-analyst", "code-vuln-verifier", "incident-verifier", "exploit-developer",
    }:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_equivalence requires a finding verifier dispatch",
        )
    author_id = str(_json_object(row["provenance_json"]).get("agent_id") or "")
    if author_id and verifier_agent_id == author_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="claim_equivalence requires a separate verifier dispatch",
        )
    if verifier_agent_id in _claim_editors(connection, engagement_id, int(row["id"])):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"claim_equivalence verifier {verifier_agent_id} edited the claim under "
                "review; an independent verifier dispatch must rule on it"
            ),
        )
    if payload["verdict"] == "equivalent":
        if any(
            decision.get("verdict") == "changed"
            for decision in _current_claim_decisions(
                connection, engagement_id, row, audit["claim_transition_id"]
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="a changed verdict requires a new canonical finding edit before equivalence review",
            )


def _resolved_notes(
    existing_notes: str,
    incoming: str,
    notes_mode: str,
    *,
    slug: str,
) -> str:
    """Apply the requested notes mode, bounded where the field actually grows."""

    if notes_mode == "replace":
        return incoming
    if notes_mode == "rotate":
        # The prior text is preserved verbatim on the transition row this write
        # emits (``notes_before_json``), so the pointer is a real address rather
        # than a euphemism for a delete. This is the exit for a row whose notes
        # already exceed the append cap: it is the only mode that can shrink the
        # column without discarding what was there.
        pointer = (
            f"[notes rotated {_common._utcnow_iso_dispatch()}; the prior "
            f"{len(existing_notes)} characters are on this finding's transition "
            f"ledger \u2014 read them with `vigil assess finding history {slug}`]"
        )
        return _common._append_notes(
            pointer, incoming, max_length=FINDING_NOTES_MAX_LENGTH
        )
    return _common._append_notes(
        existing_notes, incoming, max_length=FINDING_NOTES_MAX_LENGTH
    )


def _validate_sent_reply_immutability(
    existing_details: dict[str, Any], effective_details: dict[str, Any]
) -> None:
    """Keep externally sent reply records immutable; corrections append."""
    before = existing_details.get("replies")
    after = effective_details.get("replies")
    before_rows = before if isinstance(before, list) else []
    after_rows = after if isinstance(after, list) else []
    after_by_seq = {
        row.get("seq"): row
        for row in after_rows
        if isinstance(row, dict) and type(row.get("seq")) is int
    }
    sent_by_seq = {
        row.get("seq"): row
        for row in before_rows
        if isinstance(row, dict)
        and type(row.get("seq")) is int
        and row.get("sent_status") == "sent"
    }
    for seq, sent in sent_by_seq.items():
        if after_by_seq.get(seq) != sent:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"sent reply seq {seq} is immutable; append a correction "
                    "version that references it"
                ),
            )
    for row in after_rows:
        if not isinstance(row, dict) or "corrects_seq" not in row:
            continue
        if (
            row.get("event_type") != "correction"
            or row.get("corrects_seq") not in sent_by_seq
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="a correction must reference an existing sent reply",
            )


def _infer_transition_action(before: dict[str, str] | None, after: dict[str, str]) -> str:
    if before is None:
        return "created"
    if after["workflow_status"] == "merged" and before["workflow_status"] != "merged":
        return "workflow_merged"
    if after["workflow_status"] == "reported" and before["workflow_status"] != "reported":
        return "workflow_reported"
    if after["workflow_status"] == "blocked" and before["workflow_status"] != "blocked":
        return "workflow_blocked"
    if after["verification_status"] == "false_positive" and (
        before["verification_status"] != "false_positive"
        or before["workflow_status"] != "false_positive"
    ):
        return "verified_false_positive"
    if (
        before["workflow_status"] == "false_positive"
        or before["verification_status"] == "false_positive"
    ) and (
        after["workflow_status"] != "false_positive"
        and after["verification_status"] != "false_positive"
    ):
        return "operator_override"
    if after["verification_status"] == "disputed" and before["verification_status"] != "disputed":
        return "verification_disputed"
    if after["verification_status"] == "downgraded" and before["verification_status"] != "downgraded":
        return "verified_downgraded"
    if after["verification_status"] == "confirmed" and before["verification_status"] != "confirmed":
        return "verified_confirmed"
    if (
        after["verification_status"] == "pending_runtime_proof"
        and before["verification_status"] != "pending_runtime_proof"
    ):
        return "verified_pending_runtime_proof"
    if after["verification_status"] == "blocked" and before["verification_status"] != "blocked":
        return "verified_blocked"
    if (
        after["verification_status"] == "unreviewed"
        and before["verification_status"] != "unreviewed"
    ):
        return "verification_invalidated"
    return "operator_override"

def _default_transition_reason(action: str, after: dict[str, str]) -> str:
    if action == "created":
        return "Finding created."
    if action == "verified_confirmed":
        return "Verification confirmed the finding."
    if action == "verified_pending_runtime_proof":
        return "Verification accepted static evidence; runtime proof outstanding."
    if action == "verified_downgraded":
        return "Verification downgraded the finding severity."
    if action == "verified_false_positive":
        return "Verification marked the finding as a false positive."
    if action == "verified_blocked":
        return "Verification recorded the finding as blocked-for-provisioning; held out of the report."
    if action == "verification_disputed":
        return "Verification disputed the current finding assessment."
    if action == "verification_invalidated":
        return "A material finding change invalidated the prior verification."
    if action == "workflow_reported":
        return "Finding included in report output."
    if action == "workflow_merged":
        return "Finding merged into another canonical record."
    if action == "workflow_blocked":
        return "Finding workflow moved to blocked."
    if action == "details_patched":
        return "Finding details/notes rewritten; prior content preserved on this transition."
    if action == "location_relocated":
        return "Finding canonical location relocated under review."
    return f"Finding state updated to {after['workflow_status']}."

def _record_finding_transition(
    connection,
    *,
    engagement_id: int,
    finding_id: int,
    actor: str,
    action: str,
    before: dict[str, str] | None,
    after: dict[str, str],
    reason_code: str,
    reason_text: str,
    artifact_ref: str,
    metadata: dict[str, Any] | None,
    before_content: dict[str, str] | None = None,
    after_content: dict[str, str] | None = None,
    claim_axes: tuple[str, ...] = (),
) -> dict[str, Any]:
    # Content history is recorded ONLY on the axes this write actually moved.
    # Notes are the exception to prefix-based compaction: every edit keeps the
    # complete before/after values, because a later rotation or rewrite may make
    # either side the only recoverable copy. Unchanged notes stay represented by
    # a small status marker rather than duplicating the finding on every
    # lifecycle transition.
    location_before = location_after = None
    details_before = details_after = None
    notes_before = notes_after = None
    notes_history_status = "historical_gap"
    if before_content is not None and after_content is not None:
        if before_content["canonical_location"] != after_content["canonical_location"]:
            location_before = before_content["canonical_location"]
            location_after = after_content["canonical_location"]
        if before_content["details_json"] != after_content["details_json"]:
            details_before = before_content["details_json"]
            details_after = after_content["details_json"]
        if before_content["notes"] != after_content["notes"]:
            notes_before = before_content["notes"]
            notes_after = after_content["notes"]
            notes_history_status = "recorded"
        else:
            notes_history_status = "unchanged"
    elif before_content is None and after_content is not None:
        notes_history_status = "initial"
    metadata_payload = dict(metadata or {})
    if before_content is not None and after_content is not None:
        for field in ("title", "summary", "evidence_ref", "evidence_type"):
            if before_content[field] != after_content[field]:
                metadata_payload[f"{field}_before"] = before_content[field]
                metadata_payload[f"{field}_after"] = after_content[field]
    metadata_payload[_NOTES_HISTORY_STATUS_KEY] = notes_history_status
    cursor = connection.execute(
        """
        INSERT INTO assessment_finding_transitions (
            engagement_id, finding_id, actor, action,
            from_workflow_status, to_workflow_status,
            from_verification_status, to_verification_status,
            from_severity, to_severity,
            from_canonical_location, to_canonical_location,
            details_before_json, details_after_json,
            notes_before_json, notes_after_json,
            reason_code, reason_text, artifact_ref, metadata_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            engagement_id,
            finding_id,
            actor,
            action,
            None if before is None else before["workflow_status"],
            after["workflow_status"],
            None if before is None else before["verification_status"],
            after["verification_status"],
            None if before is None else before["severity"],
            after["severity"],
            location_before,
            location_after,
            details_before,
            details_after,
            notes_before,
            notes_after,
            reason_code,
            reason_text,
            artifact_ref,
            _json_text(metadata_payload),
        ),
    )
    row = connection.execute("SELECT * FROM assessment_finding_transitions WHERE id = ?", (cursor.lastrowid,)).fetchone()
    assert row is not None
    moved = list(claim_axes)
    if before is not None and before["severity"] != after["severity"]:
        moved.append("severity")
    if location_before is not None:
        moved.append("canonical_location")
    _stamp_prose_currency(
        connection,
        finding_id,
        claim_axes=moved,
        prose_written=(
            before_content is not None
            and after_content is not None
            and finding_change_policy.prose_changed(before_content, after_content)
        ),
    )
    return dict(row)


def _stamp_prose_currency(
    connection, finding_id: int, *, claim_axes: list[str], prose_written: bool
) -> None:
    """Stamp the current row_version as the last claim change and/or prose write.

    Every finding write records a transition, so this is the one place both
    stamps are taken. ``claim_changed_axes`` accumulates the axes moved since the
    prose was last written and restarts once the prose is current again.
    """
    axes = [axis for axis in finding_change_policy.CLAIM_CHANGE_AXES if axis in claim_axes]
    if not axes and not prose_written:
        return
    current = connection.execute(
        "SELECT row_version, claim_row_version, claim_changed_axes, prose_row_version "
        "FROM assessment_findings WHERE id = ?",
        (finding_id,),
    ).fetchone()
    if current is None:
        return
    claim_version = int(current["claim_row_version"] or 0)
    changed = str(current["claim_changed_axes"] or "")
    if axes:
        pending = (
            [axis for axis in changed.split(",") if axis]
            if claim_version > int(current["prose_row_version"] or 0)
            else []
        )
        changed = ",".join(
            axis for axis in finding_change_policy.CLAIM_CHANGE_AXES if axis in {*pending, *axes}
        )
        claim_version = int(current["row_version"])
    prose_version = int(current["row_version"]) if prose_written else int(current["prose_row_version"] or 0)
    connection.execute(
        "UPDATE assessment_findings SET claim_row_version = ?, claim_changed_axes = ?, "
        "prose_row_version = ? WHERE id = ?",
        (claim_version, changed, prose_version, finding_id),
    )


def _apply_relationship_change(
    connection,
    *,
    engagement_id: int,
    finding: dict[str, Any] | Any,
    actor: str,
    relationship_change: dict[str, Any] | None,
    dispatch_agent_id: str | None = None,
) -> dict[str, Any]:
    """Resolve a relationship write's verdict effect and audit a regrouping.

    Generic links add review context and change nothing. A root-cause set,
    retarget or clear is recorded as its own transition; ``eliminates_finding``
    changes what the finding claims and raises a claim review.
    """
    change = finding_change_policy.classify_finding_change(
        finding, finding, "link", [relationship_change or {"operation": "linked"}],
    )
    outcome = finding_change_policy.verdict_outcome(
        _row_verification_status(finding), change, operation="link"
    )
    if relationship_change is not None:
        finding_record = dict(finding)
        before_state = _finding_state_snapshot(finding_record)
        updated = finding_record
        if outcome is finding_change_policy.Outcome.INVALIDATE:
            cursor = connection.execute(
                """
                UPDATE assessment_findings
                SET verification_status = 'unreviewed',
                    row_version = row_version + 1,
                    updated_at = CURRENT_TIMESTAMP
                WHERE engagement_id = ? AND id = ? AND row_version = ?
                """,
                (engagement_id, int(finding_record["id"]), int(finding_record["row_version"])),
            )
            if cursor.rowcount != 1:
                _raise_stale_finding_conflict()
            updated = dict(connection.execute(
                "SELECT * FROM assessment_findings WHERE id = ?", (int(finding_record["id"]),),
            ).fetchone())
        action = {
            finding_change_policy.Outcome.INVALIDATE: "verification_invalidated",
            finding_change_policy.Outcome.CLAIM_REVIEW: "claim_review_pending",
        }.get(outcome, "relationship_recorded")
        _record_finding_transition(
            connection,
            engagement_id=engagement_id,
            finding_id=int(finding_record["id"]),
            actor=actor or "operator",
            action=action,
            before=before_state,
            after=_finding_state_snapshot(updated),
            reason_code="relationship_changed",
            reason_text=(
                f"Root-cause relationship {relationship_change.get('operation', 'changed')}; "
                f"verdict effect {outcome.value}."
            ),
            artifact_ref="",
            metadata={
                "relationship_change": relationship_change,
                "change_policy": change.audit(outcome),
                **({"dispatch_agent_id": dispatch_agent_id} if dispatch_agent_id else {}),
            },
            before_content=_finding_content_snapshot(finding_record),
            after_content=_finding_content_snapshot(updated),
        )
    return finding_change_policy.response_fields(change, outcome)

def _finding_slug(
    connection,
    engagement_id: int,
    slug: str | None,
    source_name: str,
) -> str:
    if slug:
        _require_canonical_finding_slug(slug, field="slug")
        return slug
    # A role with no prefix of its own (a reviewer, the report writer, a blue
    # role) is credited to the operator's, so every minted slug is canonical and
    # citable as a handoff finding_slug; source_name keeps the authoring role.
    prefix = _FINDING_PREFIX_BY_SOURCE.get(
        str(source_name or "").strip(), _FINDING_PREFIX_BY_SOURCE["operator"]
    )
    rows = connection.execute(
        "SELECT slug FROM assessment_findings WHERE engagement_id = ? AND slug LIKE ?",
        (engagement_id, f"{prefix}-%"),
    ).fetchall()
    max_id = 0
    for row in rows:
        row_slug = str(row["slug"] or "")
        if is_canonical_finding_slug(row_slug) and row_slug.startswith(f"{prefix}-"):
            max_id = max(max_id, int(row_slug.rsplit("-", 1)[1]))
    return f"{prefix}-{max_id + 1:03d}"

def _ensure_finding_slugs_exist(connection, engagement_id: int, slugs: list[str] | None) -> None:
    if not slugs:
        return
    for slug in slugs:
        if not connection.execute(
            "SELECT 1 FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement_id, slug),
        ).fetchone():
            raise _finding_not_found(connection, engagement_id, slug)

def _semantic_finding_match(
    connection,
    engagement_id: int,
    *,
    slug: str | None,
    defect_family: str,
    root_cause_key: str,
    canonical_location: str,
    auth_context: str,
    title: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if slug:
        row = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement_id, slug),
        ).fetchone()
        if row is not None:
            return dict(row)
    # Where a line locates nothing, one location is a whole bundle: a candidate
    # whose in-file anchors name a different place is a different defect, and
    # merging it would silently fold two findings into one.
    line_bound = _file_location_is_line_bound(
        connection, engagement_id, str(canonical_location or "").strip()
    )
    mine = details if isinstance(details, dict) else {}

    def _first_same_place(rows: Any) -> dict[str, Any] | None:
        for row in rows:
            if line_bound or not _in_file_anchors_differ(
                mine, _json_object(row["details_json"])
            ):
                return dict(row)
        return None

    if defect_family and root_cause_key:
        match = _first_same_place(connection.execute(
            """
            SELECT *
            FROM assessment_findings
            WHERE engagement_id = ?
              AND status != 'merged'
              AND defect_family = ?
              AND root_cause_key = ?
              AND auth_context = ?
              AND canonical_location = ?
            ORDER BY id ASC
            """,
            (engagement_id, defect_family, root_cause_key, auth_context, canonical_location),
        ))
        if match is not None:
            return match
    return _first_same_place(connection.execute(
        (
            """
            SELECT *
            FROM assessment_findings
            WHERE engagement_id = ?
              AND status != 'merged'
              AND title = ?
              AND canonical_location = ?
              AND auth_context = ?
            """
            + (" AND defect_family = ?" if defect_family else "")
            + """
            ORDER BY CASE WHEN status = 'false_positive' THEN 0 ELSE 1 END, id ASC
            """
        ),
        (
            (engagement_id, title, canonical_location, auth_context, defect_family)
            if defect_family
            else (engagement_id, title, canonical_location, auth_context)
        ),
    ))


# CVSS is a PAIR: the vector is the derivation and the score is its result. When
# they disagree, every downstream consumer that reads only one of them (severity
# banding, the submission export, the report render) states something the other
# half contradicts.
_CVSS_KEYS = ("cvss_score", "cvss_vector")
# CVSS scores are published to one decimal; anything closer than half a step is
# float noise, not an authoring error. Same threshold the readiness backstop uses.
_CVSS_SCORE_TOLERANCE = 0.05


def _cvss_pair_disagreement(details: dict[str, Any]) -> tuple[str, str] | None:
    """Describe how ``details``' CVSS pair contradicts itself, or ``None``.

    Returns ``(kind, message)`` where ``kind`` is ``vector_invalid``,
    ``score_not_numeric``, or ``score_mismatch``. Kept separate from the
    write-time gate so the same judgement can be REPORTED instead of enforced
    where refusing costs more than the contradiction — see ``merge_findings``.
    """
    vector = details.get("cvss_vector")
    if vector is None:
        return None
    try:
        computed = base_score(str(vector))
    except CvssVectorError as exc:
        return (
            "vector_invalid",
            f"details.cvss_vector '{vector}' is not a valid CVSS v3.1 or v4.0 base "
            f"vector: {exc}",
        )
    score = details.get("cvss_score")
    if score is None:
        return None
    try:
        stored = float(score)
    except (TypeError, ValueError):
        return (
            "score_not_numeric",
            f"details.cvss_score must be a number, got {score!r}",
        )
    if abs(stored - computed) >= _CVSS_SCORE_TOLERANCE:
        return (
            "score_mismatch",
            f"details.cvss_score={stored} disagrees with details.cvss_vector "
            f"'{vector}', which computes to {computed}; correct whichever of "
            "the two is wrong",
        )
    return None


def _validate_cvss_pair(
    authored_details: dict[str, Any], effective_details: dict[str, Any]
) -> None:
    """Reject a ``cvss_score`` that contradicts its own ``cvss_vector``, on write.

    ``authored_details`` is what this write actually CONTRIBUTES (the caller
    applies the same empty-value filter the merge write does, so a key whose
    value never lands is not authored); ``effective_details`` is the pair as it
    will be stored. The gate fires only when the write authors one of the two
    keys and judges the EFFECTIVE MERGED pair — so a patch supplying just a
    score is scored against the stored vector. Deliberately not "recompute and
    overwrite": a silent correction hides the authoring error that produced it.

    A write authoring neither key is never blocked, so a row that already holds
    a legacy mismatch stays editable — otherwise the mismatch would trap the
    very patch that fixes it. The ``cvss_vector_score_mismatch`` /
    ``cvss_vector_invalid`` report-readiness blockers remain the backstop for
    those pre-existing rows.
    """
    if not any(key in authored_details for key in _CVSS_KEYS):
        return
    problem = _cvss_pair_disagreement(effective_details)
    if problem is None:
        return
    kind, message = problem
    if kind == "vector_invalid" and "cvss_vector" not in authored_details:
        # The STORED vector was already broken; readiness owns it. Blocking here
        # would strand every later edit to the finding.
        return
    if kind == "score_mismatch" and "cvss_score" not in authored_details:
        message += (
            "; the score is the stored one, so a write that changes the vector "
            "sends the cvss_score it computes to beside it"
        )
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)


def derived_field(
    field: str, value: Any, derived_from: str, detail: str | None = None
) -> dict[str, Any]:
    """One entry of a write envelope's ``derived`` list: a value the service stored
    because the caller left it out and the rest of the write states it."""
    return {
        "field": field,
        "value": value,
        "derived_from": derived_from,
        "detail": detail or f"{field} was not supplied; stored the value of {derived_from}",
    }


# The detail key that states why a finding holds each verdict.
_VERDICT_REASON_KEYS = {"false_positive": "kill_reason", "blocked": "block_reason"}


def _stale_verdict_reasons(connection, engagement_id: int, finding_id: int) -> set[str]:
    """The verdict reason keys whose stored value predates the finding's latest
    move out of the verdict it explains.

    Such a value states a kill or block the finding has since left, so a new
    kill or block must not reuse it. A value written after that move (by
    ``finding update`` while revived, ahead of the next verdict) is current.
    """
    rows = connection.execute(
        """
        SELECT id, from_verification_status, to_verification_status,
               details_before_json, details_after_json
        FROM assessment_finding_transitions
        WHERE engagement_id = ? AND finding_id = ?
        ORDER BY id
        """,
        (engagement_id, finding_id),
    ).fetchall()
    stale: set[str] = set()
    for verdict, key in _VERDICT_REASON_KEYS.items():
        left_at = max(
            (
                int(row["id"]) for row in rows
                if row["from_verification_status"] == verdict
                and row["to_verification_status"] != verdict
            ),
            default=None,
        )
        if left_at is None:
            continue
        written_since = any(
            int(row["id"]) > left_at
            and row["details_after_json"] is not None
            and _json_object(row["details_after_json"]).get(key)
            != _json_object(row["details_before_json"]).get(key)
            for row in rows
        )
        if not written_since:
            stale.add(key)
    return stale


def _derived_verdict_reason(
    key: str, value: str, derived_from: str, existing_details: dict[str, Any], verdict: str
) -> dict[str, Any]:
    """The ``derived`` entry for a kill or block reason this verify stored,
    naming the stored reason it replaced when an earlier verdict left one."""
    previous = existing_details.get(key)
    if not (isinstance(previous, str) and previous.strip()):
        return derived_field(f"details.{key}", value, derived_from)
    return derived_field(
        f"details.{key}", value, derived_from,
        f"replaced the stored details.{key} ({previous!r}), which states an "
        f"earlier {verdict} the finding has since left, with the value of "
        f"{derived_from}",
    )


_DERIVED_VARIANCE_FIELDS = ("normal_band", "chosen_severity", "actor", "proof_receipt_id")


def _derived_variance_fields(
    authored: dict[str, Any] | None, recorded: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """``derived`` entries for the variance fields the verification filled in,
    and for an authored actor stored under the verifier's canonical agent_id."""
    if not authored or not recorded:
        return []
    entries = [
        derived_field(
            f"severity_variance.{key}", recorded[key], "this verification",
            f"severity_variance.{key}={recorded[key]!r} taken from this verification",
        )
        for key in _DERIVED_VARIANCE_FIELDS
        if authored.get(key) is None and recorded.get(key) is not None
    ]
    actor = authored.get("actor")
    if actor is not None and str(actor).strip() != str(recorded.get("actor")):
        entries.append(derived_field(
            "severity_variance.actor", recorded["actor"], "this verification",
            f"severity_variance.actor {actor!r} names the verifier dispatch by id; "
            f"stored its agent_id {recorded['actor']!r}",
        ))
    return entries


def _unattributed_band_departure(
    *,
    slug: str,
    verification_status: str,
    normal_band: str | None,
    chosen_severity: str,
    variance: dict[str, Any] | None,
    operator_authority: bool,
) -> dict[str, Any] | None:
    """Name a verdict whose severity leaves its CVSS band with no recorded reason.

    Only a confirmed or downgraded verdict is banded: report readiness reads the
    band of no other status, and a severity_variance decision attaches only to
    such a verdict, so a false_positive is never advised to record one.
    """
    if verification_status not in {"confirmed", "downgraded"}:
        return None
    if normal_band is None or chosen_severity == normal_band or variance is not None:
        return None
    if operator_authority:
        # The operator-authority stamp's reason stands for the band (ADR 0043).
        return None
    return {
        "kind": "severity_cvss_band_departure",
        "detail": (
            f"severity '{chosen_severity}' departs from the CVSS band '{normal_band}' with "
            "no severity_variance; report readiness lists it as severity_cvss_mismatch. "
            "Record why on this verification with `vigil assess agent decision --kind "
            f"severity_variance --payload-json '{{\"finding_slug\":\"{slug}\",\"reason\":"
            "\"...\"}'`, or with `--severity-variance-file <file>` holding "
            "{\"reason\": \"...\"} on the next verification, or bring the severity and "
            "the CVSS score into one band."
        ),
    }


def _versioned_cvss_details(
    details: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """``details`` with a bare ``cvss_vector`` given the prefix its base metrics name.

    Returns the details and the derived-field entry that names the prefixing
    (``None`` when the vector already had a prefix, was absent, or names no single
    version). Applied before anything scores or bands the vector, so the score and
    band a write reads are those of the vector it stores.
    """
    bare_vector = (details or {}).get("cvss_vector")
    prefixed_vector = versioned_vector(bare_vector) if isinstance(bare_vector, str) else None
    if prefixed_vector is None:
        return details, None
    return {**(details or {}), "cvss_vector": prefixed_vector}, derived_field(
        "details.cvss_vector", prefixed_vector, "details.cvss_vector",
        f"details.cvss_vector '{bare_vector}' had no version prefix; its base "
        f"metrics name {prefixed_vector.split('/', 1)[0]}, so stored "
        f"'{prefixed_vector}'",
    )


def _derived_cvss_score(
    authored_details: dict[str, Any],
    effective_details: dict[str, Any],
) -> float | None:
    """The score a vector-only write stores: what the authored vector computes to.

    The score is the vector's result, so a write that authors the vector over no
    stored score has already said what the score is, and only then is it filled.
    Returns ``None`` when the write authors a score, when the vector does not
    parse, and whenever a score is already stored: one that agrees needs
    nothing, and one that disagrees is a recorded value the vector contradicts,
    which ``_validate_cvss_pair`` refuses rather than overwrites (append mode
    likewise refuses to replace a scalar).
    """
    if "cvss_vector" not in authored_details or authored_details.get("cvss_score") is not None:
        return None
    try:
        computed = base_score(str(authored_details["cvss_vector"]))
    except CvssVectorError:
        return None
    if effective_details.get("cvss_score") is not None:
        return None
    return computed


_CHAIN_KEYS = ("chain_required", "chain_rationale")


def _validate_chain_rationale_pair(
    authored_details: dict[str, Any], effective_details: dict[str, Any]
) -> None:
    """Reject ``chain_required=true`` with no ``chain_rationale`` behind it.

    ``chain_required`` is what parks a finding as meaningful only inside a
    chain: it keeps the finding out of the report and hands an exploit-developer
    pass the follow-up. Without the rationale, the park says nothing about WHICH
    chain step it enables, and the gap only surfaces at report time as a finding
    nobody can act on — so hold the two together where they are written, the way
    ``_validate_cvss_pair`` holds the CVSS pair together.

    Same scoping as that gate: it fires only when the write AUTHORS one of the
    two keys, and judges the EFFECTIVE MERGED pair — so a patch supplying just
    the flag is scored against the stored rationale, and a legacy row that
    already holds an unexplained flag stays editable by any write that does not
    touch the pair.
    """
    if not any(key in authored_details for key in _CHAIN_KEYS):
        return
    if effective_details.get("chain_required") is not True:
        return
    if str(effective_details.get("chain_rationale") or "").strip():
        return
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=(
            "details.chain_required=true requires details.chain_rationale: name "
            "the chain step this finding enables and why its standalone impact "
            "is insufficient. Clear the flag, or supply the rationale in the "
            "same write."
        ),
    )


def create_finding(
    engagement_id: int,
    *,
    slug: str | None,
    title: str,
    severity: str,
    workflow_status: str,
    verification_status: str,
    defect_family: str,
    root_cause_key: str,
    auth_context: str,
    canonical_location: str,
    summary: str,
    evidence_ref: str,
    notes: str,
    source_name: str,
    details: dict[str, Any] | None,
    provenance: dict[str, Any] | None,
    evidence_type: str | None = None,
    submission_status: str | None = None,
    submission_platform: str | None = None,
    submission_ref: str | None = None,
    submission_url: str | None = None,
    request_variant_id: int | None,
    service_id: int | None,
    surface_id: int | None,
    links: list[dict[str, Any]] | None,
    explicit_workflow_override: bool = False,
    explicit_submission_override: bool = False,
    explicit_verification_override: bool = False,
    explicit_severity_override: bool = False,
    allow_existing_noncanonical_slug: bool = False,
    allow_remint: bool = False,
    transition_action: str | None = None,
    transition_reason_code: str = "",
    transition_reason_text: str = "",
    transition_artifact_ref: str = "",
    transition_metadata: dict[str, Any] | None = None,
    transition_actor: str = "",
    dispatch_agent_id: str | None = None,
    expected_row_version: int | None = None,
    notes_mode: str = "append",
    details_mode: str = "merge",
    code_snapshot_write_mode: str = "record",
    verification_proof_receipt_ids: list[int] | None = None,
    verification_counter_check: dict[str, Any] | None = None,
    verification_confirm_check: dict[str, Any] | None = None,
    verification_severity_variance: dict[str, Any] | None = None,
    verification_normal_severity_band: str | None = None,
    verification_next_test: dict[str, Any] | None = None,
    verification_operator_authority: bool = False,
    run_candidate: dict[str, Any] | None = None,
    change_operation: str | None = None,
    service_derived: list[dict[str, Any]] | None = None,
    service_advisories: list[dict[str, Any]] | None = None,
    _implicit_notes_append: bool = False,
    _notes_append_identity: tuple[int, bool, int | None] | None = None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    canonical_location = str(canonical_location).strip()
    # What the service filled in on the caller's behalf, and what it noticed
    # without refusing. Both ride the write envelope (and ``derived`` the
    # transition metadata), so a caller never has to diff the row to learn it.
    derived = list(service_derived or [])
    advisories = list(service_advisories or [])
    if code_snapshot_write_mode not in _CODE_SNAPSHOT_WRITE_MODES:
        raise ValueError(f"unknown code snapshot write mode: {code_snapshot_write_mode}")
    if slug:
        slug = str(slug).strip()
        if not allow_existing_noncanonical_slug:
            slug = _require_canonical_finding_slug(slug, field="slug")
    incoming_workflow_status = _normalize_workflow_status(workflow_status)
    incoming_verification_status = _normalize_verification_status(verification_status)
    incoming_severity = _require_severity(severity)
    # submission_status is its own axis: validate + default to 'none' on a true
    # INSERT. On an UPDATE (upsert match), only overwrite when the caller
    # explicitly set it — otherwise preserve the stored value so a re-record /
    # an unrelated workflow patch never clobbers external submission tracking.
    incoming_submission_status = _normalize_submission_status(submission_status)
    # Decided from the arguments alone, so the stored provenance can be resolved
    # in the same statement that writes it.
    verification_evidence_requested = any(
        (
            verification_proof_receipt_ids,
            verification_counter_check is not None,
            verification_confirm_check is not None,
            verification_severity_variance is not None,
            # An operator-authority verdict carries no receipt and no structured
            # check, so without it the terminal-verification gate below would
            # refuse the one write that is allowed to replace them.
            verification_operator_authority,
        )
    )
    # A dispatch-verified verdict replaces any operator-authority waiver the
    # finding was carrying: left in place, the stamp would read as the authority
    # behind THIS verdict.
    supersede_operator_authority = (
        verification_evidence_requested and not verification_operator_authority
    )
    promoted_run_candidate: dict[str, Any] | None = None
    # Read the CALLER's payload, before the funnel below lays the service's own
    # stamps over it: the normalisation stamp writes
    # ``original_canonical_location`` into this same object a few lines down, so a
    # refusal placed after it would be judging the service's own write.
    _refuse_authored_service_provenance(
        provenance,
        own_verification=verification_operator_authority,
        restamps_attestation=True,
    )
    decision_receipt_ids = [] if verification_operator_authority else list(
        verification_proof_receipt_ids
        or (verification_counter_check or {}).get("proof_receipt_ids", [])
    )
    with finding_write_connection(engagement.id, decision_receipt_ids) as connection:
        connection.execute("BEGIN IMMEDIATE")
        if _implicit_notes_append:
            # patch_finding has admitted only an unguarded notes append. Its
            # initial read is not the source of truth for inherited columns:
            # a verifier, relocation or material edit may have committed since.
            latest_slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
            latest = connection.execute(
                "SELECT * FROM assessment_findings WHERE engagement_id=? AND slug=?",
                (engagement.id, latest_slug),
            ).fetchone()
            if _notes_append_identity != (
                int(latest["id"]),
                _row_workflow_status(latest) == "merged",
                latest["merged_into_finding_id"],
            ):
                # Ordinary field edits commute with an append. A merge changes
                # which finding owns the issue, so a caller that validated the
                # prior source/target must reconcile that boundary explicitly.
                _raise_stale_finding_conflict()
            title = str(latest["title"])
            canonical_location = str(latest["canonical_location"])
            incoming_severity = _normalize_severity(str(latest["severity"]))
            incoming_workflow_status = _row_workflow_status(latest)
            incoming_verification_status = _row_verification_status(latest)
        if dispatch_agent_id is not None:
            dispatch_agent_id = _require_editing_dispatch(connection, engagement.id, dispatch_agent_id)
            transition_actor = dispatch_agent_id
            transition_metadata = {**(transition_metadata or {}), 'dispatch_agent_id': dispatch_agent_id}
        incoming_binding = _code_snapshot_binding(provenance, strict=True)
        # Normalise BEFORE anything reads the location — the dedup match, the
        # category guards, and the re-mint guard all key on it, so normalising
        # afterwards would leave each of them comparing a different string.
        authored_canonical_location = canonical_location
        if not _implicit_notes_append:
            canonical_location = _normalize_file_location(
                connection,
                engagement.id,
                canonical_location,
                repo_id=(incoming_binding or {}).get("repo_id"),
            )
        if canonical_location != authored_canonical_location:
            # Keep what the author wrote; the audit trail should not be rewritten
            # by a normalisation the author never saw.
            provenance = {
                **(provenance or {}),
                ORIGINAL_CANONICAL_LOCATION_PROVENANCE_KEY: authored_canonical_location,
            }
        if code_snapshot_write_mode == "patch" and incoming_binding is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "provenance.code_snapshot is reserved and cannot be changed "
                    "by a generic finding patch"
                ),
            )
        if (
            is_file_finding(canonical_location)
            and code_snapshot_write_mode == "record"
        ) or incoming_binding is not None:
            incoming_binding = _require_current_code_snapshot(
                connection, engagement.id, provenance
            )
        existing = _semantic_finding_match(
            connection,
            engagement.id,
            slug=slug,
            defect_family=defect_family,
            root_cause_key=root_cause_key,
            canonical_location=canonical_location,
            auth_context=auth_context,
            title=title,
            details=details,
        )
        if (
            is_file_finding(canonical_location)
            and code_snapshot_write_mode == "verify"
            and incoming_binding is None
        ):
            if existing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="file finding not found for verification",
                )
            # Runtime evidence may be verifier-owned while the source binding
            # remains the author's current, attested snapshot. A stale binding
            # still demands a fresh source review and explicit rebind.
            _require_current_code_snapshot(
                connection, engagement.id,
                _json_object(existing["provenance_json"]),
            )
        # A ``file:`` location names a file, and lines inside it, in the generation
        # its binding seals. Checked on every write that asserts a binding or moves
        # the location, here, before anything below can touch the verdict.
        if is_file_finding(canonical_location):
            cited_binding = None
            if code_snapshot_write_mode == "record" or incoming_binding is not None:
                cited_binding = incoming_binding
            elif (
                code_snapshot_write_mode == "patch"
                and existing is not None
                and canonical_location != str(existing["canonical_location"] or "")
            ):
                cited_binding = _code_snapshot_binding(
                    _json_object(existing["provenance_json"]), strict=False
                )
            if cited_binding is not None:
                require_cited_file_location(
                    connection, engagement.id, cited_binding, canonical_location
                )
        if code_snapshot_write_mode == "record":
            record_author = _require_record_author_dispatch(
                connection,
                engagement.id,
                existing=existing,
                provenance=provenance,
            )
            if existing is None:
                provenance = {**(provenance or {}), "agent_id": record_author}
        _validate_authored_command_run_provenance(connection, engagement.id, provenance)
        provenance_for_storage = dict(provenance or {})
        if existing is not None:
            # ``provenance.agent_id`` names the finding's original author for
            # verifier-independence checks. A later write may carry its own
            # agent_id (notably a code-snapshot verifier attestation), but that
            # cannot retroactively become the finding author. Verify still
            # receives the unsanitized payload for its nested attestation below.
            provenance_for_storage = _provenance_update_preserving_author(
                existing["provenance_json"],
                provenance,
                reject_rebind=code_snapshot_write_mode != "verify",
            )
            existing_family = str(existing["defect_family"] or "").strip().lower()
            requested_family = str(defect_family or "").strip().lower()
            if (
                code_snapshot_write_mode in {"record", "patch"}
                and requested_family
                and requested_family != existing_family
                and existing_family in NATIVE_MEMORY_SAFETY_DEFECT_FAMILIES
                and _row_verification_status(existing)
                in finding_change_policy.CLAIM_REVIEW_VERIFICATION_STATUSES
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "ordinary finding mutation cannot relabel a verified/confirmed "
                        "memory-safety defect_family; preserve the confirmed record "
                        "until the verification lifecycle kills or merges it, then "
                        "record the corrected distinct finding"
                    ),
                )
            if code_snapshot_write_mode == "record" and is_file_finding(
                canonical_location
            ) != is_file_finding(str(existing["canonical_location"])):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "finding re-record cannot change canonical-location category "
                        "between file and non-file; disposition the stored finding and "
                        "record a separately reviewed destination finding"
                    ),
                )
            existing_binding = _code_snapshot_binding(
                _json_object(existing["provenance_json"]), strict=False
            )
            if (
                code_snapshot_write_mode == "record"
                and existing_binding != incoming_binding
                and (existing_binding is not None or incoming_binding is not None)
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "finding code snapshot binding differs from the stored binding; "
                        "re-review and use finding verify to rebind it"
                    ),
                )
            # I-21: the operator "named" this exact finding only when the
            # incoming slug resolves to it (matched by slug in
            # ``_semantic_finding_match``'s first tier). A tuple/title dedup
            # match onto a DIFFERENT (or unnamed) slug is the silent-clobber
            # path — refuse it for load-bearing reported/active findings.
            named_existing_slug = bool(slug) and str(existing["slug"]) == slug
            if (
                not named_existing_slug
                and _row_workflow_status(existing) in _CLOBBER_GUARDED_WORKFLOW_STATUSES
            ):
                _raise_finding_clobber_conflict(
                    existing,
                    defect_family=defect_family,
                    root_cause_key=root_cause_key,
                    auth_context=auth_context,
                    canonical_location=canonical_location,
                )
        # D4: a true net-new INSERT (no slug/tuple/title match resolved ``existing``)
        # that nonetheless re-mints an already-DISPROVEN (false_positive) finding
        # under the broader technique+endpoint match is refused unless forced. Only
        # fires when ``existing is None`` — an exact-tuple upsert onto a sticky-FP,
        # an ``--update`` by slug, and a live active/reported dedup match all resolve
        # ``existing`` and are handled by the paths above, so this never disturbs the
        # existing sticky-FP coalesce or the reported/active clobber guard.
        if existing is None and not allow_remint:
            killed = _find_killed_remint_collision(
                connection,
                engagement.id,
                defect_family=defect_family,
                root_cause_key=root_cause_key,
                auth_context=auth_context,
                canonical_location=canonical_location,
                details=details,
            )
            if killed is not None:
                _raise_killed_remint_conflict(
                    killed,
                    defect_family=defect_family,
                    canonical_location=canonical_location,
                    line_bound=_file_location_is_line_bound(
                        connection, engagement.id, canonical_location
                    ),
                )
        if existing is not None and isinstance(details, dict) and "repro_runs" in details:
            # The same runs in the other id spelling (5 vs "5") keep the stored
            # list, so the reproduction digest a verdict bound is unchanged.
            stored_runs = _json_object(existing["details_json"]).get("repro_runs")
            if stored_runs is not None and finding_change_policy.comparable_run_ids(
                stored_runs
            ) == finding_change_policy.comparable_run_ids(details["repro_runs"]):
                details = {**details, "repro_runs": stored_runs}
        # A ``blocked`` status REQUIRES a ``block_reason`` on the create/record
        # path too — not only via /verify. Without this guard, POST /findings with
        # verification_status='blocked' and no block_reason would 201 and then
        # be silently excluded from the report (report-readiness drops 'blocked'),
        # producing a reasonless, invisible finding. Mirror verify_finding's invariant
        # (the reason may arrive in this record's details OR already be on the finding).
        if incoming_verification_status == "blocked":
            _validate_blocked_verification_details(
                incoming_details=details or {},
                existing_details=(
                    _json_object(existing["details_json"]) if existing is not None else {}
                ),
            )
        details, prefixed = _versioned_cvss_details(details)
        if prefixed is not None:
            derived.append(prefixed)
        # Every finding write — record, `finding update` (patch_finding), and the
        # verify checkpoint — funnels through here, so this is the one layer that
        # can hold cvss_score and cvss_vector to each other at write time. What
        # the write AUTHORS has to be computed the same way the write itself
        # stores it, or a value that never lands would let pre-existing data
        # reject a patch that never touched the pair.
        if existing is None or details_mode == "replace":
            # Both store the payload verbatim (`_json_text(details)`).
            authored_details = dict(details or {})
            effective_details = authored_details
        elif details_mode == "append":
            # Append accretes, so every incoming key is authored (nothing is
            # dropped as an empty no-op the way merge drops it).
            authored_details = dict(details or {})
            effective_details = _json_object(
                _common._append_object_text(
                    existing["details_json"], details, path="details"
                )
            )
        else:
            # Merge mode drops empty incoming values, so an empty CVSS key is a
            # no-op, not an authoring act.
            authored_details = {
                key: value
                for key, value in (details or {}).items()
                if value not in (None, "", [], {})
            }
            effective_details = _json_object(
                _merge_object_text(existing["details_json"], details)
            )
        derived_score = _derived_cvss_score(authored_details, effective_details)
        if derived_score is not None:
            details = {**(details or {}), "cvss_score": derived_score}
            authored_details["cvss_score"] = derived_score
            effective_details["cvss_score"] = derived_score
            derived.append(derived_field(
                "details.cvss_score", derived_score, "details.cvss_vector",
                f"details.cvss_score={derived_score} computed from details.cvss_vector "
                f"'{authored_details['cvss_vector']}'",
            ))
        withdrawal_reason = _derived_withdrawal_reason(
            incoming_status=incoming_submission_status,
            explicit_override=explicit_submission_override,
            existing=existing,
            effective_details=effective_details,
            reason_text=transition_reason_text,
        )
        if withdrawal_reason is not None:
            details = {**(details or {}), "withdrawal_reason": withdrawal_reason}
            authored_details["withdrawal_reason"] = withdrawal_reason
            effective_details["withdrawal_reason"] = withdrawal_reason
            derived.append(derived_field(
                "details.withdrawal_reason", withdrawal_reason, "reason_text"
            ))
        # The details allow-list is enforced here, server-side, so every write
        # verb meets the same vocabulary whichever client sent it (a client-side
        # check is a convenience, not the gate). Scoped to the keys this write
        # AUTHORS, and permissive for keys already stored, so a row holding a key
        # outside the vocabulary stays editable.
        existing_details = (
            _json_object(existing["details_json"]) if existing is not None else {}
        )
        validate_finding_details(
            authored_details,
            already_stored_keys=frozenset(existing_details),
            existing_details=existing_details,
            effective_details=effective_details,
        )
        _validate_authored_command_run_citations(connection, engagement.id, authored_details)
        if (
            existing is not None
            and existing_details.get("replies") != effective_details.get("replies")
        ):
            _validate_sent_reply_immutability(
                existing_details, effective_details
            )
        _validate_submission_identity(
            incoming_status=incoming_submission_status,
            explicit_override=explicit_submission_override,
            existing=existing,
            submission_ref=submission_ref,
            authored_details=authored_details,
            effective_details=effective_details,
        )
        _validate_cvss_pair(authored_details, effective_details)
        _validate_chain_rationale_pair(authored_details, effective_details)
        before_state = _finding_state_snapshot(existing) if existing is not None else None
        before_content = (
            _finding_content_snapshot(existing) if existing is not None else None
        )
        # Verify is the ONLY path that can rebind a stale file finding, so it is
        # the one write whose caller needs the transition rather than the endpoint:
        # a rebind that silently changed nothing is otherwise indistinguishable
        # from one that worked. Captured before the UPDATE, surfaced on the write
        # envelope, and recorded in the ledger.
        code_snapshot_status_before: str | None = None
        if code_snapshot_write_mode == "verify" and existing is not None:
            code_snapshot_status_before = finding_code_snapshot_status(
                connection, engagement.id, existing
            )
        row_unchanged = False
        if existing is None:
            # CR-31: allocate the slug + INSERT under the (engagement_id, slug)
            # UNIQUE backstop. An auto-assigned slug that loses a race recomputes
            # against the now-committed MAX and retries; a caller-supplied slug
            # that collides is a genuine duplicate → 409 (never a silent clobber
            # or an unhandled 500). ``slug`` truthy here means caller-supplied.
            caller_supplied_slug = bool(slug)
            cursor = None
            for attempt in range(_SLUG_INSERT_MAX_ATTEMPTS):
                resolved_slug = _finding_slug(connection, engagement.id, slug, source_name)
                try:
                    cursor = connection.execute(
                        """
                        INSERT INTO assessment_findings (
                            engagement_id, slug, title, severity, status, verification_status, defect_family, root_cause_key, auth_context,
                            canonical_location, source_name, summary, evidence_ref, notes, details_json, provenance_json, evidence_type, submission_status,
                            submission_platform, submission_ref, submission_url
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            engagement.id,
                            resolved_slug,
                            title,
                            incoming_severity,
                            incoming_workflow_status,
                            incoming_verification_status,
                            defect_family,
                            root_cause_key,
                            auth_context,
                            canonical_location,
                            source_name,
                            summary,
                            evidence_ref,
                            notes,
                            _json_text(details),
                            _json_text(provenance),
                            evidence_type,
                            incoming_submission_status,
                            submission_platform or "",
                            submission_ref or "",
                            submission_url or "",
                        ),
                    )
                    break
                except sqlite3.IntegrityError as exc:
                    if not _is_slug_unique_violation(exc):
                        raise
                    if caller_supplied_slug:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"finding slug '{resolved_slug}' already exists for this engagement",
                        ) from exc
                    if attempt == _SLUG_INSERT_MAX_ATTEMPTS - 1:
                        # Should be unreachable under BEGIN IMMEDIATE serialization;
                        # surface loudly rather than spin or return a bad slug.
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="could not allocate a unique finding slug; retry the record",
                        ) from exc
                    # Auto-assigned slug raced a concurrent insert; recompute.
                    continue
            assert cursor is not None
            row = connection.execute("SELECT * FROM assessment_findings WHERE id = ?", (cursor.lastrowid,)).fetchone()
        else:
            if expected_row_version is not None and int(existing["row_version"]) != expected_row_version:
                _raise_stale_finding_conflict()
            existing_workflow = _row_workflow_status(existing)
            existing_verification_status = _row_verification_status(existing)
            # A patch that moves no stored value is undone whole, so it bumps
            # neither row_version (the concurrency token) nor the timestamps.
            connection.execute("SAVEPOINT finding_write")
            connection.execute(
                """
                UPDATE assessment_findings
                SET title = ?,
                    severity = ?,
                    status = ?,
                    verification_status = ?,
                    defect_family = COALESCE(NULLIF(?, ''), defect_family),
                    root_cause_key = COALESCE(NULLIF(?, ''), root_cause_key),
                    auth_context = COALESCE(NULLIF(?, ''), auth_context),
                    canonical_location = COALESCE(NULLIF(?, ''), canonical_location),
                    source_name = COALESCE(NULLIF(?, ''), source_name),
                    summary = CASE WHEN ? = '' THEN summary ELSE ? END,
                    evidence_ref = COALESCE(NULLIF(?, ''), evidence_ref),
                    notes = ?,
                    details_json = ?,
                    provenance_json = ?,
                    evidence_type = COALESCE(?, evidence_type),
                    submission_status = COALESCE(?, submission_status),
                    submission_platform = COALESCE(?, submission_platform),
                    submission_ref = COALESCE(?, submission_ref),
                    submission_url = COALESCE(?, submission_url),
                    last_seen_at = CURRENT_TIMESTAMP,
                    row_version = row_version + 1,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ? AND (? IS NULL OR row_version = ?)
                """,
                (
                    title,
                    incoming_severity if explicit_severity_override else _stronger_severity(existing["severity"], incoming_severity),
                    _coalesce_workflow_status(
                        existing_workflow,
                        incoming_workflow_status,
                        explicit_workflow_override=explicit_workflow_override,
                    ),
                    _coalesce_verification_status(
                        existing_verification_status,
                        incoming_verification_status,
                        explicit_override=explicit_verification_override,
                    ),
                    defect_family,
                    root_cause_key,
                    auth_context,
                    canonical_location,
                    source_name,
                    summary,
                    summary,
                    evidence_ref,
                    # Default appends (finding record/finding verify checkpoints);
                    # "replace" overwrites so stale text can be scrubbed, "rotate"
                    # banks the accumulated text on the transition ledger.
                    _resolved_notes(
                        str(existing["notes"] or ""),
                        notes,
                        notes_mode,
                        slug=str(existing["slug"]),
                    ),
                    # CR-31: details default-merge (so checkpoints accrete keys);
                    # details_mode="replace" overwrites the whole object so
                    # cross-contaminated/stale detail keys can be fully removed,
                    # not just shadowed (merge cannot delete keys). The CLI/API
                    # require details to be present when replace is requested, so
                    # this won't silently null an unspecified payload.
                    _resolved_details(existing["details_json"], details, details_mode),
                    _superseded_operator_authority_provenance(
                        _merge_object_text(
                            existing["provenance_json"], provenance_for_storage
                        ),
                        supersede=supersede_operator_authority,
                    ),
                    evidence_type,
                    # None => COALESCE preserves the stored submission_status; a
                    # value => an explicit operator override of the submission axis.
                    incoming_submission_status if explicit_submission_override else None,
                    # None => COALESCE preserves; the identity fields are only
                    # rewritten when the caller actually supplies them.
                    submission_platform,
                    submission_ref,
                    submission_url,
                    existing["id"],
                    expected_row_version,
                    expected_row_version,
                ),
            )
            if connection.execute("SELECT changes()").fetchone()[0] != 1:
                _raise_stale_finding_conflict()
            row = connection.execute("SELECT * FROM assessment_findings WHERE id = ?", (existing["id"],)).fetchone()
            if code_snapshot_write_mode == "patch" and not _stored_row_changed(existing, row):
                connection.execute("ROLLBACK TO SAVEPOINT finding_write")
                row = connection.execute(
                    "SELECT * FROM assessment_findings WHERE id = ?", (existing["id"],)
                ).fetchone()
                row_unchanged = True
            connection.execute("RELEASE SAVEPOINT finding_write")
        assert row is not None
        finding = dict(row)
        # Stamped AFTER the row lands because the attestation names the finding it
        # justifies, and an auto-allocated slug is not known until the INSERT
        # returns. Only writes that actually asserted a binding are stamped, so a
        # patch that never touched provenance leaves a legacy row exactly as it
        # found it.
        if incoming_binding is not None:
            stored_provenance = _json_object(finding["provenance_json"])
            stored_provenance[CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY] = (
                _code_snapshot_attestation(
                    connection,
                    engagement.id,
                    incoming_provenance=provenance,
                    stored_provenance=(
                        _json_object(existing["provenance_json"])
                        if existing is not None
                        else {}
                    ),
                    finding_slug=str(finding["slug"]),
                    source_name=source_name or transition_actor,
                    write_mode=code_snapshot_write_mode,
                )
            )
            connection.execute(
                "UPDATE assessment_findings SET provenance_json = ? WHERE id = ?",
                (_json_text(stored_provenance), int(finding["id"])),
            )
            finding["provenance_json"] = _json_text(stored_provenance)
        snapshot = finding_code_snapshot_metadata(connection, engagement.id, finding)
        code_snapshot_status = snapshot["status"]
        if code_snapshot_status_before is not None:
            transition_metadata = {
                **(transition_metadata or {}),
                "code_snapshot_status_before": code_snapshot_status_before,
                "code_snapshot_status_after": code_snapshot_status,
            }
        duplicate_advisories = [] if _implicit_notes_append else _duplicate_advisories(
            connection,
            engagement.id,
            finding_id=int(finding["id"]),
            finding_slug=str(finding["slug"]),
            canonical_location=str(finding["canonical_location"] or ""),
            root_cause_key=str(finding["root_cause_key"] or ""),
            defect_family=str(finding["defect_family"] or ""),
            auth_context=str(finding["auth_context"] or ""),
            details=_json_object(finding["details_json"]),
        )
        derived_links = list(links or [])
        if request_variant_id is not None:
            derived_links.append({"link_kind": "related", "target_kind": "request_variant", "target_id": request_variant_id, "target_ref": "", "notes": "", "provenance": provenance or {}})
        if service_id is not None:
            derived_links.append({"link_kind": "related", "target_kind": "service", "target_id": service_id, "target_ref": "", "notes": "", "provenance": provenance or {}})
        if surface_id is not None:
            derived_links.append({"link_kind": "related", "target_kind": "surface", "target_id": surface_id, "target_ref": "", "notes": "", "provenance": provenance or {}})
        if evidence_ref:
            derived_links.append({
                "link_kind": "evidence",
                "target_kind": "evidence_artifact",
                "target_id": None,
                "target_ref": evidence_ref,
                "notes": "",
                "provenance": provenance or {},
                # ``evidence_ref`` is already classified as a finding column by
                # the change policy, so its automatically mirrored index link is
                # not a second relationship change.
                "implicit_evidence_ref": True,
            })
        finding_links: list[dict[str, Any]] = []
        relationship_changes: list[dict[str, Any]] = []
        for item in derived_links:
            link_kind = str(item.get("link_kind", "related"))
            target_kind = str(item.get("target_kind", "unknown"))
            target_id = item.get("target_id")
            target_ref = str(item.get("target_ref", ""))
            if target_kind == "finding" and target_ref:
                target_ref = _resolve_existing_finding_slug(
                    connection,
                    engagement.id,
                    target_ref,
                    field="target_ref",
                )
            before_link = _active_finding_link(
                connection,
                engagement.id,
                finding_id=int(finding["id"]),
                link_kind=link_kind,
                target_kind=target_kind,
                target_id=target_id,
                target_ref=target_ref,
            )
            link = _upsert_finding_link(
                connection,
                engagement.id,
                finding_id=int(finding["id"]),
                link_kind=link_kind,
                target_kind=target_kind,
                target_id=target_id,
                target_ref=target_ref,
                notes=str(item.get("notes", "")),
                provenance=item.get("provenance"),
            )
            finding_links.append(link)
            change = _relationship_change(
                operation="created",
                before=before_link,
                after=link,
            )
            if change is not None and not item.get("implicit_evidence_ref"):
                relationship_changes.append(change)
        verdict: dict[str, Any] | None = None
        if existing is not None and code_snapshot_write_mode != "verify":
            # The verdict effect is decided on the resolved stored rows, inside the
            # write transaction, so a refusal rolls the whole write back.
            operation = change_operation or code_snapshot_write_mode
            change = finding_change_policy.classify_finding_change(
                existing, finding, operation, relationship_changes,
            )
            outcome = finding_change_policy.verdict_outcome(
                _row_verification_status(existing), change, operation=operation,
            )
            if outcome is finding_change_policy.Outcome.REFUSE:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=finding_change_policy.KILLED_FINDING_REFUSAL.format(
                        axes=", ".join(change.axes_with(finding_change_policy.Effect.INVALIDATE)),
                        slug=str(existing["slug"]),
                    ),
                )
            transition_metadata = dict(transition_metadata or {})
            if relationship_changes:
                transition_metadata["relationship_change"] = (
                    relationship_changes[0]
                    if len(relationship_changes) == 1
                    else {"operation": "recorded", "changes": relationship_changes}
                )
            if any(axis.startswith("cvss.") for axis in change.changed_axes):
                transition_metadata.update({
                    "cvss_score_before": _json_object(existing["details_json"]).get("cvss_score"),
                    "cvss_score_after": _json_object(finding["details_json"]).get("cvss_score"),
                })
            enrichment_unmet = (
                _same_verifier_enrichment(
                    connection, engagement.id, existing, finding, dispatch_agent_id, change,
                )
                if code_snapshot_write_mode == "patch"
                and outcome is not finding_change_policy.Outcome.INVALIDATE
                else None
            )
            if enrichment_unmet == "":
                outcome = finding_change_policy.Outcome.KEEP
                transition_action = "details_patched"
                transition_reason_code = "verifier_enrichment"
                transition_metadata.update({
                    "enrichment": True,
                    "prior_claim_sha256": finding_change_policy.claim_digest(existing),
                    "claim_sha256": finding_change_policy.claim_digest(finding),
                })
            elif outcome is finding_change_policy.Outcome.INVALIDATE:
                connection.execute(
                    "UPDATE assessment_findings SET verification_status = 'unreviewed' WHERE id = ?",
                    (int(finding["id"]),),
                )
                finding["verification_status"] = "unreviewed"
                invalidating = change.axes_with(finding_change_policy.Effect.INVALIDATE)
                transition_action = transition_action or "verification_invalidated"
                transition_reason_code = transition_reason_code or (
                    "finding_reopened" if operation == "reopen" else "finding_content_changed"
                )
                transition_reason_text = transition_reason_text or (
                    f"Changed {', '.join(invalidating)} after verification; the prior verdict "
                    "needs a fresh proof run."
                )
            elif outcome is finding_change_policy.Outcome.CLAIM_REVIEW:
                if enrichment_unmet:
                    advisories.append({
                        "kind": "enrichment_exemption_unmet",
                        "detail": (
                            f"{existing['slug']} raised a claim review instead of a "
                            "same-verifier reproduction enrichment, which keeps the "
                            f"verdict without review: {enrichment_unmet}."
                        ),
                    })
                transition_action = transition_action or "claim_review_pending"
                transition_reason_code = transition_reason_code or "claim_text_changed"
                transition_reason_text = transition_reason_text or (
                    f"Changed {', '.join(change.axes_with(finding_change_policy.Effect.CLAIM_REVIEW))} "
                    "after verification; an independent claim_equivalence review is pending."
                )
            elif relationship_changes and transition_action is None:
                transition_action = "relationship_recorded"
                transition_reason_code = transition_reason_code or "relationship_changed"
            transition_metadata["change_policy"] = change.audit(outcome)
            verdict = finding_change_policy.response_fields(change, outcome)
        after_state = _finding_state_snapshot(finding)
        after_content = _finding_content_snapshot(finding)
        # A verify write skips the change policy above because its evidence is
        # what attests the claim it leaves standing. A terminal verify is
        # therefore a fresh verification event even when the status is the one
        # the finding already holds: without evidence it would settle a pending
        # claim review (the verified_* row it writes is what the review is
        # measured from) and carry a re-band or a CVSS change no proof attests.
        terminal_verification_asserted = (
            after_state["verification_status"] in TERMINAL_VERIFICATION_STATUSES
            and (
                before_state is None
                or before_state["verification_status"]
                != after_state["verification_status"]
                or code_snapshot_write_mode == "verify"
            )
        )
        if terminal_verification_asserted and not verification_evidence_requested:
            if code_snapshot_write_mode == "verify":
                detail = (
                    f"'{after_state['verification_status']}' is a terminal verdict, and "
                    "every terminal verify is a fresh verification event, including one "
                    "that re-asserts the status the finding already holds: pass fresh "
                    "proof_receipt_ids with a completed confirm_check (confirmed, "
                    "downgraded) or a completed counter_check (false_positive), or "
                    "record operator authority. To change only what the finding says, "
                    "use `vigil assess finding update`, whose change policy decides "
                    "whether the verdict stands"
                )
            else:
                detail = (
                    "terminal verification must use the verification endpoint with "
                    "independent proof_receipt_ids"
                )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)
        parked_for_runtime_proof = (
            after_state["verification_status"] == PENDING_RUNTIME_PROOF
        )
        if verification_next_test is not None and not parked_for_runtime_proof:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="next_test applies only to verification_status='pending_runtime_proof'",
            )
        if (
            parked_for_runtime_proof
            and verification_next_test is None
            and (
                before_state is None
                or before_state["verification_status"] != PENDING_RUNTIME_PROOF
            )
        ):
            # Every entry into the holding status carries its plan, which is what
            # lets the newest plan stand for the current park on every read.
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=_NEXT_TEST_REQUIRED_DETAIL,
            )
        transition = None
        lifecycle_changed = _finding_state_changed(before_state, after_state)
        # A pure details / notes / location rewrite moves no lifecycle axis, so
        # without this branch it wrote NO ledger row and the clobbered value was
        # unrecoverable. The row is what makes `finding history` able to answer
        # "what did this key say before".
        content_changed = (
            before_content is not None
            and after_content is not None
            and before_content != after_content
        )
        if (
            lifecycle_changed
            or content_changed
            or verification_evidence_requested
            or bool((transition_metadata or {}).get("verification_request_sha256"))
            # A revised plan for a finding already parked is its own event.
            or verification_next_test is not None
            # A root-cause regrouping is audited even when no column moved.
            or (existing is not None and bool(relationship_changes))
        ):
            action = transition_action or (
                _infer_transition_action(before_state, after_state)
                if lifecycle_changed
                else "details_patched"
            )
            actor = transition_actor or source_name or str(
                (provenance or {}).get("agent_name", "")
                or (provenance or {}).get("verified_by", "")
                or (provenance or {}).get("reviewed_by", "")
            )
            if (transition_metadata or {}).get("verification_request_sha256"):
                transition_metadata = {
                    **transition_metadata,
                    "verification_result_row_version": int(finding["row_version"]),
                }
            if derived:
                transition_metadata = {
                    **(transition_metadata or {}),
                    "derived": [entry["field"] for entry in derived],
                }
            transition = _record_finding_transition(
                connection,
                engagement_id=engagement.id,
                finding_id=int(finding["id"]),
                actor=actor,
                action=action,
                before=before_state,
                after=after_state,
                reason_code=transition_reason_code,
                reason_text=transition_reason_text or notes or _default_transition_reason(action, after_state),
                artifact_ref=transition_artifact_ref or evidence_ref,
                metadata=transition_metadata,
                before_content=before_content,
                after_content=after_content,
            )
        if verification_next_test is not None:
            assert transition is not None
            record_next_test(
                connection,
                engagement_id=engagement.id,
                finding_id=int(finding["id"]),
                transition_id=int(transition["id"]),
                next_test=verification_next_test,
            )
        next_test = current_next_test(
            connection,
            engagement.id,
            int(finding["id"]),
            after_state["verification_status"],
            workflow_status=after_state["workflow_status"],
        )
        verification_evidence = {
            "proof_receipts": [],
            "counter_check": None,
            "severity_variance": None,
            "operator_authority": None,
        }
        if verification_evidence_requested:
            assert transition is not None
            verification_evidence = record_finding_verification_evidence(
                connection,
                engagement_id=engagement.id,
                finding=finding,
                transition_id=int(transition["id"]),
                verification_status=after_state["verification_status"],
                proof_receipt_ids=list(verification_proof_receipt_ids or []),
                counter_check=verification_counter_check,
                confirm_check=verification_confirm_check,
                severity_variance=verification_severity_variance,
                normal_severity_band=verification_normal_severity_band,
                operator_authority=verification_operator_authority,
            )
            variance_derived = _derived_variance_fields(
                verification_severity_variance, verification_evidence.get("severity_variance")
            )
            if variance_derived:
                # The variance row is keyed to the transition, so its fills are
                # known only after the transition is written; the ledger names
                # them with the rest of this write's derivations.
                derived.extend(variance_derived)
                metadata = json.loads(str(transition["metadata_json"] or "{}"))
                metadata["derived"] = [entry["field"] for entry in derived]
                connection.execute(
                    "UPDATE assessment_finding_transitions SET metadata_json = ? WHERE id = ?",
                    (_json_text(metadata), int(transition["id"])),
                )
                transition = {**transition, "metadata_json": _json_text(metadata)}
            departure = _unattributed_band_departure(
                slug=str(finding["slug"]),
                verification_status=str(after_state["verification_status"]),
                normal_band=verification_normal_severity_band,
                chosen_severity=str(finding["severity"]),
                variance=verification_evidence.get("severity_variance"),
                operator_authority=verification_operator_authority,
            )
            if departure is not None:
                advisories.append(departure)
        else:
            receipt_projection = (
                _capture_current_proof_receipts_for_finding
                if _implicit_notes_append else proof_receipts_for_finding
            )
            verification_evidence["proof_receipts"] = receipt_projection(
                connection, engagement.id, int(finding["id"])
            )
            # The authority behind the verdict this write left standing, so the
            # envelope reads the same whether or not the write touched it.
            verification_evidence["operator_authority"] = operator_authority_stamp(
                finding["provenance_json"]
            )
        if run_candidate is not None:
            promoted_run_candidate = run_accounting.promote_run_candidate_with_connection(
                connection,
                engagement_id=engagement.id,
                run_id=int(run_candidate["run_id"]),
                candidate_id=int(run_candidate["candidate_id"]),
                finding_slug=str(finding["slug"]),
                reason=str(run_candidate["reason"]),
                proof_receipt_ids=list(run_candidate["proof_receipt_ids"]),
            )
    if _implicit_notes_append:
        with _common.get_connection() as connection:
            verification_evidence["proof_receipts"] = _apply_live_evidence_health(
                connection, engagement.id, verification_evidence["proof_receipts"]
            )
            duplicate_advisories = _duplicate_advisories(
                connection, engagement.id, finding_id=int(finding["id"]),
                finding_slug=str(finding["slug"]),
                canonical_location=str(finding["canonical_location"] or ""),
                root_cause_key=str(finding["root_cause_key"] or ""),
                defect_family=str(finding["defect_family"] or ""),
                auth_context=str(finding["auth_context"] or ""),
                details=_json_object(finding["details_json"]),
            )
    if evidence_ref:
        # This runs in a separate transaction from the finding INSERT/UPDATE
        # above: ``_register_artifact_reference`` opens its OWN
        # ``get_connection()`` to write the artifact-index row, and the database
        # is WAL (single writer) with sqlite3's default 5 s busy-timeout, so
        # calling it inside the still-open ``BEGIN IMMEDIATE`` finding
        # transaction would block ~5 s and then hit "database is locked". The
        # ``evidence_artifact_id`` back-fill below could in principle ride the
        # finding transaction, but only by registering the artifact first — the
        # registration is the uncloseable separate writer, and the
        # report-readiness ``finding_evidence_unindexed`` gate keys on the
        # presence of that index row (from the registration), not on
        # ``evidence_artifact_id``. A crash after registration but before this
        # back-fill leaves ``evidence_artifact_id`` NULL but the artifact
        # indexed, which does NOT raise a false ``finding_evidence_unindexed``
        # and self-heals on the next record/verify write.
        indexed, artifact_id = _index_after_commit(
            engagement.id, str(finding["slug"]), evidence_ref, "evidence",
            source_name, advisories,
        )
        if indexed:
            try:
                with _common.get_connection() as connection:
                    connection.execute(
                        """
                        UPDATE assessment_findings
                        SET evidence_artifact_id = ?
                        WHERE id = ? AND row_version = ? AND evidence_ref = ?
                        """,
                        (
                            artifact_id,
                            int(finding["id"]),
                            int(finding["row_version"]),
                            str(finding["evidence_ref"]),
                        ),
                    )
                    finding = connection.execute(
                        "SELECT * FROM assessment_findings WHERE id = ?",
                        (int(finding["id"]),),
                    ).fetchone()
            except sqlite3.OperationalError as exc:
                if not _is_lock_contention(exc):
                    raise
                # The back-fill self-heals on the next record/verify write, and
                # the index row readiness keys on already landed.
    for link in finding_links:
        if (
            str(link.get("target_kind") or "") in {"evidence_artifact", "artifact"}
            and link.get("target_ref")
            and str(link.get("target_ref")) != evidence_ref  # indexed just above
        ):
            _index_after_commit(
                engagement.id, str(finding["slug"]), str(link.get("target_ref") or ""),
                "evidence", source_name, advisories,
            )
    # The write envelope carries the snapshot standing too, like every finding
    # projection, so a rebind is readable at the one verb whose purpose is to
    # move it. Reuses the status computed inside the transaction; the optional
    # evidence-artifact back-fill above cannot change it.
    record = _serialize_finding_record(finding)
    record["code_snapshot_status"] = code_snapshot_status
    record["source_repository_name"] = snapshot["source_repository_name"]
    record["code_snapshot_stale_reason"] = snapshot["stale_reason"]
    record["code_snapshot_attestation_status"] = code_snapshot_attestation_status(
        record
    )
    record["proof_receipts"] = verification_evidence["proof_receipts"]
    record["next_test"] = next_test
    if code_snapshot_status_before is not None:
        record["code_snapshot_status_before"] = code_snapshot_status_before
    return {
        "finding": record,
        # True only for a patch whose every value already matched the stored
        # row: nothing on the finding row was written, row_version included.
        "unchanged": row_unchanged,
        "links": finding_links,
        "transition": transition,
        # Always present so a caller can read it unconditionally; empty on a clean
        # record. A backstop for the CLI-side preflight, so a raw POST is warned too.
        "duplicate_advisories": duplicate_advisories,
        "derived": derived,
        "advisories": advisories,
        "run_candidate": promoted_run_candidate,
        **(verdict or {}),
        **verification_evidence,
    }

def update_finding(
    engagement_id: int,
    *,
    slug: str,
    title: str,
    severity: str | None = None,
    workflow_status: str | None = None,
    verification_status: str | None = None,
    defect_family: str,
    root_cause_key: str,
    auth_context: str,
    canonical_location: str,
    summary: str,
    evidence_ref: str,
    notes: str,
    source_name: str,
    details: dict[str, Any] | None,
    provenance: dict[str, Any] | None,
    evidence_type: str | None = None,
    submission_status: str | None = None,
) -> dict[str, Any]:
    # severity / workflow_status / verification_status are partial-update fields:
    # ``None`` means "preserve the existing value". Passing a value sets the
    # matching ``explicit_*_override`` flag so the caller can deliberately
    # overwrite; ``None`` leaves the override False, and ``create_finding`` then
    # coalesces the (default) incoming value against the semantically-matched
    # existing row via ``_coalesce_*`` / ``_stronger_severity`` — i.e. the existing
    # stronger/sticky value is preserved. The defaults below therefore only take
    # effect when there is NO existing finding to match (a true create), so an
    # update that omits them never overwrites a confirmed/reported lifecycle.
    result = create_finding(
        engagement_id,
        slug=slug,
        title=title,
        severity=severity if severity is not None else "info",
        workflow_status=workflow_status if workflow_status is not None else "draft",
        verification_status=verification_status if verification_status is not None else "unreviewed",
        defect_family=defect_family,
        root_cause_key=root_cause_key,
        auth_context=auth_context,
        canonical_location=canonical_location,
        summary=summary,
        evidence_ref=evidence_ref,
        notes=notes,
        source_name=source_name,
        details=details,
        provenance=provenance,
        evidence_type=evidence_type,
        submission_status=submission_status,
        request_variant_id=None,
        service_id=None,
        surface_id=None,
        links=None,
        explicit_workflow_override=workflow_status is not None,
        explicit_submission_override=submission_status is not None,
        explicit_verification_override=verification_status is not None,
        explicit_severity_override=severity is not None,
        allow_existing_noncanonical_slug=True,
    )
    return result["finding"]

def patch_finding(
    engagement_id: int,
    *,
    slug: str,
    title: str | None = None,
    severity: str | None = None,
    workflow_status: str | None = None,
    verification_status: str | None = None,
    defect_family: str | None = None,
    root_cause_key: str | None = None,
    auth_context: str | None = None,
    canonical_location: str | None = None,
    summary: str | None = None,
    evidence_ref: str | None = None,
    notes: str | None = None,
    dispatch_agent_id: str | None = None,
    source_name: str | None = None,
    details: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    evidence_type: str | None = None,
    submission_status: str | None = None,
    submission_platform: str | None = None,
    submission_ref: str | None = None,
    submission_url: str | None = None,
    transition_action: str | None = None,
    transition_reason_code: str = "",
    transition_reason_text: str = "",
    transition_artifact_ref: str = "",
    transition_metadata: dict[str, Any] | None = None,
    allow_verification_mutation: bool = False,
    expected_row_version: int | None = None,
    notes_mode: str = "append",
    details_mode: str = "merge",
    verification_proof_receipt_ids: list[int] | None = None,
    verification_counter_check: dict[str, Any] | None = None,
    verification_confirm_check: dict[str, Any] | None = None,
    verification_severity_variance: dict[str, Any] | None = None,
    verification_normal_severity_band: str | None = None,
    verification_next_test: dict[str, Any] | None = None,
    verification_operator_authority: bool = False,
    service_derived: list[dict[str, Any]] | None = None,
    service_advisories: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if canonical_location is not None:
        canonical_location = str(canonical_location).strip()
    if notes_mode == "replace" and notes is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="notes_mode='replace' requires notes",
        )
    if details_mode == "replace" and details is None:
        # Replace overwrites the whole details object; without an explicit
        # details payload it would silently null the column. Reject (mirrors the
        # notes_mode='replace' guard).
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="details_mode='replace' requires details",
        )
    if (
        notes_mode in {"replace", "rotate"} or details_mode == "replace"
    ) and (type(expected_row_version) is not int or expected_row_version < 1):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="replacement modes require a positive expected_row_version",
        )

    implicit_notes_append = (
        expected_row_version is None
        and notes_mode == "append" and isinstance(notes, str) and bool(notes)
        and details_mode != "replace"
        and not allow_verification_mutation and not verification_operator_authority
        and not verification_proof_receipt_ids
        and verification_counter_check is None and verification_confirm_check is None
        and verification_severity_variance is None and verification_normal_severity_band is None
        and verification_next_test is None
        and transition_action is None and transition_reason_code != "claim_retracted"
        and all(value is None for value in (
            title, severity, workflow_status, verification_status, defect_family,
            root_cause_key, auth_context, canonical_location, summary, evidence_ref,
            details, provenance, evidence_type, submission_status, submission_platform,
            submission_ref, submission_url,
        ))
    )

    engagement = _engagement_or_404(engagement_id)
    # Imported here: code_analysis imports this module.
    from ..code_analysis import finding_accounts_for_files, finding_anchor_lapse_advisories

    with _common.get_connection() as connection:
        slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
        existing = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, slug),
        ).fetchone()
        # A status move announces un-accounted files only when this finding's
        # anchors still accounted for them; a move between two non-reportable
        # statuses un-accounts nothing new.
        accounted_before = finding_accounts_for_files(connection, engagement.id, int(existing["id"]))

    existing_workflow = _row_workflow_status(existing)
    existing_verification = _row_verification_status(existing)
    current_row_version = int(existing["row_version"])

    if canonical_location is not None and is_file_finding(
        canonical_location
    ) != is_file_finding(str(existing["canonical_location"])):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "generic finding patch cannot change canonical-location category "
                "between file and non-file; re-record and review the finding through "
                "the destination workflow"
            ),
        )

    if not allow_verification_mutation:
        if verification_status is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="verification lifecycle changes must use POST /findings/{slug}/verify",
            )
        if workflow_status in {"false_positive", "merged"}:
            detail = (
                "false_positive workflow changes must use POST /findings/{slug}/verify"
                if workflow_status == "false_positive"
                else "merged workflow changes must use POST /findings/merge"
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)
        if existing_workflow == "merged" and workflow_status is not None and workflow_status != "merged":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="merged findings cannot be reopened via patch",
            )
        # Reopening for re-triage withdraws the prior verdict: an explicit draft, a
        # workflow out of a kill, or any workflow decision on a disputed verdict.
        if workflow_status is not None and (
            workflow_status == "draft"
            or existing_workflow == "false_positive"
            or existing_verification == "disputed"
        ):
            change_operation = "reopen"
            killed_as = (
                "verification_status" if existing_verification == "false_positive"
                else "workflow_status" if existing_workflow == "false_positive"
                else ""
            )
            if killed_as and not transition_reason_text.strip():
                # A reopen clears the kill as surely as a reviving verify does, and
                # its derived reason would leave nothing saying why the kill was wrong.
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"reason_text (`finding update --reason`) is required to reopen "
                        f"{slug} from {killed_as} 'false_positive' to workflow "
                        f"'{workflow_status}': a killed finding brought back needs its "
                        "reason stated (what the kill got wrong), not derived"
                    ),
                )
            if existing_verification == "disputed" and transition_action is None:
                # Re-queues a contested verdict for verification without forcing one.
                transition_action = "verification_recleared"
        elif transition_reason_code == "claim_retracted":
            change_operation = "retract"
        else:
            change_operation = "patch"
    else:
        change_operation = None

    result = create_finding(
        engagement.id,
        slug=slug,
        title=title if title is not None else str(existing["title"]),
        severity=severity if severity is not None else str(existing["severity"]),
        workflow_status=workflow_status if workflow_status is not None else _row_workflow_status(existing),
        verification_status=verification_status if verification_status is not None else _row_verification_status(existing),
        defect_family=defect_family or "",
        root_cause_key=root_cause_key or "",
        auth_context=auth_context or "",
        canonical_location=(
            str(existing["canonical_location"])
            if canonical_location is None
            else canonical_location
        ),
        summary="" if summary is None else summary,
        evidence_ref=evidence_ref or "",
        notes="" if notes is None else notes,
        # Discovery attribution is immutable on patch. ``source_name`` names
        # the mutation actor and is retained in transition audit when state changes.
        source_name="",
        details=details,
        provenance=provenance,
        evidence_type=evidence_type,
        submission_status=submission_status,
        submission_platform=submission_platform,
        submission_ref=submission_ref,
        submission_url=submission_url,
        request_variant_id=None,
        service_id=None,
        surface_id=None,
        links=None,
        explicit_workflow_override=workflow_status is not None,
        explicit_submission_override=submission_status is not None,
        explicit_verification_override=verification_status is not None,
        explicit_severity_override=severity is not None,
        allow_existing_noncanonical_slug=True,
        transition_action=transition_action,
        transition_reason_code=transition_reason_code,
        transition_reason_text=transition_reason_text,
        transition_artifact_ref=transition_artifact_ref,
        transition_metadata=transition_metadata,
        transition_actor=source_name,
        dispatch_agent_id=dispatch_agent_id,
        expected_row_version=(
            None if implicit_notes_append else
            current_row_version if expected_row_version is None else expected_row_version
        ),
        notes_mode=notes_mode,
        details_mode=details_mode,
        code_snapshot_write_mode=(
            "verify" if allow_verification_mutation else "patch"
        ),
        verification_proof_receipt_ids=verification_proof_receipt_ids,
        verification_counter_check=verification_counter_check,
        verification_confirm_check=verification_confirm_check,
        verification_severity_variance=verification_severity_variance,
        verification_normal_severity_band=verification_normal_severity_band,
        verification_next_test=verification_next_test,
        verification_operator_authority=verification_operator_authority,
        change_operation=change_operation,
        service_derived=service_derived,
        service_advisories=service_advisories,
        _implicit_notes_append=implicit_notes_append,
        _notes_append_identity=(
            (int(existing["id"]), existing_workflow == "merged", existing["merged_into_finding_id"])
            if implicit_notes_append else None
        ),
    )
    result["finding"]["verification_invalidated"] = bool(result.get("verification_invalidated"))
    if accounted_before and result["finding"].get("workflow_status") != existing_workflow:
        # A kill (any move off a reportable status) stops this finding accounting
        # for the files its `finding` receipts alone held.
        lapsed = finding_anchor_lapse_advisories(engagement.id, slug)
        if lapsed:
            result["advisories"] = [*(result.get("advisories") or []), *lapsed]
    return result

# Documented (not hard-enforced) vocabulary for what a blocked finding is
# waiting on. hunting.md: unblock_requirements.kind names the class of the
# missing precondition; a light type check only — an unknown kind is NOT a 400
# (mirrors the free-text/forward-compatible posture of probe result_status).
_UNBLOCK_REQUIREMENT_KINDS = frozenset({"account", "line", "device", "credential", "access"})


def _validate_unblock_requirements(value: Any) -> None:
    """Light shape check for ``details.unblock_requirements`` on a blocked finding.

    Optional. When present it must be an object; ``kind`` (if present) must be a
    string, but its VALUE is not enum-enforced so a new kind does not require a
    backend redeploy. ``description`` / ``requested_from`` are advisory free-text.
    """
    if value is None:
        return
    if not isinstance(value, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="details.unblock_requirements must be an object",
        )
    kind = value.get("kind")
    if kind is not None and not isinstance(kind, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="details.unblock_requirements.kind must be a string",
        )


def _submission_status_move(
    *, incoming_status: str, explicit_override: bool, existing: Any
) -> tuple[str, str]:
    """``(stored, resulting)`` submission status for this write.

    On a true INSERT the incoming value always lands; on an upsert it lands only
    when the caller explicitly set the axis (otherwise COALESCE preserves the
    stored one). Computing what the write actually RESULTS in gates a net-new
    finding recorded straight into 'submitted' exactly like a patch.
    """
    stored_status = (
        _normalize_submission_status(existing["submission_status"])
        if existing is not None
        else SubmissionStatus.NONE
    )
    resulting_status = (
        incoming_status if (existing is None or explicit_override) else stored_status
    )
    return stored_status, resulting_status


def _derived_withdrawal_reason(
    *,
    incoming_status: str,
    explicit_override: bool,
    existing: Any,
    effective_details: dict[str, Any],
    reason_text: str,
) -> str | None:
    """The write's own reason, for a move to ``withdrawn`` that names no other.

    ``withdrawn`` needs ``details.withdrawal_reason``; a write that moves the
    axis there and states its reason (``reason_text``) has already given it.
    """
    stored_status, resulting_status = _submission_status_move(
        incoming_status=incoming_status, explicit_override=explicit_override,
        existing=existing,
    )
    if resulting_status != SubmissionStatus.WITHDRAWN or resulting_status == stored_status:
        return None
    current = effective_details.get("withdrawal_reason")
    if isinstance(current, str) and current.strip():
        return None
    reason = str(reason_text or "")
    return reason if reason.strip() else None


def _validate_submission_identity(
    *,
    incoming_status: str,
    explicit_override: bool,
    existing: Any,
    submission_ref: str | None,
    authored_details: dict[str, Any],
    effective_details: dict[str, Any],
) -> None:
    """A non-``none`` submission status must name the report it refers to.

    Enforced on a NEW TRANSITION only — the write that actually moves the axis —
    never on every patch. A hard requirement on any patch would freeze exactly the
    legacy rows that need backfilling: they already carry a status with no ref, so
    an unrelated workflow patch would become unwritable.

    ``withdrawn`` additionally requires a reason. It is the one status that
    asserts a RESEARCHER action rather than a program decision, so the record has
    to say why; mirrors ``block_reason`` in accepting a reason already stored.
    """

    stored_status, resulting_status = _submission_status_move(
        incoming_status=incoming_status, explicit_override=explicit_override,
        existing=existing,
    )
    if resulting_status == SubmissionStatus.NONE or resulting_status == stored_status:
        return
    resolved_ref = submission_ref
    if not (isinstance(resolved_ref, str) and resolved_ref.strip()):
        resolved_ref = (
            str(existing["submission_ref"] or "") if existing is not None else ""
        )
    if not resolved_ref.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"submission_ref is required when moving submission_status to "
                f"'{resulting_status}'; a submission state with no referent cannot "
                "be joined back to the report it describes"
            ),
        )
    if resulting_status != SubmissionStatus.WITHDRAWN:
        return
    reason = authored_details.get("withdrawal_reason") or effective_details.get(
        "withdrawal_reason"
    )
    if not (isinstance(reason, str) and reason.strip()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "details.withdrawal_reason is required when submission_status is "
                "'withdrawn'"
            ),
        )


def _validate_blocked_verification_details(
    *,
    incoming_details: dict[str, Any],
    existing_details: dict[str, Any],
) -> None:
    """A ``blocked`` verification disposition REQUIRES a ``block_reason``.

    Mirrors the intel precedent (``intel._validate_cve_attempted_blocked``): the
    reason (why the exploit attempt could not even start) may arrive in this
    verify's ``details`` OR already exist on the finding, but it must be present
    (non-empty, <=500 chars) after the verify applies. This is a genuine
    validation invariant — a hard 400 — not an advisory heuristic.
    """
    block_reason = incoming_details.get("block_reason")
    if not (isinstance(block_reason, str) and block_reason.strip()):
        block_reason = existing_details.get("block_reason")
    if not isinstance(block_reason, str) or not block_reason.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="details.block_reason is required when disposition='blocked'",
        )
    if len(block_reason) > BLOCK_REASON_MAX_CHARS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"details.block_reason exceeds {BLOCK_REASON_MAX_CHARS} characters",
        )
    _validate_unblock_requirements(
        incoming_details.get("unblock_requirements", existing_details.get("unblock_requirements"))
    )


_NEXT_TEST_REQUIRED_DETAIL = (
    "pending_runtime_proof verification requires a structured next_test "
    "{hypothesis, confirm_if, falsify_if, route_hint, prerequisites}: the runtime "
    "test still owed, the observation that confirms the claim, and the observation "
    "that disproves it"
)
def _verification_replay(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: sqlite3.Row | dict[str, Any] | None,
    request_sha256: str,
    evidence_ref: str,
) -> dict[str, Any] | None:
    """Recognize only this exact decision while its resulting row is unchanged."""
    if finding is None:
        return None
    transition = connection.execute(
        "SELECT * FROM assessment_finding_transitions "
        "WHERE engagement_id=? AND finding_id=? ORDER BY id DESC LIMIT 1",
        (engagement_id, int(finding["id"])),
    ).fetchone()
    if transition is None:
        return None
    metadata = _json_object(transition["metadata_json"])
    if (
        metadata.get("verification_request_sha256") != request_sha256
        or metadata.get("verification_result_row_version") != int(finding["row_version"])
        or finding_code_snapshot_status(connection, engagement_id, finding) == "stale"
    ):
        return None
    record = _serialize_finding_with_code_snapshot_status(connection, engagement_id, finding)
    audit = verification_audit_by_transition(
        connection, engagement_id, int(finding["id"]), [int(transition["id"])]
    )[int(transition["id"])]
    return {
        "already_applied": True,
        "finding": record,
        "transition": dict(transition),
        "links": [dict(row) for row in connection.execute(
            "SELECT * FROM assessment_finding_links WHERE engagement_id=? AND finding_id=? "
            "AND link_kind='evidence' AND target_kind='evidence_artifact' "
            "AND target_ref=? AND retired_at IS NULL",
            (engagement_id, int(finding["id"]), evidence_ref),
        ).fetchall()] if evidence_ref else [],
        "proof_receipts": record["proof_receipts"],
        "counter_check": next(iter(audit["counter_checks"]), None),
        "severity_variance": next(iter(audit["severity_variances"]), None),
        "operator_authority": operator_authority_stamp(finding["provenance_json"]),
        "duplicate_advisories": _duplicate_advisories(
            connection, engagement_id, finding_id=int(finding["id"]),
            finding_slug=str(finding["slug"]),
            canonical_location=str(finding["canonical_location"] or ""),
            root_cause_key=str(finding["root_cause_key"] or ""),
            defect_family=str(finding["defect_family"] or ""),
            auth_context=str(finding["auth_context"] or ""),
            details=_json_object(finding["details_json"]),
        ),
        # A replay stores nothing, so it fills nothing in.
        "derived": [],
        "advisories": [],
        "run_candidate": None,
    }


def _resume_verification_artifacts(
    engagement_id: int,
    slug: str,
    result: dict[str, Any],
    evidence_ref: str,
    artifact_ref: str,
    source_name: str,
) -> dict[str, Any]:
    """Finish the original operation's idempotent post-commit artifact indexing."""
    advisories = result.setdefault("advisories", [])
    if evidence_ref:
        indexed, artifact_id = _index_after_commit(
            engagement_id, slug, evidence_ref, "evidence", source_name, advisories,
        )
        if indexed:
            try:
                with _common.get_connection() as connection:
                    cursor = connection.execute(
                        "UPDATE assessment_findings SET evidence_artifact_id=? "
                        "WHERE id=? AND row_version=? AND evidence_ref=?",
                        (artifact_id, result["finding"]["id"], result["finding"]["row_version"], evidence_ref),
                    )
                    if cursor.rowcount:
                        result["finding"]["evidence_artifact_id"] = artifact_id
            except sqlite3.OperationalError as exc:
                if not _is_lock_contention(exc):
                    raise
                # As in create_finding: the back-fill self-heals on the next
                # record/verify write, and the index row readiness keys on landed.
    if artifact_ref:
        _index_after_commit(
            engagement_id, slug, artifact_ref, "verification-artifact", source_name, advisories,
        )
    advisories.extend(_replayed_kill_anchor_lapses(engagement_id, slug, result))
    return result


def _replayed_kill_anchor_lapses(
    engagement_id: int, slug: str, replay: dict[str, Any]
) -> list[dict[str, Any]]:
    """The `finding_anchor_lapsed` advisories the replayed write's lost response carried.

    A replayed verify that moved the finding off a reportable status was a kill,
    and the original response named the files it un-accounted; the replay names
    them again from current state.
    """
    # Imported here: code_analysis imports this module.
    from ..code_analysis import finding_anchor_lapse_advisories, finding_has_live_variant_parent
    from ..code_analysis_support import _REPORTABLE_FINDING_STATUSES

    transition = replay.get("transition") or {}
    before, after = transition.get("from_workflow_status"), transition.get("to_workflow_status")
    if before == after or before not in _REPORTABLE_FINDING_STATUSES:
        return []
    # A variant child accounted for nothing before the kill either (the live
    # path's `finding_accounts_for_files` reads the same root condition).
    if finding_has_live_variant_parent(engagement_id, slug):
        return []
    return finding_anchor_lapse_advisories(engagement_id, slug)


def _is_lock_contention(exc: sqlite3.OperationalError) -> bool:
    return "locked" in str(exc).lower()


def _index_after_commit(
    engagement_id: int,
    slug: str,
    path: str,
    kind: str,
    source_name: str,
    advisories: list[dict[str, Any]],
) -> tuple[bool, int | None]:
    """Index a path a committed finding write cites, as a side-effect registration.

    See :func:`register_after_commit`; a finding write must not be repeated (a
    repeat records a second row or splits the history), so the contention remedy
    is the explicit registration.
    """
    return register_after_commit(
        engagement_id,
        path,
        advisories,
        committed=f"the {slug} write committed",
        refused_next_step="Do not repeat the finding write.",
        contention_next_step=(
            f"Do not repeat the finding write: index it with `vigil assess artifact register "
            f"{path} --kind {kind} --finding {slug}`."
        ),
        kind=kind,
        producer_agent_role=source_name or None,
        related_finding_slug=slug,
    )


def register_after_commit(
    engagement_id: int,
    path: str,
    advisories: list[dict[str, Any]],
    *,
    committed: str,
    refused_next_step: str,
    contention_next_step: str,
    **metadata: Any,
) -> tuple[bool, int | None]:
    """Implicitly register ``path`` after the write that cites it committed.

    Runs as its own writer after the owning transaction committed, so database
    contention or an index refusal here must not fail the request (a 503 "retry
    shortly" or a 409 reads as a failed write and invites a repeat or a split).
    It returns ``(False, None)`` and names the committed write (``committed``),
    what did not land, and the next step in ``advisories``; ``(True,
    artifact_id)`` otherwise.
    """
    try:
        return True, _common._register_artifact_reference(
            engagement_id, path, implicit=True, **metadata,
        )
    except HTTPException as exc:
        advisories.append({
            "kind": "artifact_index_refused",
            "detail": (
                f"{committed}; the artifact index refused {path}: {exc.detail}. "
                f"{refused_next_step}"
            ),
        })
        return False, None
    except sqlite3.OperationalError as exc:
        if not _is_lock_contention(exc):
            raise
        advisories.append({
            "kind": "artifact_index_contention",
            "detail": (
                f"{committed}; indexing {path} as its {metadata.get('kind')} artifact met "
                f"database write contention and did not land. {contention_next_step}"
            ),
        })
        return False, None


def _same_band_downgrade_refusal(slug: str, finding) -> str:
    """Route an in-band rating correction by what the correction does to the verdict.

    The suggested patch is chosen from the change policy's CVSS axes: on a
    claim-review verdict, moving impact metrics (or a bare score) inside the band
    raises a claim review that an equivalence decision settles, while scoring an
    unscored finding or adding a vector it lacks invalidates the verdict.
    """
    refusal = (
        "new_severity must be lower than the current severity unless a prior "
        "severity-lowering transition proves it was pre-lowered: 'downgraded' "
        "records a band that MOVED. "
    )
    reverify = (
        f"`vigil assess finding verify {slug} --status confirmed "
        "--proof-receipt-id <id> --confirm-check-file <file>`"
    )
    details = _json_object(finding["details_json"])
    score = details.get("cvss_score")
    scored = isinstance(score, int | float) and not isinstance(score, bool)
    claim_reviewed = (
        _row_verification_status(finding)
        in finding_change_policy.CLAIM_REVIEW_VERIFICATION_STATUSES
    )
    if claim_reviewed and scored:
        if details.get("cvss_vector"):
            correction = '{"cvss_score": <n>, "cvss_vector": "<v>"}'
            scope = (
                "moving only the impact metrics (C, I, A) of the stored vector, "
                "with the score kept inside the band"
            )
            invalidating = "Moving any other vector metric or leaving the band"
        else:
            correction = '{"cvss_score": <n>}'
            scope = "with the score kept inside the band"
            invalidating = "Adding a cvss_vector the finding lacks or leaving the band"
        return refusal + (
            "To correct the rating inside the band, run `vigil assess finding update "
            f"{slug} --details-inline '{correction}'`, {scope}. That raises a claim "
            "review, which a verifier dispatch other than the finding author and the "
            "editor settles with `vigil assess agent decision --kind claim_equivalence "
            "--payload-json <payload>` (fields: `vigil assess contract agent "
            "decision`), keeping the verdict without fresh proof. "
            f"{invalidating} invalidates the verdict instead; re-establish it with "
            f"{reverify} on fresh proof"
        )
    reason = (
        "scoring a finding verified without a score sets its band, which invalidates "
        "the verdict the fresh verification then re-establishes"
        if claim_reviewed
        else "the fresh verification attests the corrected rating"
    )
    return refusal + (
        "To correct the rating inside the band, run `vigil assess finding update "
        f"{slug} --details-inline "
        "'{\"cvss_score\": <n>, \"cvss_vector\": \"<v>\"}'` and then "
        f"{reverify} — in that order, because {reason}"
    )


def _counter_check_summary(counter_check: dict[str, Any]) -> str:
    return (
        f"Counter-check ({str(counter_check.get('method') or '').strip()}) observed: "
        f"{str(counter_check.get('observed_result') or '').strip()}; falsifies: "
        f"{str(counter_check.get('falsified_claim') or '').strip()}"
    )


def _derived_verify_reason(
    verification_status: str,
    *,
    confirm_check: dict[str, Any] | None,
    counter_check: dict[str, Any] | None,
    next_test: dict[str, Any] | None,
    write_details: dict[str, Any],
) -> tuple[str, str]:
    """``(reason, source)`` a verify with no authored reason records, or ``("", "")``.

    Each status's structured payload already states why: the confirm check that
    failed to disprove the claim, the counter-check (or kill rationale) that did,
    the runtime test still owed, or what a blocked attempt is waiting on. Only
    this write's payload counts (``write_details`` is this verify's details, with
    the kill or block reason it derived): a reason stored by an earlier verdict
    describes that verdict, not this one.
    """
    if verification_status in {"confirmed", "downgraded"} and confirm_check is not None:
        return (
            f"Confirm-check ({str(confirm_check.get('method') or '').strip()}) observed: "
            f"{str(confirm_check.get('observed_result') or '').strip()}",
            "confirm_check",
        )
    if verification_status == "false_positive":
        kill_reason = write_details.get("kill_reason")
        if isinstance(kill_reason, str) and kill_reason.strip():
            return kill_reason, "details.kill_reason"
        if counter_check is not None:
            return _counter_check_summary(counter_check), "counter_check"
    if verification_status == PENDING_RUNTIME_PROOF and next_test is not None:
        return (
            f"Runtime proof owed: {str(next_test.get('hypothesis') or '').strip()}",
            "next_test.hypothesis",
        )
    if verification_status == "blocked":
        block_reason = write_details.get("block_reason")
        if isinstance(block_reason, str) and block_reason.strip():
            return block_reason, "details.block_reason"
    return "", ""


def verify_finding(
    engagement_id: int,
    *,
    slug: str,
    verification_status: str,
    reason_code: str,
    reason_text: str,
    source_name: str,
    evidence_ref: str,
    notes: str,
    details: dict[str, Any] | None,
    provenance: dict[str, Any] | None,
    artifact_ref: str,
    new_severity: str | None = None,
    proof_receipt_ids: list[int] | None = None,
    counter_check: dict[str, Any] | None = None,
    confirm_check: dict[str, Any] | None = None,
    severity_variance: dict[str, Any] | None = None,
    next_test: dict[str, Any] | None = None,
    operator_authority: bool = False,
    operator_authority_intel_id: int | None = None,
) -> dict[str, Any]:
    authored_request = dict(locals())
    authored_request.pop("engagement_id")
    authored_request["proof_receipt_ids"] = sorted(set(proof_receipt_ids or []))
    request_sha256 = hashlib.sha256(
        json.dumps(authored_request, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    engagement = _engagement_or_404(engagement_id)
    normalized_verification_status = _normalize_verification_status(verification_status)
    if normalized_verification_status == "unreviewed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="verification endpoint cannot set status to unreviewed",
        )
    if operator_authority:
        if normalized_verification_status not in TERMINAL_VERIFICATION_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "operator authority records a terminal verdict (confirmed, "
                    f"downgraded, false_positive); got '{verification_status}'"
                ),
            )
        if not str(reason_text or "").strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "operator authority requires a reason_text stating what the "
                    "out-of-snapshot evidence settles"
                ),
            )
        if operator_authority_intel_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "operator authority requires operator_authority_intel_id naming "
                    "the intel row that holds the out-of-snapshot evidence"
                ),
            )
    elif operator_authority_intel_id is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="operator_authority_intel_id is only accepted with operator_authority",
        )
    if new_severity and normalized_verification_status not in TERMINAL_VERIFICATION_STATUSES:
        # A terminal verdict carries its own band: the receipt that attests the
        # claim attests the rating recorded with it, so one fresh verification
        # both re-bands and re-attests. A non-terminal status records no fresh
        # attestation, so a band moved there would be unproven — and
        # ``patch_finding``'s severity axis invalidates the verdict, which is why
        # the refusal names it rather than leaving the caller to guess.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "new_severity applies only to a terminal verification "
                f"(confirmed, downgraded, false_positive; got '{verification_status}'); "
                f"change the band with `vigil assess finding update {slug} "
                f"--severity {new_severity}`, which invalidates the verdict"
            ),
        )
    if new_severity:
        new_severity = _require_severity(new_severity, field="new_severity")
    if normalized_verification_status == PENDING_RUNTIME_PROOF and next_test is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_NEXT_TEST_REQUIRED_DETAIL,
        )
    if normalized_verification_status != PENDING_RUNTIME_PROOF and next_test is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"next_test applies only to verification_status='pending_runtime_proof' "
                f"(got '{verification_status}')"
            ),
        )

    with _common.get_connection() as connection:
        slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
        existing = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, slug),
        ).fetchone()
        replay = _verification_replay(connection, engagement.id, existing, request_sha256, evidence_ref)
        severity_transitions = connection.execute(
            """
            SELECT from_severity, to_severity
            FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ?
            ORDER BY id DESC
            """,
            (engagement.id, int(existing["id"])),
        ).fetchall()
        stale_verdict_reasons = _stale_verdict_reasons(
            connection, engagement.id, int(existing["id"])
        )
        if operator_authority:
            # Resolved BEFORE the write: the stamp is the durable record of which
            # out-of-snapshot evidence the waiver rests on, so a citation that
            # names nothing must never reach provenance. The resolution also
            # yields the TABLE, which the stamp has to carry: ids are per-table,
            # so the type is half the citation.
            operator_authority_intel_type = _require_resolvable_intel_row(
                connection, engagement.id, int(operator_authority_intel_id)
            )

    if replay is not None:
        return _resume_verification_artifacts(
            engagement.id, slug, replay, evidence_ref, artifact_ref, source_name
        )

    expected_row_version = int(existing["row_version"])
    existing_workflow = _row_workflow_status(existing)
    if existing_workflow == "merged":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="merged findings cannot be re-verified")
    target_workflow = existing_workflow if existing_workflow not in {"false_positive", "merged"} else "active"
    target_severity = str(existing["severity"])
    transition_action = "verified_confirmed"
    transition_metadata: dict[str, Any] = {"verification_request_sha256": request_sha256}
    if confirm_check is not None:
        transition_metadata["confirm_check"] = confirm_check
    verification_provenance = dict(provenance or {})
    if operator_authority:
        # Stamped on BOTH the durable provenance (the authority behind the
        # current verdict) and this transition's metadata (the authority behind
        # this event), so neither the point read nor the history can show the
        # verdict without the waiver that produced it.
        operator_stamp = {
            "kind": OPERATOR_AUTHORITY_KIND,
            "intel_id": int(operator_authority_intel_id),
            # The intel table the id belongs to. Every surface that sends a
            # reader to the cited row needs it: `intel get` takes the type as a
            # required positional, and the ten tables number independently, so an
            # id with no type resolves against whichever table the surface
            # guessed — a different row, or none.
            "intel_type": operator_authority_intel_type,
            "at": _common._utcnow_iso_dispatch(),
            "reason": str(reason_text).strip(),
        }
        verification_provenance[OPERATOR_AUTHORITY_PROVENANCE_KEY] = operator_stamp
        transition_metadata[OPERATOR_AUTHORITY_PROVENANCE_KEY] = operator_stamp
    versioned_details, prefixed = _versioned_cvss_details(dict(details or {}))
    details_payload = dict(versioned_details or {})
    existing_details = _json_object(existing["details_json"])
    existing_verification = _row_verification_status(existing)
    derived: list[dict[str, Any]] = [prefixed] if prefixed is not None else []
    advisories: list[dict[str, Any]] = []
    authored_reason = str(reason_text or "")
    if not authored_reason.strip():
        # The reason is the only record of WHY for a disagreement or a terminal
        # verdict walked back to an open status; everywhere else the structured
        # check states it.
        if normalized_verification_status == "disputed":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "reason_text is required for a disputed verify: no structured "
                    "check states the disagreement, so the reason is its only record"
                ),
            )
        if (
            existing_verification in TERMINAL_VERIFICATION_STATUSES
            and normalized_verification_status not in TERMINAL_VERIFICATION_STATUSES
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"reason_text is required to move {slug} off its "
                    f"'{existing_verification}' verdict to "
                    f"'{normalized_verification_status}': a verdict walked back "
                    "needs its reason stated, not derived"
                ),
            )
        killed_as = (
            "verification_status" if existing_verification == "false_positive"
            else "workflow_status" if existing_workflow == "false_positive"
            else ""
        )
        if killed_as and normalized_verification_status != "false_positive":
            # Reviving a killed finding reverses an earlier judgment; the check
            # that proves the claim now does not say why the kill was wrong.
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"reason_text is required to revive {slug} from {killed_as} "
                    f"'false_positive' to '{normalized_verification_status}': a "
                    "killed finding brought back needs its reason stated (what the "
                    "kill got wrong), not derived from the new check"
                ),
            )
    if (
        normalized_verification_status == "confirmed"
        and new_severity
        and SEVERITY_RANK[_normalize_severity(new_severity)]
        < SEVERITY_RANK[_normalize_severity(str(existing["severity"]))]
    ):
        # A live finding whose band moved down IS the downgraded verdict; record it
        # as one, so the move is named on a verified_downgraded transition.
        normalized_verification_status = VerificationStatus.DOWNGRADED
        derived.append(derived_field(
            "verification_status", "downgraded", "new_severity",
            f"confirmed with new_severity '{new_severity}' below the current "
            f"'{_normalize_severity(str(existing['severity']))}' is the downgraded "
            "verdict; recorded as downgraded",
        ))

    if normalized_verification_status == "downgraded":
        if not new_severity:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="downgraded verification requires new_severity")
        normalized_new_severity = _normalize_severity(new_severity)
        current_severity = _normalize_severity(str(existing["severity"]))
        if SEVERITY_RANK[normalized_new_severity] > SEVERITY_RANK[current_severity]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="new_severity cannot be higher than the current severity",
            )
        prior_higher_severity = next(
            (
                _normalize_severity(str(row["from_severity"]))
                for row in severity_transitions
                if row["from_severity"]
                and _normalize_severity(str(row["to_severity"])) == current_severity
                and SEVERITY_RANK[_normalize_severity(str(row["from_severity"]))]
                > SEVERITY_RANK[current_severity]
            ),
            None,
        )
        if (
            normalized_new_severity == current_severity
            and prior_higher_severity is None
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=_same_band_downgrade_refusal(slug, existing),
            )
        target_severity = normalized_new_severity
        transition_action = "verified_downgraded"
        transition_metadata["previous_severity"] = (
            prior_higher_severity or current_severity
        )
        if normalized_new_severity == current_severity:
            transition_metadata["prelowered"] = True
    elif normalized_verification_status == "false_positive":
        kill_reason = details_payload.get("kill_reason")
        if not (isinstance(kill_reason, str) and kill_reason.strip()) and (
            existing_verification == "false_positive"
            or "kill_reason" not in stale_verdict_reasons
        ):
            # A stored kill_reason describes the kill the finding still holds (or
            # was written ahead of this one); one left from an earlier,
            # since-revived kill says nothing about this one.
            kill_reason = existing_details.get("kill_reason")
        if not (isinstance(kill_reason, str) and kill_reason.strip()):
            # The kill's rationale is what this verify's reason (or, without one,
            # its counter-check) already says.
            if authored_reason.strip():
                kill_reason, kill_source = authored_reason, "reason_text"
            elif counter_check is not None:
                kill_reason, kill_source = _counter_check_summary(counter_check), "counter_check"
            else:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "false_positive verification needs a kill rationale: pass "
                        "reason_text, a counter_check, or details.kill_reason"
                    ),
                )
            details_payload["kill_reason"] = kill_reason
            derived.append(_derived_verdict_reason(
                "kill_reason", kill_reason, kill_source, existing_details, "kill"
            ))
        target_workflow = "false_positive"
        transition_action = "verified_false_positive"
    elif normalized_verification_status == "blocked":
        # Blocked-for-provisioning (hunting.md): the attempt could not even start
        # (missing account/line/device/credential/access). Requires a
        # block_reason (present in this verify OR already on the finding). Marked
        # reviewed so it leaves the unreviewed DoD queue, but report-readiness /
        # the report projection exclude it ('blocked' is neither
        # confirmed nor downgraded), keeping it OUT of the report until unblocked.
        stated_block = details_payload.get("block_reason")
        if not (isinstance(stated_block, str) and stated_block.strip()) and (
            existing_verification == "blocked"
            or "block_reason" not in stale_verdict_reasons
        ):
            # A stored block_reason names what the block the finding still holds
            # (or this one, written ahead of it) waits on; one left from an
            # earlier, since-lifted block is not what this attempt waits on.
            stated_block = existing_details.get("block_reason")
        if not (isinstance(stated_block, str) and stated_block.strip()):
            if not authored_reason.strip():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "a blocked verify needs what the attempt is waiting on: pass "
                        "reason_text (stored as details.block_reason) or "
                        "details.block_reason"
                    ),
                )
            # What the attempt is waiting on is what this verify's reason says.
            if len(authored_reason) > BLOCK_REASON_MAX_CHARS:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"reason_text is {len(authored_reason)} characters; with no "
                        "details.block_reason it is stored as details.block_reason, "
                        f"which is capped at {BLOCK_REASON_MAX_CHARS}. Pass a short "
                        "details.block_reason naming what the attempt waits on and keep "
                        "the full account in reason_text."
                    ),
                )
            details_payload["block_reason"] = authored_reason
            derived.append(_derived_verdict_reason(
                "block_reason", authored_reason, "reason_text", existing_details, "block"
            ))
        _validate_blocked_verification_details(
            incoming_details=details_payload,
            existing_details=existing_details,
        )
        transition_action = "verified_blocked"
    elif normalized_verification_status == "confirmed":
        transition_action = "verified_confirmed"
    elif normalized_verification_status == "pending_runtime_proof":
        # Analyst accepted the static/code evidence; only runtime proof is
        # outstanding. Mark verified so it leaves the unreviewed DoD queue while
        # report-readiness still excludes it on disposition (pending != confirmed
        # /downgraded), keeping it in the holding area until proven.
        transition_action = "verified_pending_runtime_proof"
    else:
        transition_action = "verification_disputed"

    if new_severity and normalized_verification_status != "downgraded":
        # Every other terminal disposition re-bands through the same door, so a
        # program calibration is one attested write instead of a severity patch
        # that invalidates the verdict it is calibrating. The band that moved is
        # named on the ledger row exactly as the downgraded branch names it.
        # Only `confirmed` and `false_positive` reach here: a confirmed verdict
        # with a lower band was recorded as `downgraded` above, so a confirmed
        # re-band here is level or upward. A kill may move the band either way:
        # `false_positive` takes the finding out of the report, so its band
        # carries no verdict, and the change policy refuses `finding update
        # --severity` on a killed finding — this route is the only way to
        # correct the band a refuted finding is left at.
        normalized_new_severity = _normalize_severity(new_severity)
        current_severity = _normalize_severity(str(existing["severity"]))
        target_severity = normalized_new_severity
        if normalized_new_severity != current_severity:
            transition_metadata["previous_severity"] = current_severity

    effective_details = _json_object(
        _resolved_details(existing["details_json"], details_payload, "merge")
    )
    if not authored_reason.strip():
        reason_text, reason_source = _derived_verify_reason(
            normalized_verification_status,
            confirm_check=confirm_check,
            counter_check=counter_check,
            next_test=next_test,
            write_details=details_payload,
        )
        if (
            not reason_text
            and normalized_verification_status in {"confirmed", "downgraded"}
            and confirm_check is None
            and not operator_authority
        ):
            # The confirm_check is required for these verdicts anyway; it is
            # what is missing, and naming the reason instead sends the caller
            # to add text the next refusal still rejects.
            recorded_as = (
                " (recorded as downgraded because new_severity is below the current band)"
                if any(entry["field"] == "verification_status" for entry in derived)
                else ""
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"this {normalized_verification_status} verify{recorded_as} needs a "
                    "structured confirm_check naming its decision receipts; without "
                    "reason_text, the check's observed result is also the recorded reason"
                ),
            )
        if not reason_text:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"reason_text is required for this {normalized_verification_status} "
                    "verify: it is derived only from this write's confirm_check "
                    "(confirmed, downgraded), counter_check or details.kill_reason "
                    "(false_positive), next_test (pending_runtime_proof) or "
                    "details.block_reason (blocked), and this write carries none; a "
                    "reason stored by an earlier verdict is not reused"
                ),
            )
        derived.append(derived_field("reason_text", reason_text, reason_source))
    derived_score = _derived_cvss_score(
        {key: value for key, value in details_payload.items() if value not in (None, "", [], {})},
        effective_details,
    )
    if derived_score is not None:
        # Scored here, before the band below is read from it; the write funnel
        # then sees an authored score that agrees with its vector.
        details_payload["cvss_score"] = derived_score
        effective_details["cvss_score"] = derived_score
        derived.append(derived_field(
            "details.cvss_score", derived_score, "details.cvss_vector",
            f"details.cvss_score={derived_score} computed from details.cvss_vector "
            f"'{details_payload['cvss_vector']}'",
        ))
    cvss_score = effective_details.get("cvss_score")
    normal_severity_band = None
    if isinstance(cvss_score, int | float) and not isinstance(cvss_score, bool):
        normal_severity_band = finding_change_policy.cvss_band(float(cvss_score))

    try:
        result = patch_finding(
            engagement.id,
            slug=slug,
            severity=target_severity,
            workflow_status=target_workflow,
            verification_status=normalized_verification_status,
            evidence_ref=evidence_ref or None,
            notes=notes,
            source_name=source_name or None,
            details=details_payload,
            provenance=verification_provenance,
            transition_action=transition_action,
            transition_reason_code=reason_code,
            transition_reason_text=reason_text,
            transition_artifact_ref=artifact_ref or evidence_ref,
            transition_metadata=transition_metadata or None,
            allow_verification_mutation=True,
            expected_row_version=expected_row_version,
            verification_proof_receipt_ids=list(proof_receipt_ids or []),
            verification_counter_check=counter_check,
            verification_confirm_check=confirm_check,
            verification_severity_variance=severity_variance,
            verification_normal_severity_band=normal_severity_band,
            verification_next_test=next_test,
            verification_operator_authority=operator_authority,
            service_derived=derived,
            service_advisories=advisories,
        )
    except HTTPException as exc:
        if exc.status_code not in {400, 409}:
            raise
        with _common.get_connection() as connection:
            current = connection.execute(
                "SELECT * FROM assessment_findings WHERE engagement_id=? AND slug=?",
                (engagement.id, slug),
            ).fetchone()
            replay = _verification_replay(connection, engagement.id, current, request_sha256, evidence_ref)
        if replay is None:
            raise
        return _resume_verification_artifacts(
            engagement.id, slug, replay, evidence_ref, artifact_ref, source_name
        )
    if artifact_ref:
        _index_after_commit(
            engagement.id, slug, artifact_ref, "verification-artifact", source_name,
            result.setdefault("advisories", []),
        )
    return result

def relocate_finding(
    engagement_id: int,
    *,
    slug: str,
    canonical_location: str,
    reason_text: str,
    source_name: str,
    expected_row_version: int,
    provenance: dict[str, Any] | None = None,
    dispatch_agent_id: str | None = None,
) -> dict[str, Any]:
    """Move a finding across the file/non-file canonical-location boundary.

    The generic patch keeps refusing that crossing, and must: it exists so a
    non-file finding cannot acquire ``file:`` semantics — and with them the
    snapshot gate — through a metadata patch nobody reviewed. But the legitimate
    inverse is real: a static hypothesis whose runtime proof relocates the defect
    server-side. So the absolute becomes a REVIEWED, AUDITED transition on its own
    route rather than a hole in the generic one.
    """

    engagement = _engagement_or_404(engagement_id)
    canonical_location = str(canonical_location).strip()
    if not canonical_location:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="relocation requires a non-empty canonical_location",
        )
    if not str(reason_text).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="relocation requires a reason_text",
        )
    # This route merges caller provenance onto the stored object and writes it,
    # so it is a provenance door and owes the same refusal the record funnel
    # makes. It already guards the author rebind below; a waiver nobody granted
    # is the same forgery one field over. Read before the stamps this route
    # writes itself: it reserves the superseded binding and records the location
    # as authored, so both keys are the service's below this line.
    _refuse_authored_service_provenance(provenance)
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
        existing = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, slug),
        ).fetchone()
        if int(existing["row_version"]) != expected_row_version:
            _raise_stale_finding_conflict()
        dispatch_agent_id = _require_editing_dispatch(connection, engagement.id, dispatch_agent_id)
        _validate_authored_command_run_provenance(connection, engagement.id, provenance)
        incoming_provenance = _provenance_update_preserving_author(
            existing["provenance_json"], provenance, reject_rebind=True
        )
        merged_provenance = _json_object(existing["provenance_json"])
        stored_binding = _code_snapshot_binding(merged_provenance, strict=False)
        from_location = str(existing["canonical_location"] or "")
        canonical_location = _normalize_file_location(
            connection,
            engagement.id,
            canonical_location,
            repo_id=(
                _code_snapshot_binding(incoming_provenance, strict=False)
                or stored_binding
                or {}
            ).get("repo_id"),
        )
        if canonical_location == from_location:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="relocation must change the canonical_location",
            )
        if is_file_finding(canonical_location):
            # Moving INTO file: must satisfy the same binding requirement as a
            # record, or the route is a back door around the snapshot gate.
            binding_source = (
                incoming_provenance
                if CODE_SNAPSHOT_PROVENANCE_KEY in incoming_provenance
                else merged_provenance
            )
            binding = _require_current_code_snapshot(
                connection, engagement.id, binding_source
            )
            require_cited_file_location(
                connection, engagement.id, binding, canonical_location
            )
            merged_provenance.update(incoming_provenance)
        else:
            merged_provenance.update(incoming_provenance)
            if not is_file_finding(canonical_location) and stored_binding is not None:
                # Reserve the binding rather than delete it: it is the record of
                # which bytes were reviewed while the finding was a file finding.
                merged_provenance.pop(CODE_SNAPSHOT_PROVENANCE_KEY, None)
                merged_provenance[SUPERSEDED_CODE_SNAPSHOT_PROVENANCE_KEY] = {
                    "slug": slug,
                    CODE_SNAPSHOT_PROVENANCE_KEY: stored_binding,
                    "reason": str(reason_text).strip(),
                    "at": _common._utcnow_iso_dispatch(),
                }
        merged_provenance[ORIGINAL_CANONICAL_LOCATION_PROVENANCE_KEY] = from_location
        before_state = _finding_state_snapshot(existing)
        before_content = _finding_content_snapshot(existing)
        cursor = connection.execute(
            """
            UPDATE assessment_findings
            SET canonical_location = ?,
                provenance_json = ?,
                row_version = row_version + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND row_version = ?
            """,
            (
                canonical_location,
                _json_text(merged_provenance),
                int(existing["id"]),
                expected_row_version,
            ),
        )
        if cursor.rowcount != 1:
            _raise_stale_finding_conflict()
        row = connection.execute(
            "SELECT * FROM assessment_findings WHERE id = ?", (int(existing["id"]),)
        ).fetchone()
        assert row is not None
        change = finding_change_policy.classify_finding_change(existing, row, "relocate")
        outcome = finding_change_policy.verdict_outcome(
            before_state["verification_status"], change, operation="relocate"
        )
        if outcome is finding_change_policy.Outcome.REFUSE:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=finding_change_policy.KILLED_FINDING_REFUSAL.format(
                    axes="canonical_location", slug=slug,
                ),
            )
        verification_invalidated = outcome is finding_change_policy.Outcome.INVALIDATE
        if verification_invalidated:
            connection.execute(
                "UPDATE assessment_findings SET verification_status = 'unreviewed' WHERE id = ?",
                (int(existing["id"]),),
            )
            row = connection.execute(
                "SELECT * FROM assessment_findings WHERE id = ?", (int(existing["id"]),)
            ).fetchone()
        transition = _record_finding_transition(
            connection,
            engagement_id=engagement.id,
            finding_id=int(row["id"]),
            actor=dispatch_agent_id or source_name,
            action="location_relocated",
            before=before_state,
            after=_finding_state_snapshot(row),
            reason_code="relocation",
            reason_text=str(reason_text).strip(),
            artifact_ref="",
            metadata={
                "from": from_location,
                "to": canonical_location,
                "verification_invalidated": verification_invalidated,
                "change_policy": change.audit(outcome),
                **({"dispatch_agent_id": dispatch_agent_id} if dispatch_agent_id else {}),
            },
            before_content=before_content,
            after_content=_finding_content_snapshot(row),
        )
        record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, row
        )
    return {
        "finding": record,
        "transition": transition,
        **finding_change_policy.response_fields(change, outcome),
    }


def repair_finding_author(
    engagement_id: int,
    *,
    slug: str,
    agent_id: str,
    actor: str,
    reason: str,
    expected_row_version: int,
) -> dict[str, Any]:
    """Repair missing or unresolvable legacy author provenance exactly once."""

    engagement = _engagement_or_404(engagement_id)
    agent_id = str(agent_id).strip()
    actor = str(actor).strip()
    reason = str(reason).strip()
    if not actor:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="author repair actor must contain non-whitespace text",
        )
    if not reason:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="author repair reason must contain non-whitespace text",
        )
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
        existing = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, slug),
        ).fetchone()
        if int(existing["row_version"]) != expected_row_version:
            _raise_stale_finding_conflict()
        provenance = _json_object(existing["provenance_json"])
        stored_author = str(provenance.get("agent_id") or "").strip()
        stored_dispatch = (
            _resolve_dispatch_id(connection, engagement.id, stored_author)
            if stored_author
            else None
        )
        if stored_dispatch is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"finding already has immutable provenance.agent_id {stored_author!r}; "
                    "author repair cannot rewrite it"
                ),
            )
        dispatch = connection.execute(
            """
            SELECT id, agent_id, agent_role
            FROM assessment_dispatches
            WHERE engagement_id = ? AND agent_id = ?
            """,
            (engagement.id, agent_id),
        ).fetchone()
        if dispatch is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"author repair agent_id {agent_id!r} does not resolve to a dispatch "
                    "in this engagement"
                ),
            )
        before_state = _finding_state_snapshot(existing)
        before_content = _finding_content_snapshot(existing)
        provenance["agent_id"] = agent_id
        cursor = connection.execute(
            """
            UPDATE assessment_findings
            SET provenance_json = ?, row_version = row_version + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND row_version = ?
            """,
            (_json_text(provenance), int(existing["id"]), expected_row_version),
        )
        if cursor.rowcount != 1:
            _raise_stale_finding_conflict()
        row = connection.execute(
            "SELECT * FROM assessment_findings WHERE id = ?", (int(existing["id"]),)
        ).fetchone()
        assert row is not None
        transition = _record_finding_transition(
            connection,
            engagement_id=engagement.id,
            finding_id=int(row["id"]),
            actor=actor,
            action="author_provenance_repaired",
            before=before_state,
            after=_finding_state_snapshot(row),
            reason_code="missing_author_repair",
            reason_text=reason,
            artifact_ref="",
            metadata={
                "old_agent_id": stored_author or None,
                "new_agent_id": agent_id,
                "repair_kind": (
                    "unresolvable_author" if stored_author else "missing_author"
                ),
                "dispatch_id": int(dispatch["id"]),
                "dispatch_role": str(dispatch["agent_role"] or ""),
            },
            before_content=before_content,
            after_content=_finding_content_snapshot(row),
        )
        record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, row
        )
    return {"finding": record, "transition": transition}


CODE_SNAPSHOT_REBIND_ACTION = "code_snapshot_rebound"


def _rebind_source_read_problems(
    connection,
    engagement_id: int,
    *,
    receipt: dict[str, Any],
    repo_id: int,
    cited_path: str,
    active_file_hash: str,
) -> list[str]:
    """Why the receipt's source read is not the active generation's cited bytes."""

    read = connection.execute(
        """
        SELECT reads.id, sources.target_key, sources.path, sources.content_sha256,
               sources.inventory_status, runs.source_generations_json
        FROM assessment_run_source_reads AS reads
        JOIN assessment_run_sources AS sources
          ON sources.id = reads.source_id AND sources.engagement_id = reads.engagement_id
        JOIN assessment_runs AS runs
          ON runs.id = reads.run_id AND runs.engagement_id = reads.engagement_id
        WHERE reads.engagement_id = ? AND reads.id = ?
        """,
        (engagement_id, int(receipt["source_read_id"])),
    ).fetchone()
    repo = connection.execute(
        """
        SELECT repo_key, active_generation, source_manifest_digest
        FROM code_repos WHERE engagement_id = ? AND id = ?
        """,
        (engagement_id, repo_id),
    ).fetchone()
    if read is None or repo is None:
        return [f"source read {receipt['source_read_id']} does not resolve in this engagement"]
    repo_key = str(repo["repo_key"])
    active_generation = int(repo["active_generation"])
    problems: list[str] = []
    if str(read["target_key"]) != repo_key:
        problems.append(
            f"the read's source target is {str(read['target_key'])!r}, not repository "
            f"{repo_key!r}"
        )
    if str(read["path"]) != cited_path:
        problems.append(
            f"the read covers {str(read['path'])!r}, not the cited file {cited_path!r}"
        )
    if str(read["content_sha256"]) != active_file_hash:
        problems.append(
            "the read's source content_sha256 is not the sealed hash of the cited file "
            f"in generation {active_generation} ({active_file_hash})"
        )
    if str(read["inventory_status"]) != "included":
        problems.append("the read's source is not an included inventory source")
    try:
        generations = json.loads(str(read["source_generations_json"] or "[]"))
    except json.JSONDecodeError:
        generations = []
    declared = [
        generation
        for generation in (generations if isinstance(generations, list) else [])
        if isinstance(generation, dict)
        and str(generation.get("target_key") or "") == repo_key
    ]
    if not (
        len(declared) == 1
        and declared[0].get("generation") == active_generation
        and str(declared[0].get("manifest_digest") or "")
        == str(repo["source_manifest_digest"])
    ):
        problems.append(
            f"the read's run does not declare exactly one source generation for "
            f"{repo_key!r} naming active generation {active_generation} and its "
            "manifest digest (`proof-run start --source-generations-file`)"
        )
    return problems


def rebind_finding_code_snapshot(
    engagement_id: int,
    *,
    slug: str,
    agent_id: str,
    proof_receipt_id: int,
    reason_text: str | None = None,
) -> dict[str, Any]:
    """Move an unchanged citation's binding to the active generation, audited.

    Lawful only while the finding reads ``stale`` with
    ``code_snapshot_stale_reason=cited_source_unchanged``: the cited file and
    every receipt anchor kept their sealed bytes. ``finding verify``'s
    independence rules apply: ``agent_id`` names a dispatch other than the
    finding's author, and the one receipt is that dispatch's own healthy
    ``source_observation`` from a completed run linked to the finding, over a
    delivered source read of the cited file's active-generation bytes.

    The write changes ``provenance.code_snapshot`` and its attestation and
    nothing else: no status, severity or claim. It links no proof receipt to
    any verification event, so the current decision receipts, proof work bound
    to the earlier generation and every proof run keep exactly the currency they
    had; anything that owed a current proof still owes one.
    """

    engagement = _engagement_or_404(engagement_id)
    agent_id = str(agent_id or "").strip()
    authored_reason = str(reason_text or "").strip()
    if not agent_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="finding rebind requires agent_id naming the verifier dispatch",
        )
    # The one receipt is a delivered source read, never an artifact, so there is
    # no artifact observation to prepare before taking the writer.
    with _common.get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        slug = _resolve_existing_finding_slug(connection, engagement.id, slug)
        existing = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, slug),
        ).fetchone()
        if _row_workflow_status(existing) == "merged":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="merged findings cannot be rebound; rebind the finding it was merged into",
            )
        canonical_location = str(existing["canonical_location"] or "")
        if not is_file_finding(canonical_location):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"finding rebind applies to a file: finding; {slug} cites "
                    f"{canonical_location!r}. Re-review it and record `vigil assess "
                    f"finding verify {slug} ...` with the current provenance.code_snapshot"
                ),
            )
        comparison = cited_source_comparison(connection, engagement.id, existing)
        if comparison["status"] != "stale":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"{slug} reads code_snapshot_status={comparison['status']}; finding "
                    "rebind moves only a stale binding"
                    + (
                        " (it is already bound to the active generation)"
                        if comparison["status"] == "current" else ""
                    )
                ),
            )
        stale_reason = str(comparison["stale_reason"])
        if stale_reason != "cited_source_unchanged":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"{slug} reads code_snapshot_stale_reason={stale_reason}: "
                    f"{CODE_SNAPSHOT_STALE_REASON_DETAILS[stale_reason]}. A rebind is "
                    "lawful only for cited_source_unchanged; re-review the current "
                    f"bytes and record `vigil assess finding verify {slug} ...` with "
                    "--provenance-inline naming the current provenance.code_snapshot"
                ),
            )
        verifier = connection.execute(
            "SELECT id FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
            (engagement.id, agent_id),
        ).fetchone()
        if verifier is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"agent_id {agent_id!r} does not resolve to a dispatch in this engagement",
            )
        provenance = _json_object(existing["provenance_json"])
        author_agent_id = str(provenance.get("agent_id") or "").strip()
        author_dispatch = (
            _resolve_dispatch_id(connection, engagement.id, author_agent_id)
            if author_agent_id else None
        )
        if author_dispatch is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "finding rebind cannot establish an independent verifier: the "
                    "finding author provenance.agent_id is missing or does not resolve "
                    f"to a dispatch; repair it once with `vigil assess finding bind-author {slug}`"
                ),
            )
        if author_dispatch == int(verifier["id"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"finding rebind requires an independent verifier dispatch; {agent_id} "
                    f"authored {slug}"
                ),
            )
        receipts, producer_dispatch_id = _verification_receipts(
            connection, engagement.id, [int(proof_receipt_id)]
        )
        receipt = receipts[0]
        if producer_dispatch_id != int(verifier["id"]):
            producer = connection.execute(
                "SELECT agent_id FROM assessment_dispatches WHERE id = ?",
                (producer_dispatch_id,),
            ).fetchone()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"proof receipt {proof_receipt_id} was produced by dispatch "
                    f"{producer['agent_id'] if producer else producer_dispatch_id}, "
                    f"not {agent_id}; the rebinding verifier cites its own observation"
                ),
            )
        if (
            str(receipt["evidence_kind"]) != "source_observation"
            or receipt.get("source_read_id") is None
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"proof receipt {proof_receipt_id} is not a source_observation bound "
                    "to a delivered source read; record the active generation's cited "
                    "bytes with `vigil assess run-audit source-read record`, then "
                    "`vigil assess proof-receipt create --kind "
                    "source_observation --source-read-id <id>`"
                ),
            )
        linked_run = connection.execute(
            """
            SELECT 1 FROM assessment_finding_links
            WHERE engagement_id = ? AND finding_id = ?
              AND link_kind = 'proof_run' AND target_kind = 'assessment_run'
              AND target_id = ? AND retired_at IS NULL
            """,
            (engagement.id, int(existing["id"]), int(receipt["run_id"])),
        ).fetchone()
        if linked_run is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"proof receipt {proof_receipt_id} belongs to run {receipt['run_id']}, "
                    f"which is not an active proof_run link of {slug}; start the run "
                    f"with `vigil assess proof-run start <uuid> --for-finding {slug}`"
                ),
            )
        consumed = connection.execute(
            """
            SELECT 1 FROM assessment_finding_proof_receipts
            WHERE finding_id = ? AND proof_receipt_id = ?
            UNION ALL
            SELECT 1 FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ? AND action = ?
              AND json_extract(metadata_json, '$.proof_receipt_id') = ?
            LIMIT 1
            """,
            (
                int(existing["id"]), int(proof_receipt_id), engagement.id,
                int(existing["id"]), CODE_SNAPSHOT_REBIND_ACTION, int(proof_receipt_id),
            ),
        ).fetchone()
        if consumed is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"proof receipt {proof_receipt_id} already supports an earlier "
                    f"verification or rebind of {slug}; read the active generation's "
                    "cited bytes again in a new run"
                ),
            )
        old_binding = _code_snapshot_binding(provenance, strict=False)
        assert old_binding is not None
        cited_path = str(comparison["cited_path"])
        problems = _rebind_source_read_problems(
            connection,
            engagement.id,
            receipt=receipt,
            repo_id=int(old_binding["repo_id"]),
            cited_path=cited_path,
            active_file_hash=str(comparison["active_file_hash"]),
        )
        if problems:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"proof receipt {proof_receipt_id} does not observe {slug}'s cited "
                    "bytes in the active generation: " + "; ".join(problems)
                ),
            )
        repo = connection.execute(
            "SELECT active_generation, source_manifest_digest FROM code_repos WHERE id = ?",
            (int(old_binding["repo_id"]),),
        ).fetchone()
        new_binding = {
            "repo_id": int(old_binding["repo_id"]),
            "repo_generation": int(repo["active_generation"]),
            "source_manifest_digest": str(repo["source_manifest_digest"]),
        }
        _require_current_code_snapshot(
            connection, engagement.id, {CODE_SNAPSHOT_PROVENANCE_KEY: new_binding}
        )
        require_cited_file_location(connection, engagement.id, new_binding, canonical_location)
        provenance[CODE_SNAPSHOT_PROVENANCE_KEY] = new_binding
        # The binding is the service's own (the active generation's identity),
        # so nothing copied can ride along: the attestation names the verifier.
        provenance[CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY] = {
            "finding_slug": slug,
            "recorded_by": agent_id,
            "write_mode": CODE_SNAPSHOT_REBIND_WRITE_MODE,
            "agent_id": agent_id,
            "dispatch_id": int(verifier["id"]),
            "command_run_id": None,
            "at": _common._utcnow_iso_dispatch(),
            "rebound_from": old_binding,
            "proof_receipt_id": int(proof_receipt_id),
        }
        before_state = _finding_state_snapshot(existing)
        before_content = _finding_content_snapshot(existing)
        cursor = connection.execute(
            """
            UPDATE assessment_findings
            SET provenance_json = ?, row_version = row_version + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND row_version = ?
            """,
            (_json_text(provenance), int(existing["id"]), int(existing["row_version"])),
        )
        if cursor.rowcount != 1:
            _raise_stale_finding_conflict()
        row = connection.execute(
            "SELECT * FROM assessment_findings WHERE id = ?", (int(existing["id"]),)
        ).fetchone()
        assert row is not None
        transition = _record_finding_transition(
            connection,
            engagement_id=engagement.id,
            finding_id=int(row["id"]),
            actor=agent_id,
            action=CODE_SNAPSHOT_REBIND_ACTION,
            before=before_state,
            after=_finding_state_snapshot(row),
            reason_code="cited_source_unchanged",
            reason_text=authored_reason or (
                f"Rebound provenance.code_snapshot from generation "
                f"{old_binding['repo_generation']} to generation "
                f"{new_binding['repo_generation']}: {cited_path} and every receipt "
                f"anchor are byte-identical, and {agent_id} observed the cited bytes "
                f"in proof receipt {int(proof_receipt_id)}."
            ),
            artifact_ref="",
            metadata={
                "dispatch_agent_id": agent_id,
                "verifier_dispatch_id": int(verifier["id"]),
                "from_code_snapshot": old_binding,
                "to_code_snapshot": new_binding,
                "stale_reason": stale_reason,
                "cited_path": cited_path,
                "file_id": comparison["file_id"],
                "file_sha256": comparison["active_file_hash"],
                "proof_receipt_id": int(proof_receipt_id),
                "proof_run_id": int(receipt["run_id"]),
                "source_read_id": int(receipt["source_read_id"]),
            },
            before_content=before_content,
            after_content=_finding_content_snapshot(row),
        )
        record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, row
        )
    return {"finding": record, "transition": transition}


def _merge_details_precedence(winner: dict[str, Any], loser: dict[str, Any]) -> str:
    """Merge two ``details_json`` payloads so the WINNING side survives on key
    conflict while still inheriting keys the winner lacks from the loser.

    Seed from the losing side (fill gaps), then overlay the winning side's
    non-empty values (win conflicts). Empties are dropped with the same filter
    shared ``_merge_object_text`` uses, so a blank winner value never clobbers a
    real loser value.
    """
    def _non_empty(payload: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in payload.items() if value not in (None, "", [], {})}

    merged = _non_empty(loser)
    merged.update(_non_empty(winner))
    return _json_text(merged)


def _merge_technical_warnings(
    source, target, source_details: dict[str, Any], target_details: dict[str, Any],
) -> list[str]:
    """Name each stronger or missing technical value the merge left on the source.

    The merged claim may warrant it, but changing a technical axis invalidates the
    target's verdict, so it is an explicit, reviewed edit rather than a merge side effect.
    """
    source_slug, target_slug = str(source["slug"]), str(target["slug"])
    source_severity = _normalize_severity(str(source["severity"]))
    target_severity = _normalize_severity(str(target["severity"]))
    warnings: list[str] = []
    if SEVERITY_RANK[source_severity] > SEVERITY_RANK[target_severity]:
        warnings.append(
            f"merge kept {target_slug} at severity {target_severity}; {source_slug} "
            f"carries {source_severity}. If the merged claim warrants it, run "
            f"`vigil assess finding update {target_slug} --severity {source_severity}` "
            "(a severity change invalidates the verdict and needs a fresh proof run)."
        )
    source_score = source_details.get("cvss_score")
    target_score = target_details.get("cvss_score")
    if (
        isinstance(source_score, (int, float))
        and not isinstance(source_score, bool)
        and (
            not isinstance(target_score, (int, float))
            or isinstance(target_score, bool)
            or source_score > target_score
        )
    ):
        pair = json.dumps(
            {key: source_details[key] for key in _CVSS_KEYS if key in source_details}
        )
        warnings.append(
            f"merge kept {target_slug}'s CVSS ({target_score if target_score is not None else 'none'}); "
            f"{source_slug} carries {source_score} ({source_details.get('cvss_vector', 'no vector')}). "
            f"If it applies, run `vigil assess finding update {target_slug} --details-inline "
            f"'{pair}'` (an exploitability or band change invalidates the verdict)."
        )
    for key in sorted(
        finding_change_policy.TECHNICAL_DETAIL_KEYS - set(_CVSS_KEYS)
    ):
        value = source_details.get(key)
        if value not in (None, "", [], {}) and value != target_details.get(key):
            warnings.append(
                f"merge kept {target_slug}'s {key} ({target_details.get(key) or 'none'}); "
                f"{source_slug} carries {value}. If it applies, run "
                f"`vigil assess finding update {target_slug} --details-inline "
                f"'{json.dumps({key: value})}'` (this invalidates the verdict)."
            )
    return warnings


def _link_points_at_finding(connection, engagement_id: int, link, finding) -> bool:
    """True when ``link`` resolves to ``finding`` itself."""

    if str(link["target_kind"]) != "finding":
        return False
    target_ref = str(link["target_ref"] or "")
    if target_ref:
        resolved = connection.execute(
            "SELECT id FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement_id, target_ref),
        ).fetchone()
        if resolved is not None and int(resolved["id"]) == int(finding["id"]):
            return True
    return link["target_id"] is not None and int(link["target_id"]) == int(
        finding["id"]
    )


def _merge_displacement_warnings(
    target_slug: str,
    source_slug: str,
    *,
    displaced: tuple[tuple[str, str, str], ...],
) -> list[str]:
    """Name each canonical value the merge REPLACED with the source's.

    ``_merge_technical_warnings`` names what the merge left behind. The mirror
    case is louder: when the source outranks the target, the merge takes the
    source's evidence pointer, narrative and attribution over the canonical
    record's own — so the displaced value has to be in the response that
    destroyed it, or it cannot be restored. A FILL displaces nothing and is
    silent, which is also how the change policy reads it.
    """

    warnings: list[str] = []
    for field, before, after in displaced:
        if not before or before == after:
            continue
        remedy = (
            f"To restore the canonical value, run `vigil assess finding update "
            f"{target_slug} --{field.replace('_', '-')} '{before}'`."
            if field in {"evidence_ref", "summary"}
            # Discovery attribution is immutable on patch, so the displaced value
            # is recoverable only from here and from the transition ledger.
            else "Discovery attribution is immutable on patch, so this warning and "
            "the merge transition are where the displaced value is recorded."
        )
        warnings.append(
            f"merge replaced {target_slug}'s {field} ({before}) with {source_slug}'s "
            f"({after}) because the source carries the stronger record. {remedy}"
        )
    return warnings


def merge_findings(
    engagement_id: int,
    *,
    source_slug: str,
    target_slug: str,
    reason: str,
    source_name: str,
    expected_source_row_version: int | None = None,
    expected_target_row_version: int | None = None,
    dispatch_agent_id: str | None = None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        # Take the write lock before reading either row: the merge's UPDATEs
        # are guarded on the row versions read here, so a writer landing in
        # between would turn a merge that asserted no version into "finding
        # changed since it was loaded". The 409 stays for an asserted version
        # that differs.
        connection.execute("BEGIN IMMEDIATE")
        # The merging dispatch edits the survivor's claim, so it is named on both
        # transitions the way a patch names its editor.
        dispatch_agent_id = _require_editing_dispatch(connection, engagement.id, dispatch_agent_id)
        merge_actor = dispatch_agent_id or source_name
        editor_metadata = {"dispatch_agent_id": dispatch_agent_id} if dispatch_agent_id else {}
        source = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, source_slug),
        ).fetchone()
        target = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement.id, target_slug),
        ).fetchone()
        if source is None or target is None:
            missing = source_slug if source is None else target_slug
            raise _finding_not_found(connection, engagement.id, missing)
        # The merge un-accounts files only when the source still accounted for
        # them; a source already killed or a variant child un-accounts nothing new.
        from ..code_analysis import finding_accounts_for_files

        source_accounted_before = finding_accounts_for_files(
            connection, engagement.id, int(source["id"])
        )
        if (
            expected_source_row_version is not None
            and int(source["row_version"]) != expected_source_row_version
        ) or (
            expected_target_row_version is not None
            and int(target["row_version"]) != expected_target_row_version
        ):
            _raise_stale_finding_conflict()
        if source["id"] == target["id"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="cannot merge a finding into itself")
        if int(source["engagement_id"]) != engagement.id or int(target["engagement_id"]) != engagement.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="cannot merge findings from different engagements",
            )
        if _row_workflow_status(source) == "merged":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"source finding {source_slug} is already merged",
            )
        if _row_workflow_status(target) == "merged":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"target finding {target_slug} is already merged",
            )
        if source["merged_into_finding_id"] is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"source finding {source_slug} has a merge target but is not marked merged",
            )
        if target["merged_into_finding_id"] is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"target finding {target_slug} has a merge target but is not marked merged",
            )
        source_provenance = _json_object(source["provenance_json"])
        target_provenance = _json_object(target["provenance_json"])
        source_binding = _code_snapshot_binding(source_provenance, strict=False)
        target_binding = _code_snapshot_binding(target_provenance, strict=False)
        source_is_file = is_file_finding(str(source["canonical_location"]))
        target_is_file = is_file_finding(str(target["canonical_location"]))
        cross_track_merge = source_is_file != target_is_file
        canonical_location = str(target["canonical_location"])
        if cross_track_merge:
            file_row = source if source_is_file else target
            file_binding = source_binding if source_is_file else target_binding
            live_provenance = target_provenance if source_is_file else source_provenance
            live_binding = target_binding if source_is_file else source_binding
            if file_binding is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "cannot merge a file and live finding without a structured "
                        "code snapshot identity on the file finding"
                    ),
                )
            if (
                CODE_SNAPSHOT_PROVENANCE_KEY in live_provenance
                and live_binding != file_binding
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="cannot merge findings bound to different code snapshots",
                )
            canonical_location = str(file_row["canonical_location"])
        else:
            either_has_binding = (
                CODE_SNAPSHOT_PROVENANCE_KEY in source_provenance
                or CODE_SNAPSHOT_PROVENANCE_KEY in target_provenance
            )
            if either_has_binding and (
                source_binding is None
                or target_binding is None
                or source_binding != target_binding
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="cannot merge findings bound to different code snapshots",
                )
        merged_children = connection.execute(
            """
            SELECT slug
            FROM assessment_findings
            WHERE engagement_id = ? AND merged_into_finding_id = ?
            ORDER BY slug
            """,
            (engagement.id, source["id"]),
        ).fetchall()
        if merged_children:
            child_slugs = ", ".join(str(row["slug"]) for row in merged_children)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"cannot merge source finding {source_slug}; it represents merged findings "
                    f"{child_slugs} and moving it would create a merge chain"
                ),
            )
        foreign_child = connection.execute(
            """
            SELECT 1
            FROM assessment_findings
            WHERE engagement_id != ? AND merged_into_finding_id = ?
            LIMIT 1
            """,
            (engagement.id, source["id"]),
        ).fetchone()
        if foreign_child is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"cannot merge source finding {source_slug}; a finding from another "
                    "engagement references it"
                ),
            )
        if _row_workflow_status(target) == "false_positive" and _row_workflow_status(source) != "false_positive":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="cannot merge a live finding into a false_positive target",
            )
        source_children = connection.execute(
            """
            SELECT findings.slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE links.engagement_id = ?
              AND links.link_kind = ?
              AND links.target_kind = 'finding'
              AND links.target_ref = ?
              AND findings.status != 'merged'
              AND links.retired_at IS NULL
            """,
            (engagement.id, ROOT_CAUSE_LINK_KIND, source_slug),
        ).fetchall()
        if source_children:
            child_slugs = ", ".join(str(row["slug"]) for row in source_children)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"cannot merge root cause {source_slug} while siblings remain linked: {child_slugs}",
            )
        source_root_link = connection.execute(
            """
            SELECT target_ref
            FROM assessment_finding_links
            WHERE engagement_id = ?
              AND finding_id = ?
              AND link_kind = ?
              AND target_kind = 'finding'
              AND retired_at IS NULL
            LIMIT 1
            """,
            (engagement.id, int(source["id"]), ROOT_CAUSE_LINK_KIND),
        ).fetchone()
        if source_root_link is not None and str(source_root_link["target_ref"]) != target_slug:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"cannot merge sibling {source_slug} into {target_slug}; "
                    f"clear or relink its root cause first"
                ),
            )
        source_confidence = _finding_confidence_tuple(source)
        target_confidence = _finding_confidence_tuple(target)
        source_row_version = int(source["row_version"])
        target_row_version = int(target["row_version"])
        source_stronger = source_confidence > target_confidence
        source_workflow = _row_workflow_status(source)
        target_workflow = _row_workflow_status(target)
        source_before = _finding_state_snapshot(source)
        target_before = _finding_state_snapshot(target)
        source_before_content = _finding_content_snapshot(source)
        target_before_content = _finding_content_snapshot(target)
        merged_notes = _common._append_notes(
            _common._append_notes(target["notes"], f"Merged {source_slug}: {reason}"),
            source["notes"],
        )
        source_details = _json_object(source["details_json"])
        target_details = _json_object(target["details_json"])
        # The explicitly selected target is the canonical record. Source details
        # fill missing narrative keys but never overwrite canonical narrative, and
        # merge never changes the target's technical claim: a stronger severity,
        # CVSS or CWE on the source comes back as a warning for an explicit edit.
        # The source's kill, block or withdrawal rationale explains the source's
        # own status, which the target never takes; carried over, a later verify
        # of the target would read it as its own. It stays on the merged source.
        merged_details_obj = _json_object(
            _merge_details_precedence(
                target_details,
                {
                    key: value
                    for key, value in source_details.items()
                    if key not in finding_change_policy.TECHNICAL_DETAIL_KEYS
                    and key not in finding_change_policy.STATUS_RATIONALE_DETAIL_KEYS
                },
            )
        )
        merge_warnings = _merge_technical_warnings(
            source, target, source_details, target_details
        )
        # A contradictory pair can only be the target's own, so refusing here would
        # dead-end a correct duplicate consolidation over a data defect this caller
        # did not author, and the two duplicates would stay separate in the report.
        # Merge instead, and say so: `cvss_vector_score_mismatch` /
        # `cvss_vector_invalid` in report-readiness still block the report until
        # the pair is repaired.
        cvss_problem = _cvss_pair_disagreement(merged_details_obj)
        if cvss_problem is not None:
            merge_warnings.append(
                f"merge completed, but {target_slug} carries a contradictory CVSS "
                f"pair: {cvss_problem[1]}. "
                f"Repair it with `vigil assess finding update {target_slug} "
                "--details-inline '{\"cvss_score\": <n>, \"cvss_vector\": \"<v>\"}'` "
                "— the report is blocked until the pair agrees."
            )
        merged_details = _json_text(merged_details_obj)
        merged_provenance_payload = _provenance_update_preserving_author(
            target["provenance_json"], source_provenance, reject_rebind=False
        )
        if CODE_SNAPSHOT_PROVENANCE_KEY in target_provenance:
            merged_provenance_payload.pop(CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY, None)
        # An authority is as untransferable as an attestation: the source's
        # operator-authority waiver was recorded against the SOURCE's verdict, and
        # the target keeps its own (or keeps none). Both waiver keys, for the same
        # reason — the superseded record is the history of a waiver the TARGET was
        # never granted, and carrying it tells every later reader that this
        # finding's verdict once rested on evidence nobody cited for it. The
        # as-authored location is the third: it is what the SOURCE's author wrote
        # before a normalisation moved it, and on the survivor it reads as the
        # location this finding was filed at. Dropped BEFORE the target's own
        # provenance is laid over the top, so the survivor keeps whichever record
        # it earned itself.
        for key in _UNTRANSFERABLE_SERVICE_PROVENANCE_KEYS:
            merged_provenance_payload.pop(key, None)
        merged_provenance_payload.update(target_provenance)
        merged_provenance_payload["merge"] = {
            "source_slug": source_slug,
            "target_slug": target_slug,
            "reason": reason,
            "source_name": source_name,
        }
        merged_workflow = (
            target_workflow
            if source_workflow == "false_positive"
            and target_workflow != "false_positive"
            else _coalesce_workflow_status(target_workflow, source_workflow)
        )
        merged_source_name = str(target["source_name"])
        if str(source["source_name"]):
            if source_stronger:
                merged_source_name = str(source["source_name"])
        merged_summary = str(target["summary"])
        if not merged_summary or (source_stronger and str(source["summary"])):
            merged_summary = str(source["summary"])
        merged_evidence_ref = str(target["evidence_ref"])
        if not merged_evidence_ref or (
            source_stronger and str(source["evidence_ref"])
        ):
            merged_evidence_ref = str(source["evidence_ref"])
        merge_warnings.extend(
            _merge_displacement_warnings(
                target_slug,
                source_slug,
                displaced=(
                    ("evidence_ref", str(target["evidence_ref"]), merged_evidence_ref),
                    ("summary", str(target["summary"]), merged_summary),
                    ("source_name", str(target["source_name"]), merged_source_name),
                ),
            )
        )

        source_links = connection.execute(
            "SELECT * FROM assessment_finding_links "
            "WHERE engagement_id = ? AND finding_id = ? AND retired_at IS NULL",
            (engagement.id, source["id"]),
        ).fetchall()
        source_cursor = connection.execute(
            """
            UPDATE assessment_findings
            SET status = 'merged',
                merged_into_finding_id = ?,
                notes = ?,
                row_version = row_version + 1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND row_version = ?
            """,
            (
                target["id"],
                _common._append_notes(source["notes"], reason),
                source["id"],
                source_row_version,
            ),
        )
        if source_cursor.rowcount != 1:
            _raise_stale_finding_conflict()
        target_cursor = connection.execute(
            """
            UPDATE assessment_findings
            SET status = ?,
                canonical_location = ?,
                source_name = ?,
                summary = ?,
                evidence_ref = ?,
                notes = ?,
                details_json = ?,
                provenance_json = ?,
                row_version = row_version + 1,
                updated_at = CURRENT_TIMESTAMP,
                last_seen_at = CURRENT_TIMESTAMP
            WHERE id = ? AND row_version = ?
            """,
            (
                merged_workflow,
                canonical_location,
                merged_source_name,
                merged_summary,
                merged_evidence_ref,
                merged_notes,
                merged_details,
                _json_text(merged_provenance_payload),
                target["id"],
                target_row_version,
            ),
        )
        if target_cursor.rowcount != 1:
            _raise_stale_finding_conflict()
        for row in source_links:
            if _is_root_cause_link(row):
                continue
            if _link_points_at_finding(connection, engagement.id, row, target):
                # Consolidating a variant into its own parent is the canonical
                # dedup move, and the source's `variant_of -> target` edge becomes
                # a self-link on the target. Copying it has no purpose: the
                # `merged_from` link written below already records that exact
                # relationship. Refusing it rolled the whole merge back.
                continue
            inherits_proof_run = str(row["link_kind"]) == "proof_run" and (
                _active_finding_link(
                    connection,
                    engagement.id,
                    finding_id=int(target["id"]),
                    link_kind=str(row["link_kind"]),
                    target_kind=str(row["target_kind"]),
                    target_id=row["target_id"],
                    target_ref=str(row["target_ref"] or ""),
                )
                is None
            )
            _upsert_finding_link(
                connection,
                engagement.id,
                finding_id=target["id"],
                link_kind=row["link_kind"],
                target_kind=row["target_kind"],
                target_id=row["target_id"],
                target_ref=row["target_ref"],
                notes=row["notes"],
                provenance=_json_object(row["provenance_json"]),
            )
            if inherits_proof_run:
                # The survivor legitimately owns the duplicate's evidence, and
                # absorbing the association is what keeps the run readable from
                # the record that survived. But the survivor can now verify on a
                # receipt from a run that never backed a verification of IT, and
                # the single-use rule cannot see that, so the absorption is
                # audited rather than silent.
                merge_warnings.append(
                    f"merge moved {source_slug}'s proof_run association (run "
                    f"{row['target_id']}) onto {target_slug}; a decision receipt from "
                    f"that run has not backed any verification of {target_slug}. "
                    f"Confirm the run covers {target_slug}'s claim before citing its "
                    "receipts, or retire the link with `vigil assess finding link "
                    f"{target_slug} --link-id <id> --retire --reason \"...\"`."
                )
        connection.execute(
            """
            UPDATE assessment_finding_links
            SET retired_at = COALESCE(retired_at, CURRENT_TIMESTAMP),
                updated_at = CURRENT_TIMESTAMP
            WHERE engagement_id = ? AND finding_id = ?
            """,
            (engagement.id, source["id"]),
        )
        link = _upsert_finding_link(
            connection,
            engagement.id,
            finding_id=target["id"],
            link_kind="merged_from",
            target_kind="finding",
            target_id=source["id"],
            target_ref=source_slug,
            notes=reason,
            provenance={"source_name": source_name},
        )
        source_row = connection.execute("SELECT * FROM assessment_findings WHERE id = ?", (source["id"],)).fetchone()
        target_row = connection.execute("SELECT * FROM assessment_findings WHERE id = ?", (target["id"],)).fetchone()
        assert source_row is not None and target_row is not None
        change = finding_change_policy.classify_finding_change(target, target_row, "merge")
        outcome = finding_change_policy.verdict_outcome(
            _row_verification_status(target), change, operation="merge"
        )
        if outcome in {
            finding_change_policy.Outcome.INVALIDATE, finding_change_policy.Outcome.REFUSE,
        }:
            # Merge never resets a verdict by itself. Only a file/live merge into a
            # verified live target moves a technical axis (the source location
            # becomes canonical), and that is a relocation the operator decides.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"merging {source_slug} into {target_slug} would change the verified "
                    f"target's {', '.join(change.axes_with(finding_change_policy.Effect.INVALIDATE))} "
                    "and invalidate its verdict, which merge never does; merge "
                    f"{target_slug} into {source_slug} instead, or reopen {target_slug} with "
                    f"`vigil assess finding update {target_slug} --status draft --reason \"...\"` first"
                ),
            )
        source_after = _finding_state_snapshot(source_row)
        target_after = _finding_state_snapshot(target_row)
        source_after_content = _finding_content_snapshot(source_row)
        target_after_content = _finding_content_snapshot(target_row)
        source_record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, source_row
        )
        target_record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, target_row
        )
        if (
            _finding_state_changed(source_before, source_after)
            or source_before_content != source_after_content
        ):
            _record_finding_transition(
                connection,
                engagement_id=engagement.id,
                finding_id=int(source["id"]),
                actor=merge_actor,
                action="workflow_merged",
                before=source_before,
                after=source_after,
                reason_code="merge",
                reason_text=reason,
                artifact_ref="",
                metadata={"target_slug": target_slug, **editor_metadata},
                before_content=source_before_content,
                after_content=source_after_content,
            )
        if (
            _finding_state_changed(target_before, target_after)
            or target_before_content != target_after_content
        ):
            _record_finding_transition(
                connection,
                engagement_id=engagement.id,
                finding_id=int(target["id"]),
                actor=merge_actor,
                action=(
                    "claim_review_pending"
                    if outcome is finding_change_policy.Outcome.CLAIM_REVIEW
                    else "operator_override"
                ),
                before=target_before,
                after=target_after,
                reason_code="merge",
                reason_text=f"Merged {source_slug} into {target_slug}: {reason}",
                artifact_ref="",
                claim_axes=("merge",),
                metadata={
                    "source_slug": source_slug,
                    "verification_invalidated": False,
                    "changed_axes": change.changed_axes,
                    "change_policy": change.audit(outcome),
                    **editor_metadata,
                },
                before_content=target_before_content,
                after_content=target_after_content,
            )
    return {
        "source": source_record,
        "target": target_record,
        "link": link,
        # Always present so a consumer can read it unconditionally; non-empty when
        # the source carries a stronger technical claim the merge did not take, or
        # the canonical carries a pre-existing CVSS defect.
        "warnings": merge_warnings,
        "advisories": (
            _merged_source_anchor_lapses(engagement.id, str(source_record["slug"]))
            if source_accounted_before
            else []
        ),
        **finding_change_policy.response_fields(change, outcome),
    }


def _merged_source_anchor_lapses(engagement_id: int, source_slug: str) -> list[dict[str, Any]]:
    """Files the merged source's `finding` receipts alone accounted for, now unaccounted."""
    # Imported here: code_analysis imports this module.
    from ..code_analysis import finding_anchor_lapse_advisories

    return finding_anchor_lapse_advisories(engagement_id, source_slug)

def _validated_enum_filter(
    field: str, value: str | None, allowed: Collection[Any]
) -> str | None:
    """Reject a filter value that names nothing in its enum.

    A SQL equality filter on an unknown value is indistinguishable from a genuine
    empty result: `--verification-status verified` (the retired two-axis spelling)
    returned `[]` and exit 0, which an agent reads as "no confirmed findings to
    exploit" while confirmed findings sit in the table. Fail the query instead, and
    name the vocabulary so the caller can correct itself in one step.
    """
    if value is None:
        return None
    normalized = value.strip().lower()
    if not normalized:
        return None
    if normalized not in allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"invalid {field} filter {value!r}; allowed: "
                + ", ".join(sorted(str(item) for item in allowed))
            ),
        )
    return normalized

# The newest transition-ledger row per finding, for the list and point reads.
# ``updated_at`` moves whenever a finding is re-recorded, so whole batches share
# one value; the ledger records each real change. MAX(id) is a seek on
# idx_assessment_finding_transitions_finding that never reads the ledger's large
# before/after bodies, and the id (not ``created_at``, which has one-second
# resolution) decides which row is newest. Null when a finding has no ledger row.
_LAST_TRANSITION_COLUMNS = """last_transition.created_at AS last_transition_at,
                last_transition.action AS last_transition_action,
                last_transition.actor AS last_transition_actor"""
_LAST_TRANSITION_JOIN = """LEFT JOIN assessment_finding_transitions AS last_transition
                ON last_transition.id = (
                    SELECT MAX(ledger.id) FROM assessment_finding_transitions AS ledger
                    WHERE ledger.engagement_id = findings.engagement_id
                      AND ledger.finding_id = findings.id
                )"""


# The listing order shared by the full and list views: workflow state, then
# verification state, then most recently updated.
_FINDING_LIST_ORDER_SQL = """ORDER BY
                CASE findings.status
                    WHEN 'exploited' THEN 0
                    WHEN 'active' THEN 1
                    WHEN 'blocked' THEN 2
                    WHEN 'reported' THEN 3
                    WHEN 'draft' THEN 4
                    WHEN 'false_positive' THEN 5
                    WHEN 'merged' THEN 6
                    ELSE 7
                END,
                CASE findings.verification_status
                    WHEN 'confirmed' THEN 0
                    WHEN 'downgraded' THEN 1
                    WHEN 'disputed' THEN 2
                    WHEN 'pending_runtime_proof' THEN 3
                    WHEN 'blocked' THEN 4
                    ELSE 5
                END,
                findings.updated_at DESC,
                findings.id DESC"""


def count_findings(engagement_id: int, **filters: Any) -> dict[str, Any]:
    """Count the rows ``list_findings`` selects with the same ``filters``.

    Returns the exact ``total`` and a ``by_severity`` breakdown (critical
    first, zero counts omitted) without materializing findings or their
    evidence, so a bounded listing can state what lies beyond its page.
    """
    engagement = _engagement_or_404(engagement_id)
    where, params = _finding_list_predicates(engagement.id, **filters)
    with _common.get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT LOWER(findings.severity) AS severity, COUNT(*) AS total
            FROM assessment_findings AS findings
            WHERE {' AND '.join(where)}
            GROUP BY LOWER(findings.severity)
            """,
            tuple(params),
        ).fetchall()
    counts = {str(row["severity"]): int(row["total"]) for row in rows}
    ordered = sorted(counts, key=lambda severity: (-SEVERITY_RANK.get(severity, -1), severity))
    return {
        "total": sum(counts.values()),
        "by_severity": {severity: counts[severity] for severity in ordered},
    }


def _finding_list_predicates(
    engagement_id: int,
    *,
    severity: str | None = None,
    workflow_status: str | None = None,
    verification_status: str | None = None,
    auth_context: str | None = None,
    source_name: str | None = None,
    slug: str | None = None,
    search: str | None = None,
    holding: bool = False,
    runtime_proof_owed: bool = False,
) -> tuple[list[str], list[Any]]:
    """The WHERE terms and bound values shared by the finding list and count."""
    severity = _validated_enum_filter("severity", severity, SEVERITY_RANK)
    workflow_status = _validated_enum_filter(
        "workflow_status", workflow_status, WORKFLOW_STATUSES
    )
    verification_status = _validated_enum_filter(
        "verification_status", verification_status, VERIFICATION_STATUSES
    )
    where = ["findings.engagement_id = ?"]
    params: list[Any] = [engagement_id]
    # The equality filters, in predicate order. The LOWER-on-both-sides shape
    # is per-filter and deliberate: the three enum axes above are already
    # normalised by ``_validated_enum_filter``, so only the free-text axes
    # fold the bound parameter as well. ``auth_context`` is a server-side
    # drill-down for the coverage ledger: an operator pivots from a host's
    # verdict into "the authenticated findings on this host" without pulling
    # every finding to the client.
    for filter_value, predicate in (
        (severity, "LOWER(findings.severity) = ?"),
        (workflow_status, "LOWER(findings.status) = ?"),
        (verification_status, "LOWER(findings.verification_status) = ?"),
        (auth_context, "LOWER(findings.auth_context) = LOWER(?)"),
        (source_name, "LOWER(findings.source_name) = LOWER(?)"),
        (slug, "LOWER(findings.slug) = LOWER(?)"),
    ):
        if filter_value:
            where.append(predicate)
            params.append(filter_value)
    if search:
        needle = like_contains(search.lower())
        where.append(
            "("
            "LOWER(findings.slug) LIKE ? ESCAPE '\\' OR "
            "LOWER(findings.title) LIKE ? ESCAPE '\\' OR "
            "LOWER(findings.summary) LIKE ? ESCAPE '\\' OR "
            "LOWER(findings.canonical_location) LIKE ? ESCAPE '\\' OR "
            "LOWER(findings.source_name) LIKE ? ESCAPE '\\'"
            ")"
        )
        params.extend([needle, needle, needle, needle, needle])
    if holding:
        where.append(
            "("
            "LOWER(findings.evidence_type) = 'theoretical' OR "
            "LOWER(findings.verification_status) IN ('pending_runtime_proof', 'blocked')"
            ")"
        )
    if runtime_proof_owed:
        where.append(runtime_proof_owed_sql("findings"))
    return where, params


def list_findings(
    engagement_id: int,
    *,
    limit: int | None = None,
    offset: int = 0,
    **filters: Any,
) -> list[dict[str, Any]]:
    engagement = _engagement_or_404(engagement_id)
    where, params = _finding_list_predicates(engagement.id, **filters)
    limit_sql = ""
    if limit is not None:
        limit_sql = " LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
    with _common.get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT findings.*, merged.slug AS merged_into_slug,
                {_LAST_TRANSITION_COLUMNS}
            FROM assessment_findings AS findings
            LEFT JOIN assessment_findings AS merged ON merged.id = findings.merged_into_finding_id
            {_LAST_TRANSITION_JOIN}
            WHERE {' AND '.join(where)}
            {_FINDING_LIST_ORDER_SQL}
            {limit_sql}
            """,
            tuple(params),
        ).fetchall()
        return _serialize_findings_with_code_snapshot_status(connection, engagement.id, rows)


# The fields of one ``view=list`` row (``GET /findings?view=list``). Every value
# equals the full row's value for the same field; ``block_reason`` is a blocked
# finding's ``details.block_reason`` (null on any other row) so a list can say
# why a finding is held out of the report. Everything else on the full record —
# summary, details, notes, provenance, evidence_ref, proof receipts,
# reproduction basis, next test, the last-transition fields — is left out; a
# reader that needs it reads ``GET /findings/{slug}``.
FINDING_LIST_VIEW_FIELDS = (
    "id",
    "slug",
    "title",
    "severity",
    "workflow_status",
    "verification_status",
    "defect_family",
    "root_cause_key",
    "canonical_location",
    "auth_context",
    "source_name",
    "evidence_type",
    "submission_status",
    "submission_platform",
    "submission_ref",
    "merged_into_slug",
    "code_snapshot_status",
    "code_snapshot_stale_reason",
    "row_version",
    "created_at",
    "updated_at",
    "block_reason",
)
# What ``relations=true`` adds to each ``view=list`` row: the parsed provenance
# (equal to the full row's) and the links recorded on the finding, retired
# history included (equal to ``GET /findings/{slug}``'s ``links``).
FINDING_LIST_RELATION_FIELDS = ("provenance", "links")

# The details body leaves SQLite only for a row whose stored status is not
# exactly one of the other canonical statuses, which is every blocked row and
# any odd stored spelling the serializer might fold to ``blocked``. Python then
# parses it with the full view's own ``_json_object``, so the list's
# block_reason equals the full row's even where SQLite's JSON reader differs
# from Python's (NaN/Infinity, a repeated key).
_MAYBE_BLOCKED_SQL = "findings.verification_status NOT IN ({})".format(
    ", ".join(
        f"'{value}'" for value in sorted(str(status) for status in VERIFICATION_STATUSES)
        if value != "blocked"
    )
)


def list_finding_list_rows(
    engagement_id: int,
    *,
    limit: int | None = None,
    offset: int = 0,
    relations: bool = False,
    **filters: Any,
) -> list[dict[str, Any]]:
    """The ``list_findings`` rows, filters, order and window as list fields only.

    The SELECT names the list columns, so ``notes`` and the other bodies never
    leave SQLite (``details_json`` only for a blocked row, for its block_reason),
    and none of the full projection's per-read receipt, next-test or evidence
    work runs. ``provenance_json`` is read because ``code_snapshot_status``
    classifies its binding; it is dropped unless ``relations`` asks for the
    ``FINDING_LIST_RELATION_FIELDS``, whose links cost one batched read.
    """
    engagement = _engagement_or_404(engagement_id)
    where, params = _finding_list_predicates(engagement.id, **filters)
    limit_sql = ""
    if limit is not None:
        limit_sql = " LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
    with _common.get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT findings.id, findings.slug, findings.title, findings.severity,
                findings.status, findings.verification_status, findings.defect_family,
                findings.root_cause_key, findings.canonical_location,
                findings.auth_context, findings.source_name, findings.evidence_type,
                findings.submission_status, findings.submission_platform,
                findings.submission_ref, merged.slug AS merged_into_slug,
                findings.provenance_json, findings.row_version,
                findings.created_at, findings.updated_at,
                CASE WHEN {_MAYBE_BLOCKED_SQL}
                    THEN findings.details_json
                END AS maybe_blocked_details_json
            FROM assessment_findings AS findings
            LEFT JOIN assessment_findings AS merged ON merged.id = findings.merged_into_finding_id
            WHERE {' AND '.join(where)}
            {_FINDING_LIST_ORDER_SQL}
            {limit_sql}
            """,
            tuple(params),
        ).fetchall()
        if not rows:
            return []
        repo_states = load_code_repo_snapshot_states(connection, engagement.id)
        reads = StaleReasonReads.load(
            connection, engagement.id, [dict(row) for row in rows], repo_states
        )
        records = [
            _serialize_finding_list_row(
                connection, engagement.id, row, repo_states, relations=relations,
                reads=reads,
            )
            for row in rows
        ]
        if relations:
            links = finding_links_by_finding(
                connection, engagement.id, [int(record["id"]) for record in records]
            )
            for record in records:
                record["links"] = links[int(record["id"])]
        return records


def _serialize_finding_list_row(
    connection: sqlite3.Connection,
    engagement_id: int,
    row: sqlite3.Row,
    repo_states: dict[int, dict[str, Any]],
    *,
    relations: bool = False,
    reads: StaleReasonReads | None = None,
) -> dict[str, Any]:
    record = dict(row)
    details_json = record.pop("maybe_blocked_details_json")
    # The full row's own serializer normalises the status axes and parses the
    # provenance; the details it would parse were never selected.
    record = _serialize_finding_record(record)
    record.pop("details")
    snapshot = finding_code_snapshot_metadata(
        connection, engagement_id, record, repo_states=repo_states, reads=reads
    )
    record["code_snapshot_status"] = snapshot["status"]
    record["code_snapshot_stale_reason"] = snapshot["stale_reason"]
    record["block_reason"] = (
        _json_object(details_json).get("block_reason")
        if record["verification_status"] == "blocked" else None
    )
    projected = {field: record[field] for field in FINDING_LIST_VIEW_FIELDS}
    if relations:
        projected["provenance"] = record["provenance"]
    return projected


def get_finding(engagement_id: int, slug: str) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    slug = canonical_finding_alias(slug) or slug
    with _common.get_connection() as connection:
        row = connection.execute(
            f"""
            SELECT findings.*, merged.slug AS merged_into_slug,
                {_LAST_TRANSITION_COLUMNS}
            FROM assessment_findings AS findings
            LEFT JOIN assessment_findings AS merged ON merged.id = findings.merged_into_finding_id
            {_LAST_TRANSITION_JOIN}
            WHERE findings.engagement_id = ? AND findings.slug = ?
            """,
            (engagement.id, slug),
        ).fetchone()
        if row is None:
            raise _finding_not_found(connection, engagement.id, slug)
        record = _serialize_finding_with_code_snapshot_status(
            connection, engagement.id, row
        )
        record["verification_audit"] = verification_audit_for_finding(
            connection, engagement.id, int(row["id"])
        )
        record["verification_audit"].update(
            _claim_review_status(connection, engagement.id, row)
        )
        # Imported here: report_readiness imports this module.
        from .report_readiness import finding_report_field_gaps, finding_severity_band

        record["verification_audit"]["severity_band"] = finding_severity_band(
            connection, engagement.id, record
        )
        record["verification_audit"]["report_field_gaps"] = finding_report_field_gaps(
            engagement.id, record
        )
        contradictions = connection.execute(
            """
            SELECT links.id, links.notes, source.slug AS source_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS source ON source.id = links.finding_id
            WHERE links.engagement_id = ? AND links.link_kind = 'contradicts'
              AND links.target_kind = 'finding' AND links.retired_at IS NULL
              AND (links.target_id = ? OR links.target_ref = ?)
            ORDER BY links.id DESC LIMIT 20
            """,
            (engagement.id, int(row["id"]), str(row["slug"])),
        ).fetchall()
        record["verification_audit"]["contradiction_reviews"] = [
            {
                "source_slug": str(link["source_slug"]),
                "link_id": int(link["id"]),
                "notes": str(link["notes"] or ""),
            }
            for link in contradictions
        ]
        record.update(
            finding_link_state(
                connection,
                engagement.id,
                finding_id=int(row["id"]),
                finding_slug=str(row["slug"]),
            )
        )
        return record

def list_exploit_candidates(engagement_id: int) -> list[dict[str, Any]]:
    """Findings an exploit dispatch may be authorized against.

    Track-agnostic by design: a confirmed ``file:`` finding is as exploitable as
    a confirmed URL one, and ADR 0023 keeps both on a single canonical claim.
    What is excluded is ``pending_runtime_proof`` — proof owed is not proof, so a
    parked finding cannot enter the approval gate. Its complement is read
    separately by ``vigil assess exploit review``; widening this predicate would
    collapse the two into one queue and let an unproven claim be approved.
    See: ``tests/test_engagements_api.py`` —
    ``test_pending_runtime_proof_blocks_report_readiness_and_exploit_candidates``.
    """
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM assessment_findings
            WHERE engagement_id = ?
            ORDER BY updated_at DESC, id DESC
            """,
            (engagement.id,),
        ).fetchall()
        records = _serialize_findings_with_code_snapshot_status(connection, engagement.id, rows)

    candidates: list[dict[str, Any]] = []
    for record in records:
        workflow_status = record.get("workflow_status", "draft")
        if workflow_status in {"merged", "false_positive", "reported", "exploited"}:
            continue
        if record.get("verification_status") not in {"confirmed", "downgraded"}:
            continue
        details = _json_object(record.get("details"))
        severity = _normalize_severity(str(record.get("severity", "info")))
        chain_required = details.get("chain_required") is True
        if SEVERITY_RANK[severity] < SEVERITY_RANK["medium"] and not chain_required:
            continue
        if chain_required and SEVERITY_RANK[severity] < SEVERITY_RANK["medium"]:
            candidate_reason = "verified_chain_required"
        else:
            candidate_reason = f"verified_{severity}"
        record["candidate_reason"] = candidate_reason
        record["chain_required"] = chain_required
        # ``candidate_reason`` reads "verified_<severity>" for every candidate,
        # including one whose verdict rests on the operator's out-of-snapshot
        # evidence rather than a decision receipt. The authority travels with the
        # candidate so the approval gate never reads that as proof.
        record[OPERATOR_AUTHORITY_PROVENANCE_KEY] = operator_authority_stamp(
            record.get("provenance")
        )
        candidates.append(record)

    return sorted(
        candidates,
        key=lambda row: (
            {
                "verified_critical": 0,
                "verified_high": 1,
                "verified_medium": 2,
                "verified_chain_required": 3,
            }.get(str(row.get("candidate_reason", "")), 99),
            str(row.get("slug", "")),
        ),
    )

_TRANSITION_SUMMARY_COLUMNS = """
    id, actor, action,
    from_workflow_status, to_workflow_status,
    from_verification_status, to_verification_status,
    verification_event_version,
    from_severity, to_severity,
    from_canonical_location, to_canonical_location,
    reason_code, reason_text, created_at,
    json_extract(metadata_json, '$.operator_authority') AS operator_authority_json,
    CASE WHEN details_before_json IS NOT NULL
           OR details_after_json IS NOT NULL
           OR notes_before_json IS NOT NULL
           OR notes_after_json IS NOT NULL
         THEN 1 ELSE 0 END AS has_snapshot
"""


def _transition_reason_preview(reason_text: str, *, word_limit: int = 100) -> tuple[str, int]:
    words = list(re.finditer(r"\S+", reason_text))
    if len(words) <= word_limit:
        return reason_text, len(words)
    return reason_text[: words[word_limit - 1].end()].rstrip(), len(words)


def _serialize_transition_summary(row: sqlite3.Row) -> dict[str, Any]:
    record = dict(row)
    reason_text = str(record.pop("reason_text", ""))
    preview, word_count = _transition_reason_preview(reason_text)
    record["has_snapshot"] = bool(record["has_snapshot"])
    record["reason_preview"] = preview
    record["reason_word_count"] = word_count
    record["reason_truncated"] = word_count > 100
    authority = _json_object(record.pop("operator_authority_json", None))
    record["operator_authority"] = (
        {key: authority[key] for key in ("kind", "intel_id", "intel_type") if key in authority}
        if authority else None
    )
    return record


def _serialize_finding_transition(
    row: sqlite3.Row,
    *,
    verification_audit: dict[str, Any],
    next_test: dict[str, Any] | None,
) -> dict[str, Any]:
    record = dict(row)
    metadata = _json_object(record.get("metadata_json"))
    notes_history_status = metadata.get(_NOTES_HISTORY_STATUS_KEY)
    if notes_history_status not in _NOTES_HISTORY_STATUSES:
        # Content columns were added after the transition ledger already
        # contained rows. A populated side proves that transition captured
        # note history; two NULLs on an unmarked row mean the old writer did
        # not say whether notes changed. Expose that gap instead of
        # reinterpreting missing history as "unchanged".
        notes_history_status = (
            "recorded"
            if record.get("notes_before_json") is not None
            or record.get("notes_after_json") is not None
            else "historical_gap"
        )
    record[_NOTES_HISTORY_STATUS_KEY] = notes_history_status
    record["verification_audit"] = verification_audit
    # The plan this event carried; null on every event that parked nothing.
    record["next_test"] = next_test
    return record


def _finding_id_or_404(connection, engagement_id: int, slug: str) -> int:
    """Resolve an alias-resolved slug to its finding id, or raise the 404.

    ``_finding_not_found`` builds the refusal detail (including its difflib
    close-match suggestions) off the same connection, so the lookup and the
    refusal it implies stay in one place for every per-finding read path.
    """

    finding = connection.execute(
        "SELECT id FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
        (engagement_id, slug),
    ).fetchone()
    if finding is None:
        raise _finding_not_found(connection, engagement_id, slug)
    return int(finding["id"])


def list_finding_transitions(
    engagement_id: int,
    *,
    slug: str,
    limit: int | None = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    engagement = _engagement_or_404(engagement_id)
    slug = canonical_finding_alias(slug) or slug
    with _common.get_connection() as connection:
        finding_id = _finding_id_or_404(connection, engagement.id, slug)
        sql = """
            SELECT *
            FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ?
            ORDER BY created_at DESC, id DESC
            """
        params: list[Any] = [engagement.id, finding_id]
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend((int(limit), int(offset)))
        rows = connection.execute(sql, tuple(params)).fetchall()
        transition_ids = [int(row["id"]) for row in rows]
        audit_by_transition = verification_audit_by_transition(
            connection, engagement.id, finding_id, transition_ids
        )
        plans_by_transition = next_tests_by_transition(
            connection, engagement.id, finding_id, transition_ids
        )
    return [
        _serialize_finding_transition(
            row,
            verification_audit=audit_by_transition[int(row["id"])],
            next_test=plans_by_transition.get(int(row["id"])),
        )
        for row in rows
    ]


def list_finding_transition_summaries(
    engagement_id: int,
    *,
    slug: str,
    limit: int | None = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return a bounded history index without loading snapshot bodies."""

    engagement = _engagement_or_404(engagement_id)
    slug = canonical_finding_alias(slug) or slug
    with _common.get_connection() as connection:
        finding_id = _finding_id_or_404(connection, engagement.id, slug)
        sql = f"""
            SELECT {_TRANSITION_SUMMARY_COLUMNS}
            FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ?
            ORDER BY created_at DESC, id DESC
            """
        params: list[Any] = [engagement.id, finding_id]
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend((int(limit), int(offset)))
        rows = connection.execute(sql, tuple(params)).fetchall()
    return [_serialize_transition_summary(row) for row in rows]


def get_finding_transition(
    engagement_id: int,
    *,
    slug: str,
    transition_id: int,
) -> dict[str, Any]:
    """Return one lossless transition, scoped through its finding."""

    engagement = _engagement_or_404(engagement_id)
    slug = canonical_finding_alias(slug) or slug
    with _common.get_connection() as connection:
        finding_id = _finding_id_or_404(connection, engagement.id, slug)
        row = connection.execute(
            """
            SELECT *
            FROM assessment_finding_transitions
            WHERE engagement_id = ? AND finding_id = ? AND id = ?
            """,
            (engagement.id, finding_id, int(transition_id)),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="finding transition not found",
            )
        audit = verification_audit_by_transition(
            connection, engagement.id, finding_id, [int(row["id"])]
        )[int(row["id"])]
        plan = next_tests_by_transition(
            connection, engagement.id, finding_id, [int(row["id"])]
        ).get(int(row["id"]))
    return _serialize_finding_transition(row, verification_audit=audit, next_test=plan)
