from __future__ import annotations

import json
import os
import re
import threading
from collections import OrderedDict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

from ... import db
from ...config import settings
from ...finding_merge import strict_finding_id
from ..artifact_index import _normalize_relative_path
from ..events import _engagement_or_404
from ..engagement_tracks import has_track
from . import _common, finding_change_policy
from ._common import (
    FINDING_NOTES_MAX_LENGTH,
    ROOT_CAUSE_LINK_KIND,
    SEVERITY_RANK,
    _json_object,
    _serialize_finding_record,
)
from .coverage import coverage_readiness, web_uncovered_high_route_hosts
from .dispatches import agent_close_command
from .cvss import CvssVectorError, base_score
from .findings import (
    _claim_review_status,
    code_snapshot_attestation_status,
    finding_code_snapshot_metadata,
    finding_code_snapshot_status,
    is_file_finding,
    load_code_repo_snapshot_states,
)
from .finding_snapshots import (
    StaleReasonReads,
    closest_snapshot_path,
    code_snapshot_binding,
    namesakes_list_read,
    snapshot_location_problem,
    snapshot_namesakes,
)
from .links import _root_cause_link_metadata
from .proofs import (
    TERMINAL_VERIFICATION_STATUSES,
    operator_authority_stamp,
    proof_evidence_health_issues_for_finding,
    proof_receipts_for_findings,
)
from .repro_currentness import reproduction_basis_for_receipts

_MARKDOWN_PATH_REFERENCE_RE = re.compile(
    r"(?<![A-Za-z0-9_:/.-])"
    r"((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:md|markdown))"
    r"(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)

# A path component that is a template placeholder (`versions/NNNN/...`), not a name.
_PLACEHOLDER_COMPONENT_RE = re.compile(r"N{3,}|X{3,}")


def _note_markdown_citations(text: str) -> tuple[str, ...]:
    """The markdown paths a note's text cites, without template placeholders.

    A token that follows a `<...>` or `{...}` placeholder or a `$VAR` shell
    variable is the tail of a template (`<slug>-rederivation.md` yields
    `-rederivation.md`, `$ENGAGEMENT_DIR/report.md` yields
    `ENGAGEMENT_DIR/report.md`), and so is a
    token whose name starts with `-`; a component spelled as a placeholder run
    (`NNNN`, `XXX`) names no directory. Neither cites a file.
    """
    cited: list[str] = []
    for match in _MARKDOWN_PATH_REFERENCE_RE.finditer(text):
        token = match.group(1)
        start = match.start(1)
        if start and text[start - 1] in ">}$":
            continue
        components = token.split("/")
        if components[0].startswith("-") or any(
            _PLACEHOLDER_COMPONENT_RE.fullmatch(component) for component in components
        ):
            continue
        cited.append(token)
    return tuple(cited)


# How many same-named sealed files a citation blocker names; the rest are counted
# in ``admitted_namesake_count`` and listed by ``admitted_namesakes_full_list``.
READINESS_NAMESAKES_SHOWN = 10

# The free-text ``details`` keys whose own schema descriptions TEACH the
# ``<path>:<line>`` convention — ``details.sink``'s description is literally
# ``"memcpy(buf, scheme, schemelen) at lib/urlapi.c:342"`` — so authors write
# citations here, and nothing read them. Every STRUCTURED citation a finding
# carries already resolves against the generation its binding seals; these did
# not, so a finding could cite a line that does not exist and survive until a
# verifier opened it.
_CITED_CODE_DETAIL_KEYS = (
    "entry_point",
    "sink",
    "taint_path",
    "guards_evaluated",
    "evidence",
    "remediation",
)

# A path-shaped token followed by a cited line (or line range). The lookbehind
# and lookahead keep the match off the inside of a longer token, so a URL
# authority (``https://host:8443/x``), a dotted version (``CVSS:3.1/AV:N``), a
# clock time (``12:30:05``) and an ISO timestamp never match; a cited line is
# REQUIRED, because a bare file name in prose is a reference, not a claim about
# where something lives.
_DETAIL_CODE_REFERENCE_RE = re.compile(
    r"(?<![A-Za-z0-9_:/.-])"
    r"(?P<path>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)"
    r":(?P<line>[0-9]{1,7})(?:-(?P<end>[0-9]{1,7}))?"
    r"(?![A-Za-z0-9_/-])"
)
_PATH_EXTENSION_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9_+]{0,8}$")


def _vector_score(details: dict[str, Any]) -> float | None:
    """The base score a stored vector computes to; None without one or when it does not parse."""
    vector = details.get("cvss_vector")
    if not vector:
        return None
    try:
        return base_score(str(vector))
    except CvssVectorError:
        return None


# The severity variance attached to each finding's current verification: the
# newest transition into its present verification status that carries proof
# receipts. Only this variance settles a band departure.
_CURRENT_SEVERITY_VARIANCE_SQL = """
    SELECT variances.id, variances.finding_id, variances.normal_band,
           variances.chosen_severity, variances.actor,
           variances.reason, variances.proof_receipt_id
    FROM assessment_finding_severity_variances AS variances
    JOIN assessment_findings AS findings
      ON findings.id = variances.finding_id
    WHERE variances.engagement_id = ?
      {finding_filter}
      AND variances.transition_id = (
          SELECT MAX(proof_links.transition_id)
          FROM assessment_finding_proof_receipts AS proof_links
          JOIN assessment_finding_transitions AS transitions
            ON transitions.id = proof_links.transition_id
          WHERE proof_links.engagement_id = variances.engagement_id
            AND proof_links.finding_id = variances.finding_id
            AND transitions.to_verification_status =
                findings.verification_status
      )
    ORDER BY variances.id ASC
"""


def current_severity_variances(
    connection, engagement_id: int, *, finding_id: int | None = None
) -> dict[int, dict[str, Any]]:
    """``{finding_id: variance}`` for the variance on each current verification."""
    finding_filter = "AND variances.finding_id = ?" if finding_id is not None else ""
    params: tuple[Any, ...] = (
        (engagement_id, finding_id) if finding_id is not None else (engagement_id,)
    )
    rows = connection.execute(
        _CURRENT_SEVERITY_VARIANCE_SQL.format(finding_filter=finding_filter), params
    ).fetchall()
    return {int(row["finding_id"]): dict(row) for row in rows}


def _severity_band(
    *,
    severity: str,
    details: dict[str, Any],
    verification_status: str,
    provenance: Any,
    variance: dict[str, Any] | None,
    is_blue: bool,
) -> dict[str, Any]:
    """Whether ``severity`` departs from its CVSS band and what explains it.

    A departure is explained by the variance on the current verification when
    it records this band and severity, or by an operator-authority stamp on a
    terminal verification. A blue engagement's severity follows MITRE impact
    (``agent/rules/triage.md``), not a CVSS band, so it never departs; the band
    the score maps to is still reported.
    """
    from .finding_change_policy import cvss_band

    score_value = details.get("cvss_score")
    if score_value is None:
        # A row stored before writes derived the score is judged on the score
        # its vector states.
        score_value = _vector_score(details)
    try:
        score = float(score_value) if score_value is not None else None
    except (TypeError, ValueError):
        score = None
    band = cvss_band(score) if score is not None and score >= 0 else None
    departs = bool(not is_blue and band and severity and severity != band)
    approved = bool(
        departs
        and variance
        and str(variance["normal_band"]) == band
        and str(variance["chosen_severity"]) == severity
    )
    authority = (
        operator_authority_stamp(provenance)
        if departs and verification_status in TERMINAL_VERIFICATION_STATUSES
        else None
    )
    return {
        "score": score,
        "cvss_band": band,
        "departs": departs,
        "current_variance_id": int(variance["id"]) if variance else None,
        "explained": bool(approved or authority),
        "authority": authority,
    }


def report_field_gaps(details: dict[str, Any], *, is_blue: bool) -> list[str]:
    """The structured fields the report renders that ``details`` lacks.

    Report readiness blocks a confirmed or downgraded finding on any of them.
    """
    missing: list[str] = []
    if is_blue:
        mitre = details.get("mitre_techniques")
        if not isinstance(mitre, list) or not mitre:
            missing.append("mitre_techniques")
    else:
        # A valid vector states its score; only a finding with neither lacks one.
        if details.get("cvss_score") is None and _vector_score(details) is None:
            missing.append("cvss_score")
        if not details.get("cvss_vector"):
            missing.append("cvss_vector")
        if not details.get("steps_to_reproduce"):
            missing.append("steps_to_reproduce")
        if not details.get("remediation"):
            missing.append("remediation")
    if not details.get("impact"):
        missing.append("impact")
    if not details.get("evidence"):
        missing.append("evidence")
    return missing


def _effect_if_added_after_verdict(field_name: str) -> str:
    """What filling ``field_name`` does to a confirmed or downgraded verdict.

    Read from the change policy that decides it: a CVSS score or vector that
    appears moves the band or the vector axis, every other key takes its own
    detail-key effect.
    """
    cvss_axis = {"cvss_score": "cvss.band", "cvss_vector": "cvss.vector"}.get(field_name)
    if cvss_axis:
        return finding_change_policy.CVSS_EFFECTS[cvss_axis].value
    return finding_change_policy.detail_key_effect(field_name)[1].value


def report_field_gap_state(
    details: dict[str, Any], *, is_blue: bool, slug: str, verification_status: str
) -> dict[str, Any]:
    """The finding point read's ``verification_audit.report_field_gaps``.

    The same fields the ``finding_field_quality`` blocker requires, with what
    each would do to a verdict if it arrived after one, so the gap is fixed
    while it can still land with the verdict instead of forcing a re-verify.
    """
    missing = report_field_gaps(details, is_blue=is_blue)
    effects = {name: _effect_if_added_after_verdict(name) for name in missing}
    if not missing:
        return {"missing": [], "effect_if_added_after_verdict": {}, "detail": ""}
    by_effect = {
        effect: [name for name, named_effect in effects.items() if named_effect == effect]
        for effect in ("invalidate", "claim_review", "keep")
    }
    consequences = "; ".join(
        f"{', '.join(names)} {label}"
        for effect, label in (
            ("invalidate", "invalidates it (a new verification with fresh proof receipts)"),
            ("claim_review", "needs an independent claim review (`vigil assess "
                "agent decision --kind claim_equivalence`)"),
            ("keep", "keeps it (`vigil assess finding update "
                f"{slug} --details-inline '<json>'`)"),
        )
        if (names := by_effect[effect])
    )
    fields_json = "{" + ", ".join(f'"{name}": ...' for name in missing) + "}"
    verdicted = verification_status in finding_change_policy.CLAIM_REVIEW_VERIFICATION_STATUSES
    lead = (
        f"missing structured fields: {', '.join(missing)}. "
        if verdicted
        else (
            f"finding {slug} lacks the report fields {', '.join(missing)}, which "
            "report readiness requires once it is confirmed or downgraded. "
        )
    )
    if verdicted:
        next_step = "Added to the current verdict: "
    else:
        # An unreviewed finding holds no verdict a details write could move.
        before = (
            f"now with `vigil assess finding update {slug} --details-inline "
            f"'{fields_json}'`, or "
            if verification_status == "unreviewed"
            else ""
        )
        next_step = (
            f"Record them {before}with the verdict: `vigil assess finding verify "
            f"{slug} --status confirmed|downgraded ... --details-inline "
            f"'{fields_json}'`. Added after that verdict: "
        )
    return {
        "missing": missing,
        "effect_if_added_after_verdict": effects,
        "detail": f"{lead}{next_step}{consequences}.",
    }


def finding_report_field_gaps(engagement_id: int, record: dict[str, Any]) -> dict[str, Any]:
    """:func:`report_field_gap_state` for one serialized finding."""
    engagement = _engagement_or_404(engagement_id)
    details = record.get("details")
    return report_field_gap_state(
        details if isinstance(details, dict) else {},
        is_blue=has_track(Path(engagement.engagement_root), "blue"),
        slug=str(record.get("slug") or ""),
        verification_status=str(record.get("verification_status") or ""),
    )


def finding_severity_band(connection, engagement_id: int, record: dict[str, Any]) -> dict[str, Any]:
    """The finding point read's ``verification_audit.severity_band``.

    ``record`` is a serialized finding (``id``, ``severity``, ``details``,
    ``verification_status``, ``provenance``). The same rule report readiness
    applies decides ``departs`` and ``explained``, including that a blue
    engagement's severity is not judged on its CVSS band.
    """
    finding_id = int(record["id"])
    details = record.get("details")
    engagement = _engagement_or_404(engagement_id)
    band = _severity_band(
        severity=str(record.get("severity") or "").lower(),
        details=details if isinstance(details, dict) else {},
        verification_status=str(record.get("verification_status") or ""),
        provenance=record.get("provenance"),
        variance=current_severity_variances(
            connection, engagement_id, finding_id=finding_id
        ).get(finding_id),
        is_blue=has_track(Path(engagement.engagement_root), "blue"),
    )
    return {
        key: band[key]
        for key in ("cvss_band", "departs", "current_variance_id", "explained")
    }


def _uncovered_host_detail(row: dict[str, Any]) -> str:
    """The ``uncovered_high_route_hosts`` blocker text: why the host is a real
    application, what on it does not clear it, and the commands that do."""
    from .host_verdicts import host_verdict_record_command

    host = str(row.get("host", ""))
    parts = [
        f"in-scope real-app host {host} ({row.get('real_app_reason', '')}) has no "
        "recorded outcome."
    ]
    slugs = list(row.get("unverified_finding_slugs") or [])
    total = int(row.get("unverified_finding_count") or len(slugs))
    if slugs:
        more = (
            f" and {total - len(slugs)} more (`vigil assess finding list --q {host}`)"
            if total > len(slugs)
            else ""
        )
        parts.append(
            f"Its findings {', '.join(slugs)}{more} do not clear it: a finding clears "
            "its host once its verification is confirmed, downgraded, false_positive "
            "or blocked (`vigil assess finding verify <slug> --status <status> ...`)."
        )
    for stale in row.get("host_verdicts_not_clearing") or []:
        parts.append(
            f"Host verdict {stale.get('id')} no longer clears it: "
            + "; ".join(str(problem) for problem in stale.get("problems") or [])
            + "."
        )
    parts.append(
        "If the host was tested and yielded nothing, record that with "
        f"`{host_verdict_record_command(host)}`. If it was not tested, accept the gap "
        "with `vigil assess agent decision --kind coverage_completeness_deferral "
        f"--payload-json '{{\"host\": \"{host}\", \"reason\": \"...\"}}' "
        "--surfaced-to-user`."
    )
    return " ".join(parts)


def _item(kind: str, detail: str, **fields: Any) -> dict[str, Any]:
    """Build one readiness item with the payload's canonical key order.

    Every item leads with ``kind`` and ends with ``detail`` — the SPA and the
    report export read these dicts straight out of the readiness payload, so
    that order is part of the wire shape rather than a formatting choice.
    Per-gate identity and context keys sit between the two in the order the
    caller passes them.
    """

    return {"kind": kind, **fields, "detail": detail}


def _claim_review_detail(row: dict[str, Any]) -> str:
    """The pending-claim-review blocker, with the decision that clears it.

    The payload is the shape ``validate_claim_equivalence_decision`` accepts,
    with every value this finding already determines filled in; the reviewing
    dispatch supplies its own agent_id, its verdict and its reason.
    """
    payload = {
        "finding_slug": str(row.get("slug") or ""),
        "verdict": "equivalent|changed",
        "claim_transition_id": row.get("claim_transition_id"),
        "new_claim_sha256": row.get("current_claim_sha256"),
        "verifier_dispatch_agent_id": "<separate verifier dispatch agent_id>",
        "reason": "<why the edited claim does or does not match the verified one>",
    }
    return (
        "verified claim wording changed since the verdict; a recorded verifier dispatch "
        "that neither authored the finding nor edited the claim compares the edited claim "
        "with the verified one and records `vigil assess agent decision --kind claim_equivalence --payload-json "
        f"'{json.dumps(payload, separators=(',', ':'))}'` (verdict equivalent clears "
        "this blocker; changed requires a new terminal verification). Alternatively, "
        "re-verify the finding with fresh proof receipts."
    )


def _gated(item: dict[str, Any], severity: str) -> dict[str, Any]:
    """Stamp one readiness item with the gating class that produced it.

    The payload separates ``blockers`` from ``advisories``, but the ITEM — kind
    plus detail — is what gets copied into a handoff or grepped out of a log,
    and it arrives at its reader with the split long gone. Two near-homonyms
    make that costly: ``missing_cited_markdown_artifact`` never gates while
    ``finding_evidence_missing_artifact`` always does, and both describe a cited
    artifact that is absent. Stamping here, at the one point both buckets pass
    through, means a new append cannot forget it. ``block`` refuses the final
    report; ``advisory`` never does. Mirrors the ``severity`` key
    ``transition-phase`` already stamps on its own precondition items.
    """

    return {**item, "severity": severity}


def _is_path_shaped(path: str) -> bool:
    """A token that claims to name a file, not a word, a version or a time."""

    if ".." in path or path.endswith("/"):
        return False
    return "/" in path or bool(_PATH_EXTENSION_RE.search(path))


def _cited_code_locations(value: Any) -> Iterable[tuple[str, int, int | None]]:
    """Yield each ``<path>:<line>[-<end>]`` citation in one details value.

    ``taint_path`` is declared as a string OR an array of strings, so a list is
    walked element by element rather than skipped.
    """

    if isinstance(value, (list, tuple)):
        for item in value:
            yield from _cited_code_locations(item)
        return
    if not isinstance(value, str):
        return
    for match in _DETAIL_CODE_REFERENCE_RE.finditer(value):
        line = int(match.group("line"))
        if line < 1:
            continue
        path = match.group("path")
        if not _is_path_shaped(path):
            continue
        end = match.group("end")
        yield path, line, int(end) if end is not None else None


def _outside_snapshot_paths(
    connection, engagement_id: int, repo_id: int
) -> set[str]:
    """Paths this engagement already declared outside the repository's snapshot.

    A cross-file trigger target the snapshot genuinely cannot hold (a binary, a
    dependency outside the checkout, a file in another repository) is recorded
    with no file id. Prose naming such a target is not a defective citation.
    """

    return {
        str(row["target_file_path"])
        for row in connection.execute(
            """
            SELECT DISTINCT target_file_path
            FROM code_analysis_triggers
            WHERE engagement_id = ? AND repo_id = ? AND target_file_id IS NULL
              AND target_file_path != ''
            """,
            (engagement_id, repo_id),
        ).fetchall()
    }


def _details_citation_blockers(
    connection, engagement_id: int, candidates: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Resolve each reportable finding's free-text code citations.

    Refusing the WRITE would be the wrong instrument: a remediation legitimately
    names a vendor file, a build output, or a libc call the sealed tree never
    held, and a hunter must be able to say so. So this is a report-time gate,
    and it fires only where the sealed generation can be shown to CONTRADICT the
    citation:

    * the cited path is a file in the generation and the cited line lies past
      its end — the citation names bytes that do not exist; or
    * the cited path is not in the generation while the generation holds a file
      of the same NAME under another directory — the wrong directory, not an
      external reference.

    Everything else stays silent: a path with no admitted namesake (vendor
    prose), a path already declared ``outside_snapshot``, a citation with no
    directory component (a file name alone omits the location rather than
    claiming a wrong one), and any finding with no sealed binding to resolve
    against. Symbol names are deliberately NOT refused: ``details.sink``'s own
    taught examples name ``memcpy`` and ``sqlite3_exec``, which the sealed tree
    does not define, so absence from the structural index is no defect.
    """

    blockers: list[dict[str, Any]] = []
    rosters: dict[tuple[int, int], bool] = {}
    outside_by_repo: dict[int, set[str]] = {}
    roster_cache: dict[tuple[int, int], list[str]] = {}
    basename_cache: dict[tuple[int, int], dict[str, list[str]]] = {}
    closest_cache: dict[tuple[int, int, str, bool], str | None] = {}
    namesake_cache: dict[tuple[int, int, str], list[str]] = {}
    for row in candidates:
        binding = code_snapshot_binding(row)
        if binding is None:
            continue
        repo_id = binding["repo_id"]
        generation = binding["repo_generation"]
        roster_key = (repo_id, generation)
        if roster_key not in rosters:
            rosters[roster_key] = (
                connection.execute(
                    """
                    SELECT 1 FROM code_source_generation_files
                    WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
                    LIMIT 1
                    """,
                    (engagement_id, repo_id, generation),
                ).fetchone()
                is not None
            )
        if not rosters[roster_key]:
            # An empty roster cannot answer any citation; the unattested and
            # stale-snapshot blockers own that failure.
            continue
        if repo_id not in outside_by_repo:
            outside_by_repo[repo_id] = _outside_snapshot_paths(
                connection, engagement_id, repo_id
            )
        details = _json_object(row.get("details"))
        slug = str(row.get("slug", ""))
        seen: set[tuple[str, str, int, int | None]] = set()
        for key in _CITED_CODE_DETAIL_KEYS:
            for path, line, end_line in _cited_code_locations(details.get(key)):
                if (key, path, line, end_line) in seen:
                    continue
                seen.add((key, path, line, end_line))
                if path in outside_by_repo[repo_id]:
                    continue
                lookup_caches = {
                    "roster_cache": roster_cache,
                    "basename_cache": basename_cache,
                    "closest_cache": closest_cache,
                    "namesake_cache": namesake_cache,
                }
                file_row, problem = snapshot_location_problem(
                    connection, engagement_id, repo_id, generation, path, line,
                    end_line=end_line, same_basename_only=True, **lookup_caches,
                )
                if not problem:
                    continue
                if file_row is not None:
                    closest: str | None = path
                    namesakes = [path]
                else:
                    if "/" not in path:
                        continue
                    closest = closest_snapshot_path(
                        connection, engagement_id, repo_id, generation, path,
                        same_basename_only=True, **lookup_caches,
                    )
                    if closest is None:
                        continue
                    namesakes = snapshot_namesakes(
                        connection, engagement_id, repo_id, generation, path,
                        roster_cache=roster_cache, basename_cache=basename_cache,
                        namesake_cache=namesake_cache,
                    )
                update = (
                    f"`vigil assess finding update {slug} --details-inline "
                    f"'{{\"{key}\": \"...\"}}'`"
                )
                if len(namesakes) > 1:
                    remedy = (
                        "open each admitted namesake, find the one whose cited line "
                        f"holds the cited code, and correct the citation to it with {update}"
                    )
                else:
                    remedy = (
                        f"correct the citation to the admitted location ({closest}) with "
                        f"{update} once the cited code is confirmed at the cited line there"
                    )
                blockers.append(_item(
                    "finding_details_citation_unresolved",
                    f"finding {slug} cites {path}:{line} in details.{key}, "
                        f"but {problem}. The sealed generation is what a "
                        f"verifier opens, so {remedy}, or re-review the finding "
                        "against the current source if the code moved. This gate "
                        "re-checks only that the cited path is a file in the "
                        "generation and the line lies inside it, not the code at "
                        "that line.",
                    slug=slug,
                    title=row.get("title", ""),
                    detail_key=key,
                    path=path,
                    line=line,
                    closest_admitted_path=closest,
                    admitted_namesakes=namesakes[:READINESS_NAMESAKES_SHOWN],
                    admitted_namesake_count=len(namesakes),
                    **(
                        {"admitted_namesakes_full_list": namesakes_list_read(repo_id, path)}
                        if len(namesakes) > READINESS_NAMESAKES_SHOWN else {}
                    ),
                ))
    return blockers


def _source_bound_evidence(record: dict[str, Any], snapshot_status: str) -> bool:
    """True when the finding's evidence IS the sealed source it cites.

    A source-derived code finding's ``canonical_location`` names a file and a
    line inside the generation its binding seals, and its proof receipts are
    source observations over those exact bytes — there is no separate engagement
    artifact to write, index, or repoint. The ``finding_repro_runs_missing``
    advisory already exempts this shape for the same reason, and ``finding
    record`` carries the matching warning-side exemption, so both ends read one
    predicate: ``file:`` form AND a binding that is current for the repository.
    A stale or unbound file finding does NOT qualify — it cites bytes nothing
    seals, so its citation is not evidence.
    """

    return (
        is_file_finding(str(record.get("canonical_location", "") or ""))
        and snapshot_status == "current"
    )


def _is_durable_markdown_path(path: str) -> bool:
    lower_path = path.lower()
    return lower_path.endswith((".md", ".markdown")) and (
        lower_path.startswith("notes/") or "/" not in lower_path
    )


def _contained_file(root: Path, cited_path: str) -> bool:
    """Return true only for a real file ``cited_path`` names inside ``root``."""
    candidate = (root / cited_path).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return candidate.is_file()


# Directories under the application agent root that hold no methodology a note
# could cite: engagement run trees (the default engagements directory lives
# here), generated client wrappers (dot directories) and build caches.
_AGENT_TREE_SKIPPED_DIRS = frozenset({"engagements", "node_modules", "__pycache__"})


class _MarkdownCitationRoots:
    """Where a durable note's markdown citation may resolve.

    The engagement's own router names the engagement directory as only the
    run-artifact root: prompts, rules and references resolve through the
    application root and its agent root, so a note citing
    ``agent/rules/hunting.md`` (or ``hunting.md``, the name the rule is read
    by) cites a present file. A bare file name or a path whose first directory
    exists under no root also resolves by its tail inside the agent tree, which
    is walked once per readiness call and only when such a citation occurs.
    """

    def __init__(self, engagement_root: Path) -> None:
        self.roots = [
            engagement_root.resolve(),
            Path(settings.application_dir).expanduser().resolve(),
            Path(settings.agent_source_dir).expanduser().resolve(),
        ]
        self._agent_markdown: list[str] | None = None

    def describe(self) -> str:
        engagement, application, agent = self.roots
        return (
            f"engagement directory ({engagement}), application root ({application}) "
            f"or application agent root ({agent})"
        )

    def citation_form(self, cited_path: str) -> str:
        """``bare_name``, ``partial_path`` (first directory under no root) or ``path``."""
        if "/" not in cited_path:
            return "bare_name"
        first = cited_path.split("/", 1)[0]
        if any((root / first).is_dir() for root in self.roots):
            return "path"
        return "partial_path"

    def _agent_tree_markdown(self) -> list[str]:
        if self._agent_markdown is None:
            agent_root = self.roots[2]
            found: list[str] = []
            for directory, subdirs, files in os.walk(agent_root):
                subdirs[:] = [
                    name for name in subdirs
                    if not name.startswith(".") and name not in _AGENT_TREE_SKIPPED_DIRS
                ]
                relative = Path(directory).relative_to(agent_root).as_posix()
                prefix = "" if relative == "." else f"{relative}/"
                found.extend(
                    f"{prefix}{name}" for name in files
                    if name.lower().endswith((".md", ".markdown"))
                )
            self._agent_markdown = found
        return self._agent_markdown

    def resolves(self, cited_path: str) -> bool:
        if any(_contained_file(root, cited_path) for root in self.roots):
            return True
        if self.citation_form(cited_path) == "path":
            return False
        suffix = f"/{cited_path}"
        return any(
            candidate == cited_path or candidate.endswith(suffix)
            for candidate in self._agent_tree_markdown()
        )


def _missing_cited_markdown_detail(
    cited_path: str, form: str, roots: _MarkdownCitationRoots, candidates: list[str]
) -> str:
    """The advisory text for a citation no searched root resolves."""
    if candidates:
        named = ", ".join(candidates[:5])
        if len(candidates) > 5:
            named += f", and {len(candidates) - 5} more in registered_candidates"
        candidate_text = f" Registered engagement artifacts ending in it: {named}."
    else:
        candidate_text = ""
    if form == "path":
        return (
            f"markdown artifact '{cited_path}' is cited by durable engagement state "
            f"but resolves to no file from the {roots.describe()}.{candidate_text} "
            "Restore it or correct the citations before treating the referenced "
            "backlog or evidence as empty."
        )
    what = (
        "by file name alone"
        if form == "bare_name"
        else f"by a partial path (its first directory '{cited_path.split('/', 1)[0]}' "
        "exists under no searched root)"
    )
    return (
        f"markdown artifact '{cited_path}' is cited by durable engagement state {what}, "
        f"and it resolves to no file from the {roots.describe()}, nor by name inside "
        "the application agent tree. An unqualified citation does not show the file is "
        f"missing.{candidate_text} Cite it by its path from the engagement directory."
    )



_NOTES_SCAN_CACHE_MAX_ENTRIES = 4096
_NOTES_TEXT_BATCH = 16


# The markdown paths each registered note cites, by content identity: the row
# id, digest, size, media type and last indexing time (every write of the row's
# text goes through indexing), plus the database identity, so a swapped
# database never serves another's rows. Whether a cited file exists is
# evaluated per call, so there is nothing else for the key to cover.
_notes_scan_cache: OrderedDict[tuple[Any, ...], tuple[str, ...]] = OrderedDict()
_notes_scan_lock = threading.Lock()


def clear_notes_scan_cache() -> None:
    with _notes_scan_lock:
        _notes_scan_cache.clear()


def _cached_note_citations(key: tuple[Any, ...]) -> tuple[str, ...] | None:
    with _notes_scan_lock:
        cited = _notes_scan_cache.get(key)
        if cited is not None:
            _notes_scan_cache.move_to_end(key)
        return cited


def _cache_note_citations(key: tuple[Any, ...], cited: tuple[str, ...]) -> None:
    with _notes_scan_lock:
        _notes_scan_cache[key] = cited
        _notes_scan_cache.move_to_end(key)
        while len(_notes_scan_cache) > _NOTES_SCAN_CACHE_MAX_ENTRIES:
            _notes_scan_cache.popitem(last=False)


def _indexed_note_citations(
    connection,
    engagement_id: int,
    markdown_artifacts: dict[int, dict[str, Any]],
) -> dict[int, tuple[str, ...]]:
    """The markdown paths every present, non-scratch registered note cites.

    Only notes whose content identity is not cached have their text loaded, a
    few rows per statement, so a call over unchanged notes reads no note text.
    """
    token = db.database_cache_token()
    citations: dict[int, tuple[str, ...]] = {}
    missing: dict[int, tuple[Any, ...]] = {}
    for artifact_id, artifact in markdown_artifacts.items():
        if not bool(artifact.get("present")) or bool(artifact.get("scratch")):
            continue
        key = (
            "indexed",
            token,
            artifact_id,
            artifact.get("sha256"),
            artifact.get("size_bytes"),
            artifact.get("media_type"),
            artifact.get("last_indexed_at"),
        )
        cached = _cached_note_citations(key)
        if cached is None:
            missing[artifact_id] = key
        else:
            citations[artifact_id] = cached
    wanted = sorted(missing)
    for start in range(0, len(wanted), _NOTES_TEXT_BATCH):
        batch = wanted[start:start + _NOTES_TEXT_BATCH]
        texts = {
            int(row["id"]): str(row["indexed_text"] or "")
            for row in connection.execute(
                "SELECT artifacts.id, artifacts.indexed_text FROM json_each(?) AS wanted "
                "CROSS JOIN assessment_artifacts AS artifacts ON artifacts.id = wanted.value "
                "WHERE artifacts.engagement_id = ?",
                (json.dumps(batch), engagement_id),
            ).fetchall()
        }
        for artifact_id in batch:
            computed = _note_markdown_citations(texts.get(artifact_id, ""))
            if artifact_id in texts:
                _cache_note_citations(missing[artifact_id], computed)
            citations[artifact_id] = computed
    return citations


def _normalize_report_evidence_ref(root: Path, evidence_ref: str) -> str:
    mount = f"/engagements/{root.name}/"
    if evidence_ref.startswith(mount):
        evidence_ref = evidence_ref[len(mount):]
    try:
        return _normalize_relative_path(root, evidence_ref)
    except HTTPException:
        return evidence_ref


_REPORT_ARTIFACT_COLUMNS = (
    "id",
    "relative_path",
    "present",
    "scratch",
    "sha256",
    "size_bytes",
    "media_type",
    "last_indexed_at",
    "producer_agent_id",
    "producer_command_run_id",
    "related_finding_slug",
    "related_chain_key",
    "related_surface_id",
    "related_request_variant_id",
)


def _artifact_rows_by_id(
    connection,
    engagement_id: int,
    artifact_ids: Iterable[int],
) -> dict[int, dict[str, Any]]:
    """Load the named artifacts of one engagement by id, in id order, without text.

    A note's text is loaded only by ``_indexed_note_citations``, and only for
    notes whose content it has not already read.
    """
    ids = sorted({int(artifact_id) for artifact_id in artifact_ids})
    if not ids:
        return {}
    columns = ", ".join(f"artifacts.{column}" for column in _REPORT_ARTIFACT_COLUMNS)
    # CROSS JOIN pins the requested ids as the outer loop so each artifact is a
    # rowid seek; left to itself the planner prefers walking the engagement.
    rows = connection.execute(
        f"SELECT {columns} FROM json_each(?) AS wanted "
        "CROSS JOIN assessment_artifacts AS artifacts ON artifacts.id = wanted.value "
        "WHERE artifacts.engagement_id = ? "
        "ORDER BY artifacts.id",
        (json.dumps(ids), engagement_id),
    ).fetchall()
    return {int(row["id"]): dict(row) for row in rows}


def _report_candidate_records(
    engagement_id: int,
    *,
    current_receipts: dict[int, list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM assessment_findings
            WHERE engagement_id = ?
              AND status NOT IN ('merged', 'false_positive')
            ORDER BY updated_at DESC, id DESC
            """,
            (engagement.id,),
        ).fetchall()
        receipts = proof_receipts_for_findings(
            connection, engagement.id, [int(row["id"]) for row in rows]
        )
        if current_receipts is not None:
            current_receipts.update(receipts)
        records = []
        for row in rows:
            record = _serialize_finding_record(row)
            claim_review = _claim_review_status(connection, engagement.id, row)
            record["claim_review_pending"] = claim_review["claim_review_pending"]
            record["claim_transition_id"] = claim_review["claim_transition_id"]
            record["current_claim_sha256"] = claim_review["current_claim_sha256"]
            record["reproduction_basis"] = reproduction_basis_for_receipts(
                str(record.get("canonical_location") or ""), receipts[int(row["id"])]
            )
            records.append(record)
    # A ``blocked`` verification status (blocked-for-provisioning, hunting.md)
    # is NOT a report candidate: the primitive was never reached, so it is neither
    # gradeable at impact-if-true nor report-durable — it "stays OUT of the report".
    # Excluding it here removes it from BOTH report projections
    # (``_report_finding_records`` draft AND final) and from every report_readiness
    # gate (this is the shared source), so a blocked finding never appears in the
    # report AND never blocks finalizing it. A later real proof supersedes the
    # block and explicitly re-admits the finding.
    return [
        record
        for record in records
        if record.get("verification_status") != "blocked"
    ]


def _finding_merge_integrity_blockers(engagement_id: int) -> list[dict[str, Any]]:
    with _common.get_connection() as connection:
        rows = connection.execute(
            """
            SELECT id, engagement_id, slug, status, merged_into_finding_id
            FROM assessment_findings
            WHERE engagement_id = ?
            ORDER BY id
            """,
            (engagement_id,),
        ).fetchall()
        by_id = {int(row["id"]): dict(row) for row in rows}
        referenced_ids = {
            target_id
            for row in rows
            if (target_id := strict_finding_id(row["merged_into_finding_id"]))
            is not None
            and target_id not in by_id
        }
        if referenced_ids:
            placeholders = ",".join("?" for _ in referenced_ids)
            referenced_rows = connection.execute(
                f"""
                SELECT id, engagement_id, '' AS slug, status, merged_into_finding_id
                FROM assessment_findings
                WHERE id IN ({placeholders})
                """,
                tuple(sorted(referenced_ids)),
            ).fetchall()
            by_id.update({int(row["id"]): dict(row) for row in referenced_rows})
    blockers: list[dict[str, Any]] = []

    for source in rows:
        source_id = int(source["id"])
        slug = str(source["slug"] or "")
        workflow_status = str(source["status"] or "")
        pointer = source["merged_into_finding_id"]
        if workflow_status == "merged" and pointer is None:
            blockers.append(_item("finding_merge_integrity", f"merged finding {slug} has no merge target", slug=slug))
            continue
        if workflow_status != "merged" and pointer is not None:
            blockers.append(_item(
                "finding_merge_integrity",
                f"non-merged finding {slug} carries a merge target pointer",
                slug=slug,
            ))
            continue
        if pointer is None:
            continue

        seen = {source_id}
        path = [slug]
        target_id = strict_finding_id(pointer)
        if target_id is None:
            blockers.append(_item(
                "finding_merge_integrity",
                f"merge target pointer {pointer!r} is not a valid finding id",
                slug=slug,
            ))
            continue
        depth = 0
        detail = ""
        while True:
            target = by_id.get(target_id)
            if target is None:
                detail = f"merge target id {target_id} does not exist"
                break
            if int(target["engagement_id"]) != engagement_id:
                detail = "merge target belongs to another engagement"
                break
            target_slug = str(target["slug"] or target_id)
            path.append(target_slug)
            depth += 1
            if target_id == source_id and depth == 1:
                detail = f"finding {slug} is merged into itself"
                break
            if target_id in seen:
                detail = f"merge cycle detected: {' -> '.join(path)}"
                break
            seen.add(target_id)
            next_pointer = target["merged_into_finding_id"]
            target_status = str(target["status"] or "")
            if target_status != "merged":
                if next_pointer is not None:
                    detail = (
                        f"merge path enters non-merged finding {target_slug} "
                        "that carries a merge target pointer"
                    )
                elif depth > 1:
                    detail = f"merge depth {depth} exceeds one hop: {' -> '.join(path)}"
                break
            if next_pointer is None:
                detail = f"merge path ends at merged finding {target_slug} with no merge target"
                break
            target_id = strict_finding_id(next_pointer)
            if target_id is None:
                detail = (
                    f"merged finding {target_slug} has merge target pointer "
                    f"{next_pointer!r}, which is not a valid finding id"
                )
                break

        if detail:
            blockers.append(_item("finding_merge_integrity", detail, slug=slug))
    # A merge pointer is written only by `finding merge`, so no verb rewrites a
    # broken one; the item names where to read the chain it found.
    for item in blockers:
        item["detail"] = (
            f"{item['detail']}. Read the merge history with `vigil assess finding "
            f"history {item['slug']}`; no verb rewrites a merge pointer, so hand the "
            "repair to the operator."
        )
    return blockers

_REPORT_QC_NO_PASS = "has no passing independent report-writer QC verdict"


def report_qc_state(engagement_id: int) -> dict[str, Any]:
    """Whether a registered report.md has a current independent QC review (ADR 0045).

    The newest current ``report_qc_verdict`` must pass, name the registered
    report.md artifact and its sha256, and the bytes on disk must still be the
    registered ones, so an edit after the review needs a fresh one. ``status``
    uses submission QC's vocabulary: ``missing`` (no verdict), ``blocked`` (the
    newest verdict does not pass), ``stale`` (the file is gone, or the reviewed
    bytes are no longer the registered or on-disk ones) and ``current``.
    ``required`` is whether report.md is registered; the `complete` gate of a
    web or code track applies it. ``issue`` says what the gate would refuse.
    """
    from .dispatches import CURRENT_DECISION_SQL, _report_disk_check

    engagement = _engagement_or_404(engagement_id)
    state: dict[str, Any] = {
        "required": False, "status": "missing", "verdict": None,
        "artifact_id": None, "sha256": None, "reviewed_sha256": None,
        "decision_id": None, "reviewer_dispatch_agent_id": None,
        "writer_dispatch_agent_id": None, "decided_at": None, "issue": "",
    }
    with _common.get_connection() as connection:
        report = connection.execute(
            "SELECT id, sha256, size_bytes, present FROM assessment_artifacts "
            "WHERE engagement_id = ? AND relative_path = 'report.md' ORDER BY id DESC LIMIT 1",
            (engagement.id,),
        ).fetchone()
        if report is None:
            return state
        decision = connection.execute(
            "SELECT id, payload_json, created_at FROM assessment_dispatch_decisions "
            f"WHERE engagement_id = ? AND kind = 'report_qc_verdict' AND {CURRENT_DECISION_SQL} "
            "ORDER BY created_at DESC, id DESC LIMIT 1",
            (engagement.id,),
        ).fetchone()
    payload = _json_object(decision["payload_json"]) if decision is not None else {}
    state.update(
        required=True,
        artifact_id=int(report["id"]),
        sha256=str(report["sha256"] or ""),
    )
    if decision is not None:
        state.update(
            verdict=payload.get("verdict"),
            reviewed_sha256=payload.get("sha256"),
            decision_id=int(decision["id"]),
            reviewer_dispatch_agent_id=payload.get("reviewer_dispatch_agent_id"),
            writer_dispatch_agent_id=payload.get("writer_dispatch_agent_id"),
            decided_at=decision["created_at"],
        )
    root = Path(engagement.engagement_root).expanduser().resolve()
    if not report["present"] or not (root / "report.md").is_file():
        state.update(status="stale", issue="is missing from the engagement directory")
    elif decision is None:
        state.update(status="missing", issue=_REPORT_QC_NO_PASS)
    elif payload.get("verdict") != "pass":
        state.update(status="blocked", issue=_REPORT_QC_NO_PASS)
    elif payload.get("artifact_id") != int(report["id"]) or str(
        payload.get("sha256") or ""
    ) != state["sha256"]:
        state.update(status="stale", issue="was registered with different bytes after its QC review")
    elif _report_disk_check(root, int(report["size_bytes"]), state["sha256"]) is not None:
        state.update(status="stale", issue="changed on disk after its QC review")
    else:
        state["status"] = "current"
    return state


_SURFACE_BLOCKER_BUCKETS: tuple[str, ...] = (
    "unresolved_surfaces",
    "partially_covered_surfaces",
    "high_risk_deferred_surfaces",
)


def _surface_ids(rows: list[dict[str, Any]]) -> list[int]:
    return [int(row["id"]) for row in rows if row.get("id") is not None]


def coverage_gate_items(
    coverage: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The report gate's surface-coverage blocker and advisory items.

    One definition, read by ``report_readiness`` and by the ``phase-readiness``
    assembly, so the earlier phases preview exactly what blocks at ``report``.
    """
    blockers: list[dict[str, Any]] = []
    advisories: list[dict[str, Any]] = []
    if not coverage.get("ready", True):
        bucket_rows = {key: list(coverage.get(key) or []) for key in _SURFACE_BLOCKER_BUCKETS}
        bucket_counts = {key: len(rows) for key, rows in bucket_rows.items()}
        blockers.append(_item(
            "coverage",
            f"{coverage['blocker_count']} surface coverage blocker(s) remain: "
                f"{bucket_counts['unresolved_surfaces']} discovered and "
                f"{bucket_counts['partially_covered_surfaces']} partially-covered "
                "surface(s) linked to a reportable finding (a finding recorded with "
                "the surface id, a `finding link --target-kind surface`, the "
                "finding's request variant linked to the surface, or a probe run "
                "recorded for the finding against such a variant), "
                f"{bucket_counts['high_risk_deferred_surfaces']} high-risk deferred "
                "surface(s). List them with `vigil assess fetch coverage-readiness` "
                "and resolve each with `vigil assess resolve surface <id> --status "
                "covered|not_applicable --rationale \"...\"`; a high-risk deferred "
                "surface type can instead be exempted with `vigil assess agent decision "
                "--kind surface_deferral_exemption --payload-json "
                "'{\"surface_types\": [\"<type>\"]}'`.",
            blocker_count=coverage["blocker_count"],
            surface_ids=[
                surface_id
                for key in _SURFACE_BLOCKER_BUCKETS
                for surface_id in _surface_ids(bucket_rows[key])
            ],
            **bucket_counts,
        ))
    host_rows = list(coverage.get("finding_host_surfaces") or [])
    if host_rows:
        advisories.append(_item(
            "surfaces_on_finding_hosts",
            f"{len(host_rows)} open surface(s) share a host with a reportable finding "
                "but no structured link ties them to one, so they do not block. List "
                "them under `finding_host_surfaces` in `vigil assess fetch "
                "coverage-readiness`; resolve each with `vigil assess resolve surface "
                "<id> --status covered|not_applicable --rationale \"...\"`, or link the "
                "surface a finding was found on with `vigil assess finding link <slug> "
                "--target-kind surface --target-id <id>`.",
            surface_count=len(host_rows),
            surface_ids=_surface_ids(host_rows),
        ))
    return blockers, advisories


def _prose_predates_claim_change_item(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Reportable findings whose prose was written before their claim last moved.

    Compared on the stored claim and prose row versions (severity, location and
    merge axes only), never on the prose's wording. Advisory: the prose may still
    be right, and only its author can say.
    """
    stale = []
    for row in candidates:
        moved = finding_change_policy.prose_predates_claim_change(row)
        if moved is not None:
            stale.append({"slug": str(row.get("slug", "")), "changed_axes": moved["changed_axes"]})
    if not stale:
        return None
    named = "; ".join(f"{item['slug']} ({', '.join(item['changed_axes'])})" for item in stale)
    return _item(
        "prose_predates_claim_change",
        f"{len(stale)} reportable finding(s) carry summary or claim prose written before "
            f"their severity, location or merge last changed: {named}. Not blocking; reread "
            "each with `vigil assess finding get <slug>` and rewrite what no longer holds "
            "(`vigil assess finding update <slug> --summary ...` or `--details-inline`), "
            "which marks the prose current.",
        slugs=[item["slug"] for item in stale],
        findings=stale,
    )


def report_readiness(engagement_id: int) -> dict[str, Any]:
    """The final-report gate: blockers, advisories and their counts."""
    engagement = _engagement_or_404(engagement_id)
    root = Path(engagement.engagement_root)
    is_blue = has_track(root, "blue")
    is_web = has_track(root, "web")
    engagement_root = Path(engagement.engagement_root).expanduser().resolve()
    coverage = coverage_readiness(engagement_id)
    blockers: list[dict[str, Any]] = []
    advisories: list[dict[str, Any]] = []
    blockers.extend(_finding_merge_integrity_blockers(engagement_id))
    coverage_blockers, coverage_advisories = coverage_gate_items(coverage)
    blockers.extend(coverage_blockers)
    advisories.extend(coverage_advisories)

    reportable_statuses = {"active", "blocked", "exploited", "contained", "eradicated", "recovered", "reported"}
    current_receipts: dict[int, list[dict[str, Any]]] = {}
    candidate_records = _report_candidate_records(
        engagement_id, current_receipts=current_receipts
    )
    # Runtime proof is durable debt regardless of whether the finding has been
    # promoted into a reportable workflow state.  The candidate projection
    # deliberately excludes drafts, so gate it before that projection rather
    # than allowing a draft URL finding to leave final readiness green.
    for row in candidate_records:
        if row.get("verification_status") == "pending_runtime_proof":
            slug = str(row.get("slug", ""))
            blockers.append(_item(
                "finding_verification_status",
                "verification_status=pending_runtime_proof: the finding waits on the "
                    f"runtime test its details.next_test names (`vigil assess finding get "
                    f"{slug}`); run it and record the verdict with `vigil assess finding "
                    f"verify {slug} --status confirmed|downgraded|false_positive ...`.",
                slug=slug,
                verification_status="pending_runtime_proof",
                title=row.get("title", ""),
            ))
    candidates = [
        row
        for row in candidate_records
        if row.get("workflow_status") in reportable_statuses
    ]
    prose_item = _prose_predates_claim_change_item(candidates)
    if prose_item is not None:
        advisories.append(prose_item)

    # Classified once per candidate and read by three gates: the stale/unbound
    # blockers below, the draft disposition item, and the source-bound evidence
    # exemption, which is only paid for by a CURRENT binding.
    snapshot_statuses: dict[str, str] = {}
    with _common.get_connection() as connection:
        repo_states = load_code_repo_snapshot_states(connection, engagement.id)
        # Why each reportable stale finding is stale, read once for all of them.
        stale_reads = StaleReasonReads.load(
            connection,
            engagement.id,
            [row for row in candidate_records if row.get("workflow_status") in reportable_statuses],
            repo_states,
        )
        for row in candidate_records:
            snapshot_status = finding_code_snapshot_status(
                connection,
                engagement.id,
                row,
                repo_states=repo_states,
            )
            snapshot_statuses[str(row.get("slug", ""))] = snapshot_status
            if row.get("workflow_status") not in reportable_statuses:
                continue
            # Legacy rows predate attestation and remain readable. A new
            # attestation that names no audited source is a final-report defect.
            attestation_status = code_snapshot_attestation_status(row)
            if attestation_status in {"copied", "unattested"}:
                blockers.append(_item(
                    "finding_code_snapshot_unattested",
                    "reportable code finding's provenance.code_snapshot is "
                        f"{attestation_status}: no audited dispatch or command run "
                        "stands behind it"
                        + (
                            ", and its attestation names a different finding"
                            if attestation_status == "copied"
                            else ""
                        )
                        + ". Re-verify it from the dispatch that reviewed the "
                        "source so the binding attests something: `vigil assess "
                        f"finding verify {row.get('slug', '')} --agent-id <reviewing "
                        "dispatch> --status <verdict> ...`.",
                    slug=row.get("slug", ""),
                    title=row.get("title", ""),
                    attestation_status=attestation_status,
                ))
            if snapshot_status not in {"stale", "unbound"}:
                continue
            stale_reason = (
                finding_code_snapshot_metadata(
                    connection, engagement.id, row, repo_states=repo_states,
                    reads=stale_reads,
                )["stale_reason"]
                if snapshot_status == "stale" else None
            )
            slug = str(row.get("slug", ""))
            blockers.append(_item(
                "finding_code_snapshot",
                "reportable finding is not bound to the current verified "
                    f"repository snapshot: {snapshot_status}"
                    + (f" ({stale_reason})" if stale_reason else "")
                    + "; "
                    + (
                        "its cited source is byte-identical, so an independent "
                        "verifier may rebind it without a new verdict: `vigil assess "
                        f"finding rebind {slug} --agent-id <verifier> "
                        "--proof-receipt-id <source observation>` (`vigil assess "
                        "contract finding rebind`); otherwise "
                        if stale_reason == "cited_source_unchanged" else ""
                    )
                    + f"re-review it and run `vigil assess finding verify {slug} ...` "
                    "with current provenance.code_snapshot, "
                    "with fresh proof receipts for a terminal status "
                    "(confirmed, downgraded, false_positive)",
                slug=slug,
                title=row.get("title", ""),
                snapshot_status=snapshot_status,
                stale_reason=stale_reason,
            ))
        blockers.extend(
            _details_citation_blockers(connection, engagement.id, candidates)
        )

    # Import lazily: code_analysis imports the finding snapshot helpers from this
    # package, so a module-level import would create a package initialization
    # cycle. The code-analysis service remains the owner of receipt currency and
    # candidate-file selection; report readiness only renders its obligations.
    from .. import code_analysis as code_analysis_service

    for obligation in code_analysis_service.unresolved_suspicious_analysis_obligations(
        engagement.id
    ):
        suspicious_count = int(obligation["suspicious_count"])
        blockers.append(_item(
            "unresolved_suspicious_analysis",
            f"repository has {suspicious_count} code file(s) whose latest "
                "review holds a suspicious receipt awaiting a verdict; list them "
                "with `vigil assess fetch 'code/analysis-results/page?scope=awaiting_verdict'` "
                "and settle each with a targeted `vigil assess code-dispatch reanalyze` "
                "that records the finding or a clean receipt citing the guard",
            repo_id=int(obligation["repo_id"]),
            suspicious_count=suspicious_count,
        ))

    for obligation in code_analysis_service.report_durable_finding_variant_receipt_obligations(
        engagement.id
    ):
        finding_slugs = list(obligation["finding_slugs"])
        variant_parent_finding_slugs = list(
            obligation["variant_parent_finding_slugs"]
        )
        missing_file_ids = list(obligation["missing_file_ids"])
        missing_file_paths = list(obligation["missing_file_paths"])
        path_sample = ", ".join(missing_file_paths[:5])
        if len(missing_file_paths) > 5:
            path_sample += f", and {len(missing_file_paths) - 5} more"
        blockers.append(_item(
            "finding_variant_receipts_incomplete",
            # ``slugs`` names the report-durable findings that create the
            # debt; the freezable dispatch scope is the wider Phase 2 set.
            f"{len(finding_slugs)} report-durable current code finding(s) "
                "have no complete current "
                f"variant-scan receipt for {len(missing_file_ids)} "
                f"admitted current repository file(s): {path_sample}. "
                + code_analysis_service.variant_dispatch_scope_instruction(
                    int(obligation["repo_id"]), variant_parent_finding_slugs
                ),
            repo_id=int(obligation["repo_id"]),
            slugs=finding_slugs,
            variant_parent_finding_slugs=variant_parent_finding_slugs,
            missing_file_count=len(missing_file_ids),
            missing_file_ids=missing_file_ids,
            missing_file_paths=missing_file_paths,
        ))

    from .. import code_fuzz_completion

    for fuzz_state in code_fuzz_completion.fuzz_states(engagement.id):
        if not fuzz_state["applicability_ready"]:
            blockers.append(_item(
                "fuzz_decision_missing",
                "repository has no evidence-backed current-source fuzz "
                    "applicability decision; record required targets or a "
                    "not-required rationale with `vigil assess code-record "
                    "fuzz-decision` (`vigil assess contract code-record fuzz-decision`)",
                repo_id=int(fuzz_state["repo_id"]),
            ))
            continue
        if fuzz_state["completion_ready"]:
            continue
        blockers.append(_item(
            "fuzz_campaign_incomplete",
            "required current-source fuzzing lacks covering terminal "
                "campaign receipts for "
                f"{len(fuzz_state['pending_target_ids'])} target(s) and "
                f"{len(fuzz_state['pending_finding_slugs'])} confirmed "
                "memory-safety finding(s); record each terminal campaign with "
                "`vigil assess code-record fuzz-campaign` (`vigil assess contract "
                "code-record fuzz-campaign`)",
            repo_id=int(fuzz_state["repo_id"]),
            pending_target_ids=list(fuzz_state["pending_target_ids"]),
            pending_finding_slugs=list(fuzz_state["pending_finding_slugs"]),
        ))

    for row in candidate_records:
        if row.get("workflow_status") != "draft":
            continue
        slug = str(row.get("slug", ""))
        snapshot_status = snapshot_statuses.get(slug, "not_applicable")
        file_finding = is_file_finding(str(row.get("canonical_location", "") or ""))
        destination = blockers if file_finding else advisories
        destination.append(
            {
                "kind": "draft_finding_needs_disposition",
                "slug": slug,
                "title": row.get("title", ""),
                "snapshot_status": snapshot_status,
                "detail": (
                    f"finding {slug} is parked in workflow_status='draft' and will NOT appear in "
                    f"the report or export. Disposition it: promote to active with "
                    f"`vigil assess finding update {slug} --status active` so it reports, "
                    f"or verify it false positive with `vigil assess finding verify {slug} "
                    f"--status false_positive --reason \"...\" --proof-receipt-id <id> "
                    f"--counter-check-file <path>` after completing the structured "
                    f"independent counter-check."
                    + (
                        "" if file_finding else
                        " A lead whose behaviour is real but not worth reporting is a "
                        "deliberate draft: leave it parked."
                    )
                    + (
                        " The code finding is not bound to the current verified source; "
                        "re-review and rebind it before promotion."
                        if snapshot_status in {"stale", "unbound"}
                        else ""
                    )
                ),
            }
        )
    candidate_slugs = {str(row.get("slug", "")) for row in candidates if row.get("slug")}
    with _common.get_connection() as connection:
        root_link_rows = connection.execute(
            """
            SELECT links.*, findings.slug AS finding_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE links.engagement_id = ?
              AND links.link_kind = ?
              AND links.target_kind = 'finding'
              AND links.retired_at IS NULL
            """,
            (engagement_id, ROOT_CAUSE_LINK_KIND),
        ).fetchall()
        current_severity_variance_by_finding = current_severity_variances(
            connection, engagement_id
        )
    root_link_by_slug = {
        str(row["finding_slug"]): str(row["target_ref"])
        for row in root_link_rows
        if str(row["finding_slug"]) in candidate_slugs
    }

    for row in candidates:
        if row.get("verification_status") == "pending_runtime_proof":
            continue
        if row.get("verification_status") not in {"confirmed", "downgraded"}:
            slug = str(row.get("slug", ""))
            blockers.append(_item(
                "finding_verification_status",
                f"verification_status={row.get('verification_status', 'unknown')}: a "
                    "reportable finding needs a confirmed or downgraded verdict. Record "
                    f"it with `vigil assess finding verify {slug} --status "
                    "confirmed|downgraded ...` (`vigil assess contract finding verify`), "
                    f"or take it out of the report with `vigil assess finding update {slug} "
                    "--status draft`.",
                slug=slug,
                verification_status=str(row.get("verification_status") or "unknown"),
                title=row.get("title", ""),
            ))
        elif row.get("claim_review_pending"):
            blockers.append(_item(
                "finding_claim_review_pending",
                _claim_review_detail(row),
                slug=row.get("slug", ""),
                title=row.get("title", ""),
                claim_transition_id=row.get("claim_transition_id"),
                current_claim_sha256=row.get("current_claim_sha256"),
            ))

    # A terminal verdict reached on the operator's OWN out-of-snapshot evidence
    # cites no proof receipt, so every receipt-shaped check below passes it in
    # silence and the verdict reads exactly like a dispatch-verified one. ADR
    # 0043 lets the operator weaken this gate over their own engagement; what it
    # does not permit is doing so invisibly, so readiness names the finding and
    # the intel row the waiver rests on. ADVISORY, never a blocker: the waiver
    # is legitimate, and gating it would take back the authority ADR 0043
    # grants. Read across every non-merged finding, not just the reportable
    # candidates, because an operator-authority ``false_positive`` leaves the
    # report entirely and is the most consequential waiver of the three.
    with _common.get_connection() as connection:
        authority_rows = connection.execute(
            """
            SELECT slug, title, verification_status, provenance_json
            FROM assessment_findings
            WHERE engagement_id = ?
              AND verification_status IN ({placeholders})
              AND merged_into_finding_id IS NULL
            ORDER BY id ASC
            """.format(
                placeholders=", ".join("?" for _ in TERMINAL_VERIFICATION_STATUSES)
            ),
            (engagement_id, *sorted(TERMINAL_VERIFICATION_STATUSES)),
        ).fetchall()
    for row in authority_rows:
        stamp = operator_authority_stamp(row["provenance_json"])
        if stamp is None:
            continue
        slug = str(row["slug"] or "")
        verification_status = str(row["verification_status"] or "")
        intel_id = stamp.get("intel_id")
        raw_type = stamp.get("intel_type")
        intel_type = raw_type if isinstance(raw_type, str) and raw_type else None
        # `intel get` takes the type as a required positional, and the ten intel
        # tables allocate ids independently, so the type is half the citation.
        # The verification resolves it and the stamp carries it; a stamp that
        # names no table gets the type-independent listing rather than a guess,
        # because a command naming the wrong table opens an unrelated row and
        # presents it as the evidence behind a terminal verdict — the exact
        # misreading this item exists to prevent.
        citation = f"intel {intel_type} {intel_id}" if intel_type else f"intel {intel_id}"
        read_clause = (
            f"`vigil assess intel get {intel_type} {intel_id}`"
            if intel_type
            else (
                "`vigil assess intel list` — this stamp records no intel type, and "
                f"the intel tables number independently, so find id {intel_id} "
                "among the types it counts"
            )
        )
        advisories.append(_item(
            "finding_operator_authority_verdict",
            f"finding {slug} is verification_status='{verification_status}' on "
                f"the operator's own out-of-snapshot evidence ({citation}), "
                "not on a dispatch-verified proof receipt. Advisory, not a report "
                f"blocker: {stamp.get('reason') or 'no reason recorded'}. Read the "
                f"evidence with {read_clause}, and "
                "describe the verdict as operator-attested wherever the report "
                "states how it was reached.",
            slug=slug,
            title=str(row["title"] or ""),
            verification_status=verification_status,
            intel_id=intel_id,
            intel_type=intel_type,
            authority_kind=stamp.get("kind"),
        ))

    with _common.get_connection() as connection:
        for row in candidates:
            if row.get("verification_status") not in {"confirmed", "downgraded"}:
                continue
            for issue in proof_evidence_health_issues_for_finding(
                connection, engagement.id, int(row["id"]),
                current_receipts=current_receipts[int(row["id"])],
            ):
                evidence_health = str(issue["evidence_health"])
                dependent_raw_id = issue.get("dependent_raw_receipt_id")
                blockers.append(_item(
                    f"finding_proof_evidence_{evidence_health}",
                    f"finding depends on proof receipt "
                        f"{issue['proof_receipt_id']} whose "
                        + (
                            f"raw receipt {dependent_raw_id} evidence"
                            if dependent_raw_id is not None
                            else "evidence"
                        )
                        + f" is {evidence_health}; inspect it with `vigil assess "
                        f"proof-receipt get {issue['proof_receipt_id']}`, capture fresh "
                        "evidence and record a new verification decision with `vigil "
                        f"assess finding verify {row.get('slug', '')} --proof-receipt-id "
                        "<new receipt> ...` without rewriting the historical receipt",
                    slug=row.get("slug", ""),
                    title=row.get("title", ""),
                    **issue,
                ))

    for row in candidates:
        verification_status = str(row.get("verification_status") or "")
        slug = row.get("slug", "")
        title = row.get("title", "")
        details = _json_object(row.get("details"))
        gaps = report_field_gap_state(
            details, is_blue=is_blue, slug=str(slug),
            verification_status=verification_status,
        )
        if verification_status not in {"confirmed", "downgraded"}:
            # The same gap, named while it can still land with the verdict:
            # once the finding is confirmed, a CVSS vector added to it
            # invalidates the verdict it was missing from.
            if gaps["missing"]:
                advisories.append(_item(
                    "finding_report_fields_pending",
                    gaps["detail"],
                    slug=slug,
                    title=title,
                    missing_fields=gaps["missing"],
                    effect_if_added_after_verdict=gaps["effect_if_added_after_verdict"],
                ))
            continue
        if gaps["missing"]:
            blockers.append(_item(
                "finding_field_quality",
                gaps["detail"],
                slug=slug,
                title=title,
                missing_fields=gaps["missing"],
                effect_if_added_after_verdict=gaps["effect_if_added_after_verdict"],
            ))
        # Reproduction steps with no audit row behind them. ADVISORY, not a
        # blocker: the empty-``steps_to_reproduce`` blocker above already stops a
        # finding that carries no reproduction at all, while this one says the
        # steps cannot be told apart from a reconstruction — real, but not worth
        # gating every finding recorded before ``repro_runs`` existed. It fires
        # only where there is something to back up, and never for a finding whose
        # current verdict rests only on source_observation receipts (a
        # source-derived file finding, or a statically verified one at a URL):
        # no command run stands behind such a verdict, so none can be cited.
        row_receipt_kinds = [
            str(receipt.get("evidence_kind") or "")
            for receipt in current_receipts.get(int(row["id"])) or []
        ]
        source_only = bool(row_receipt_kinds) and all(
            kind == "source_observation" for kind in row_receipt_kinds
        )
        if (
            not is_blue
            and details.get("steps_to_reproduce")
            and not details.get("repro_runs")
            and not source_only
        ):
            advisories.append(_item(
                "finding_repro_runs_missing",
                "advisory, not a report blocker: "
                    f"finding {slug} has authored steps_to_reproduce but no "
                    "details.repro_runs, so no command run stands behind the steps and "
                    "nobody can diff them against what was actually executed. Find the "
                    'runs with `vigil assess command-run list --q "<url/param/payload>"` '
                    f"and record their ids in step order: `vigil assess finding update {slug} "
                    "--details-inline '{\"repro_runs\": [<run_id>, ...]}'`.",
                slug=slug,
                title=title,
            ))
        cvss_score = details.get("cvss_score")
        cvss_vector = details.get("cvss_vector")
        severity = str(row.get("severity", "")).lower()
        if not is_blue and cvss_vector:
            try:
                computed_score = base_score(str(cvss_vector))
            except CvssVectorError as exc:
                blockers.append(_item(
                    "cvss_vector_invalid",
                    f"cvss_vector is invalid: {exc}. A corrected vector invalidates "
                        "the verdict, so record it with the new one: `vigil assess "
                        f"finding verify {slug} --status <verdict> ... --details-inline "
                        "'{\"cvss_vector\": \"CVSS:3.1/...\"}'`.",
                    slug=slug,
                    title=title,
                ))
            else:
                try:
                    stored_score = float(cvss_score)
                except (TypeError, ValueError):
                    stored_score = None
                if (
                    stored_score is not None
                    and abs(stored_score - computed_score) >= 0.05
                ):
                    blockers.append(_item(
                        "cvss_vector_score_mismatch",
                        f"cvss_score={stored_score} but cvss_vector "
                            f"computes to {computed_score}; correct whichever is "
                            f"wrong with `vigil assess finding update {slug} "
                            f"--details-inline '{{\"cvss_score\": {computed_score}}}'` "
                            "(its response names the verdict effect).",
                        slug=slug,
                        title=title,
                    ))
        band = _severity_band(
            severity=severity,
            details=details,
            verification_status=str(row.get("verification_status") or ""),
            provenance=row.get("provenance"),
            variance=current_severity_variance_by_finding.get(int(row["id"])),
            is_blue=is_blue,
        )
        if band["departs"]:
            variance = current_severity_variance_by_finding.get(int(row["id"]))
            detail = (
                f"severity={severity} but cvss_score={band['score']} expects {band['cvss_band']}"
            )
            # The band and CVSS score are independent scales, but old prose
            # cannot stand in for an approval. Only the attributed variance
            # attached to the current verification transition settles this
            # disagreement; arithmetic errors above remain blockers.
            if band["explained"]:
                authority = band["authority"]
                attribution = (
                    f"operator authority: {authority.get('reason') or 'no reason recorded'}"
                    if authority
                    else f"structured variance approved by {variance['actor']}: {variance['reason']}"
                )
                advisories.append(_item(
                    "severity_cvss_band_divergence",
                    f"{detail}; {attribution}",
                    slug=slug,
                    title=title,
                ))
            else:
                # ADVISORY (ADR 0046): the band and the score are independent
                # scales and the choice between them is a human judgment the
                # backend cannot make. Submission QC and the operator still
                # see the unattributed divergence here.
                advisories.append(_item(
                    "severity_cvss_mismatch",
                    f"{detail}, with no attributed variance on the current "
                        "verification. Advisory, not a report blocker: correct "
                        "whichever is wrong, or record why the severity departs "
                        "from its band on the current verification with "
                        "`vigil assess agent decision --kind severity_variance "
                        f"--payload-json '{{\"finding_slug\":\"{slug}\","
                        "\"reason\":\"<why>\"}'`, or on a fresh verification with "
                        f"`vigil assess finding verify {slug} ... "
                        "--severity-variance-file <path>`.",
                    slug=slug,
                    title=title,
                ))

    for slug, root_slug in sorted(root_link_by_slug.items()):
        if root_slug not in candidate_slugs:
            blockers.append(_item(
                "root_cause_root_not_reportable",
                f"root_cause_slug={root_slug} is not reportable: read it with "
                    f"`vigil assess finding get {root_slug}` and verify or promote it, "
                    f"or drop the link with `vigil assess finding link {slug} "
                    "--clear-root-cause`.",
                slug=slug,
            ))

    duplicate_groups: dict[tuple[str, str], list[str]] = {}
    root_cause_groups: dict[str, list[str]] = {}
    for row in candidates:
        slug = str(row.get("slug", ""))
        root_cause_key = str(row.get("root_cause_key", "") or "").strip()
        if root_cause_key:
            root_cause_groups.setdefault(root_cause_key, []).append(slug)
        location = str(row.get("canonical_location", "") or "").strip()
        defect_family = str(row.get("defect_family", "") or "").strip()
        if location and defect_family:
            duplicate_groups.setdefault((location, defect_family), []).append(slug)

    for root_cause_key, slugs in root_cause_groups.items():
        if len(slugs) > 1:
            grouped_roots = {
                root_link_by_slug.get(slug, slug)
                for slug in slugs
            }
            if len(grouped_roots) == 1:
                continue
            blockers.append(_item(
                "duplicate_root_cause",
                f"root_cause_key={root_cause_key} is shared by {len(slugs)} reportable "
                    "findings with no common root-cause link: merge a duplicate with "
                    "`vigil assess finding merge <source> <target> \"<reason>\"`, group "
                    "siblings with `vigil assess finding link <slug> --root-cause <root>`, "
                    "or give a distinct cause its own key with `vigil assess finding "
                    "update <slug> --root-cause-key <key>`.",
                slugs=sorted(slugs),
            ))
    for (location, defect_family), slugs in duplicate_groups.items():
        if len(slugs) > 1:
            blockers.append(_item(
                "duplicate_location_family",
                f"{defect_family} @ {location} is claimed by {len(slugs)} reportable "
                    "findings: merge a duplicate with `vigil assess finding merge "
                    "<source> <target> \"<reason>\"`, or, for a distinct defect, correct "
                    "its location or family with `vigil assess finding update <slug> "
                    "--canonical-location <location>` or `--defect-family <family>`.",
                slugs=sorted(slugs),
            ))

    with _common.get_connection() as connection:
        # Artifact rows carry each file's full extracted text, so reading every
        # row of a long engagement materializes gigabytes. Enumerate paths from
        # the covering (engagement_id, relative_path) index and load rows only
        # for what this gate inspects: durable markdown notes (with their text)
        # and the evidence the reportable candidates cite (without it).
        artifact_ids_by_path = {
            str(row["relative_path"]): int(row["id"])
            for row in connection.execute(
                "SELECT id, relative_path FROM assessment_artifacts WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
        }
        evidence_artifact_ids = {
            int(row["evidence_artifact_id"])
            for row in candidates
            if row.get("evidence_artifact_id") is not None
        }
        for row in candidates:
            evidence_ref = str(row.get("evidence_ref", "") or "").strip()
            if not evidence_ref:
                continue
            try:
                indexed_path = _normalize_report_evidence_ref(engagement_root, evidence_ref)
            except (OSError, RuntimeError, ValueError):
                # Prefetch only: the candidate loop below normalizes again and
                # fails exactly where it always has.
                continue
            if indexed_path in artifact_ids_by_path:
                evidence_artifact_ids.add(artifact_ids_by_path[indexed_path])
        markdown_artifacts = _artifact_rows_by_id(
            connection,
            engagement_id,
            [
                artifact_id
                for path, artifact_id in artifact_ids_by_path.items()
                if _is_durable_markdown_path(path)
            ],
        )
        artifact_rows_by_id = {
            **_artifact_rows_by_id(connection, engagement_id, evidence_artifact_ids),
            **markdown_artifacts,
        }
        note_citations = _indexed_note_citations(
            connection, engagement_id, markdown_artifacts
        )
        missing_citations: dict[str, set[str]] = {}
        citation_roots = _MarkdownCitationRoots(engagement_root)
        for artifact in markdown_artifacts.values():
            artifact_path = str(artifact["relative_path"])
            if not bool(artifact.get("present")):
                continue
            if bool(artifact.get("scratch")):
                # Operator explicitly marked this as scratch — outside the
                # report-readiness contract by design.
                continue
            linked = any(
                artifact.get(field)
                for field in (
                    "related_finding_slug",
                    "related_chain_key",
                    "related_surface_id",
                    "related_request_variant_id",
                    "producer_agent_id",
                    "producer_command_run_id",
                )
            )
            if not linked:
                advisories.append(_item(
                    "unlinked_markdown_note",
                    f"markdown note '{artifact_path}' is indexed but not linked to a finding, chain, "
                        "surface, request_variant, command_run, or producing agent. Fix with one of: "
                        f"`vigil assess artifact register {artifact_path} --finding <slug>` to link, or "
                        f"`vigil assess artifact mark-scratch {artifact_path}` to dismiss as scratch.",
                    artifact_id=artifact.get("id"),
                    path=artifact_path,
                ))
            for cited_path in note_citations[int(artifact["id"])]:
                if cited_path in missing_citations:
                    missing_citations[cited_path].add(artifact_path)
                    continue
                if cited_path == artifact_path or citation_roots.resolves(cited_path):
                    continue
                missing_citations[cited_path] = {artifact_path}
        for cited_path, citing_paths in sorted(missing_citations.items()):
            citation_form = citation_roots.citation_form(cited_path)
            registered_candidates = sorted(
                path for path in artifact_ids_by_path
                if citation_form != "path" and path.endswith(f"/{cited_path}")
            )
            advisories.append(_item(
                "missing_cited_markdown_artifact",
                _missing_cited_markdown_detail(
                    cited_path, citation_form, citation_roots, registered_candidates
                ),
                path=cited_path,
                cited_by=sorted(citing_paths),
                citation_form=citation_form,
                searched_roots=[str(root) for root in citation_roots.roots],
                registered_candidates=registered_candidates,
            ))
        for row in candidates:
            slug = str(row.get("slug", ""))
            evidence_ref = str(row.get("evidence_ref", "") or "").strip()
            evidence_artifact_id = row.get("evidence_artifact_id")
            linked_evidence_artifact = None
            # A source-derived code finding's evidence IS the sealed source its
            # location cites, so there is no artifact to index and nothing a
            # repoint could aim at. The two obligations below are exempt; the
            # indexed-but-absent and mismatch blockers still apply, because a
            # finding that DOES name an engagement artifact must name a real one.
            source_bound = _source_bound_evidence(
                row, snapshot_statuses.get(slug, "not_applicable")
            )

            if evidence_artifact_id is not None:
                linked_evidence_artifact = artifact_rows_by_id.get(int(evidence_artifact_id))
                if linked_evidence_artifact is not None and not bool(linked_evidence_artifact.get("present")):
                    blockers.append(_item(
                        "finding_evidence_missing_artifact",
                        # Wording matters here: this fires against real
                        # evidence directories and captures. "Restore the
                        # file" reads as an instruction to recreate or
                        # overwrite it, which would destroy the evidence the
                        # finding rests on. Say VERIFY first, and never
                        # imply re-authoring.
                        f"finding {slug} evidence artifact id={evidence_artifact_id} "
                            f"({linked_evidence_artifact.get('relative_path', '')!r}) is indexed but the "
                            f"index last saw nothing at that path. VERIFY the path first — do NOT recreate "
                            f"or overwrite anything there. If the evidence IS present, re-index it with "
                            f"`vigil assess artifact register {linked_evidence_artifact.get('relative_path', '')} --finding {slug}` "
                            f"(the index accepts a directory; a final submission export needs one file). If it genuinely moved, repoint "
                            f"the finding via "
                            f"`vigil assess finding update {slug} --evidence-ref <relative-path>`.",
                        slug=slug,
                        title=row.get("title", ""),
                    ))
                    continue

            if not evidence_ref and source_bound:
                continue
            if not evidence_ref:
                blockers.append(_item(
                    "finding_missing_evidence_ref",
                    f"active/reportable finding {slug} has no evidence_ref. "
                        f"Fix with `vigil assess finding update {slug} --evidence-ref <relative-path>` "
                        "after writing the evidence artifact to disk.",
                    slug=slug,
                    title=row.get("title", ""),
                ))
                continue
            indexed_evidence_ref = _normalize_report_evidence_ref(engagement_root, evidence_ref)
            indexed_artifact_id = artifact_ids_by_path.get(indexed_evidence_ref)
            artifact = (
                artifact_rows_by_id.get(indexed_artifact_id)
                if indexed_artifact_id is not None
                else None
            )
            if artifact is None and source_bound:
                continue
            if artifact is None:
                blockers.append(_item(
                    "finding_evidence_unindexed",
                    f"finding {slug} evidence_ref={evidence_ref!r} is not in the artifact index. "
                        f"Fix with `vigil assess artifact register {indexed_evidence_ref} --finding {slug}`.",
                    slug=slug,
                    title=row.get("title", ""),
                ))
            elif not bool(artifact.get("present")):
                blockers.append(_item(
                    "finding_evidence_missing_artifact",
                    # See the wording note on the sibling blocker above:
                    # never phrase this as "restore the file", which invites
                    # overwriting live evidence.
                    f"finding {slug} evidence_ref={evidence_ref!r} is indexed but the index "
                        f"last saw nothing at that path. VERIFY the path first — do NOT recreate or "
                        f"overwrite anything there. If the evidence IS present, re-index it with "
                        f"`vigil assess artifact register {indexed_evidence_ref} --finding {slug}` "
                        f"(the index accepts a directory; a final submission export needs one file). If it genuinely moved, repoint "
                        f"the finding via "
                        f"`vigil assess finding update {slug} --evidence-ref <relative-path>`.",
                    slug=slug,
                    title=row.get("title", ""),
                ))
            elif (
                linked_evidence_artifact is not None
                and int(linked_evidence_artifact.get("id") or 0) != int(artifact.get("id") or 0)
            ):
                blockers.append(_item(
                    "finding_evidence_artifact_mismatch",
                    f"finding {slug} evidence_ref={evidence_ref!r} resolves to artifact "
                        f"id={artifact.get('id')}, but evidence_artifact_id points to "
                        f"id={evidence_artifact_id} ({linked_evidence_artifact.get('relative_path', '')!r}). "
                        f"Refresh the finding link with "
                        f"`vigil assess finding update {slug} --evidence-ref {indexed_evidence_ref}`.",
                    slug=slug,
                    title=row.get("title", ""),
                ))

        # Only STEP links represent the ordered attack path and must each resolve
        # to a reportable finding slug. The schema legitimately permits
        # evidence/access/credential links (relation != 'step'); those attach
        # supporting context, not path steps, so they must NOT be flagged as
        # unlinked finding-steps. No verb removes a chain link (a record-chain
        # re-record adds or updates links and never drops one), so a step whose
        # finding was later killed or merged is stated as an advisory rather
        # than a blocker nothing could clear.
        chain_links = connection.execute(
            """
            SELECT chains.chain_key, links.entity_kind, links.entity_ref,
                findings.status AS finding_status,
                findings.verification_status AS finding_verification_status,
                merged.slug AS merged_into_slug
            FROM assessment_attack_chain_links AS links
            JOIN assessment_attack_chains AS chains ON chains.id = links.chain_id
            LEFT JOIN assessment_findings AS findings
              ON findings.engagement_id = links.engagement_id
             AND findings.slug = links.entity_ref
            LEFT JOIN assessment_findings AS merged
              ON merged.id = findings.merged_into_finding_id
            WHERE links.engagement_id = ?
              AND links.relation = 'step'
            """,
            (engagement_id,),
        ).fetchall()
        no_link_removal = (
            "a step cannot be taken off a chain (`vigil assess record-chain` adds or "
            "updates links and never drops one)"
        )
        for link in chain_links:
            if str(link["entity_kind"]) != "finding":
                blockers.append(_item(
                    "chain_step_not_finding_linked",
                    f"chain step entity_kind={link['entity_kind']} must link to a "
                        "finding slug; read the chain with `vigil assess chain list`. "
                        f"Re-recording the chain does not clear this: {no_link_removal}.",
                    chain_key=link["chain_key"],
                ))
                continue
            entity_ref = str(link["entity_ref"] or "")
            if entity_ref and entity_ref in candidate_slugs:
                continue
            finding_status = str(link["finding_status"] or "")
            if entity_ref and finding_status in {"false_positive", "merged"}:
                merged_into = str(link["merged_into_slug"] or "")
                if finding_status == "merged":
                    retired = (
                        f"was merged into {merged_into}" if merged_into else "was merged"
                    )
                    follow_up = (
                        f"; its claim now lives in {merged_into}, so if the chain "
                        f"depends on it, re-record the chain naming {merged_into} as a step"
                        if merged_into else ""
                    )
                else:
                    retired = "was killed (false_positive)"
                    follow_up = ""
                advisories.append(_item(
                    "chain_step_finding_retired",
                    f"chain {link['chain_key']} step {entity_ref} {retired}. It is not a "
                        "report section, so the chain names it by reference; confirm the "
                        "chain's path still holds without it (`vigil assess chain list`)"
                        f"{follow_up}. Not a report blocker: {no_link_removal}.",
                    chain_key=link["chain_key"],
                    slug=entity_ref,
                    workflow_status=finding_status,
                    merged_into_slug=merged_into or None,
                ))
                continue
            if entity_ref and finding_status:
                state = (
                    f" (workflow_status={finding_status}, verification_status="
                    f"{link['finding_verification_status']})"
                )
                remedy = (
                    f"read it with `vigil assess finding get {entity_ref}` and verify or "
                    "promote it. A step whose finding is killed (false_positive) or merged "
                    "is reported as an advisory instead"
                )
            else:
                state = " (no finding in this engagement has that slug)"
                remedy = "read the chain with `vigil assess chain list`"
            blockers.append(_item(
                "chain_step_missing_finding",
                f"finding step {entity_ref or '<empty>'} is not reportable{state}; "
                    f"{remedy}. Re-recording the chain does not clear this: "
                    f"{no_link_removal}.",
                chain_key=link["chain_key"],
                slug=entity_ref or None,
            ))

        handoff_rows = connection.execute(
            """
            SELECT agent_id, finding_slugs_json
            FROM assessment_dispatch_handoffs
            WHERE engagement_id = ? AND finding_slugs_json IS NOT NULL
            """,
            (engagement_id,),
        ).fetchall()
        known_slugs = {
            str(row["slug"])
            for row in connection.execute(
                "SELECT slug FROM assessment_findings WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
        }
        for handoff in handoff_rows:
            try:
                handoff_slugs = json.loads(handoff["finding_slugs_json"] or "[]")
            except json.JSONDecodeError:
                handoff_slugs = []
            if not isinstance(handoff_slugs, list):
                continue
            missing = [str(slug) for slug in handoff_slugs if str(slug) not in known_slugs]
            if missing:
                blockers.append(_item(
                    "handoff_unknown_finding",
                    f"handoff references {len(missing)} finding slug(s) not present in "
                        f"the backend; read the handoff with `vigil assess agent get "
                        f"{handoff['agent_id']}` and record the findings with `vigil "
                        "assess finding record`, or have the dispatch submit a "
                        "corrected handoff with `vigil assess agent handoff`",
                    agent_id=handoff["agent_id"],
                    slugs=missing,
                ))

        stale_ready = connection.execute(
            """
            SELECT dispatches.id, dispatches.agent_id, dispatches.agent_role,
                   handoffs.handoff_status
            FROM assessment_dispatches AS dispatches
            JOIN assessment_dispatch_handoffs AS handoffs
              ON handoffs.engagement_id = dispatches.engagement_id
             AND handoffs.agent_id = dispatches.agent_id
            WHERE dispatches.engagement_id = ?
              AND dispatches.status = 'in-progress'
              AND handoffs.handoff_status IN ('ready', 'blocked')
            """,
            (engagement_id,),
        ).fetchall()
        for row in stale_ready:
            advisories.append(_item(
                "stale_dispatch_ready_handoff",
                f"{row['agent_role']} dispatch {row['agent_id']} has a "
                    f"{row['handoff_status']!r} handoff but is still in-progress. "
                    f"Close with `{agent_close_command(str(row['agent_id']), int(row['id']))}` "
                    "or bulk-close ready/blocked stales with "
                    "`vigil assess agent reconcile-stale`.",
                agent_id=row["agent_id"],
            ))

    # W3 — WEB coverage/grading gate (BLOCK-WITH-OVERRIDE, web/both only). These
    # do NOT fire on code or blue engagements. Both are non-bypassable at the
    # POST /report-export mode=final edge (report_export inherits this readiness)
    # and at the transition report/complete precondition; --force is the global
    # escape.
    if is_web:
        # (1) uncovered_high_route_hosts — an in-scope real-app host (recorded
        # routes, or an API/auth/GraphQL surface) that no verified or blocked
        # finding, tested-clean host verdict, or completeness deferral clears
        # (ADR 0011).
        for row in web_uncovered_high_route_hosts(engagement_id):
            host = str(row.get("host", ""))
            blockers.append(_item(
                "uncovered_high_route_hosts",
                _uncovered_host_detail(row),
                host=host,
                route_count=int(row.get("route_count", 0)),
                classified_by=row.get("classified_by"),
                unverified_finding_slugs=list(row.get("unverified_finding_slugs") or []),
                host_verdicts_not_clearing=list(row.get("host_verdicts_not_clearing") or []),
            ))

        # (2) unreviewed_findings — any critical/high/medium finding still
        # verification_status='unreviewed' (ANY auth_context), status not in
        # (merged, false_positive). The existing finding_verification_status
        # blocker only catches reportable-status candidates; this also catches
        # draft / non-reportable findings that have never been graded.
        with _common.get_connection() as connection:
            unreviewed_rows = connection.execute(
                """
                SELECT slug, title, severity, auth_context
                FROM assessment_findings
                WHERE engagement_id = ?
                  AND lower(severity) IN ('critical', 'high', 'medium')
                  AND verification_status = 'unreviewed'
                  AND status NOT IN ('merged', 'false_positive')
                  AND merged_into_finding_id IS NULL
                ORDER BY id DESC
                """,
                (engagement_id,),
            ).fetchall()
        # One item per ungraded finding: a reportable one is otherwise also a
        # ``finding_verification_status`` blocker, and this gate's item is the
        # one that says how to grade it.
        unreviewed_slugs = {str(row["slug"] or "") for row in unreviewed_rows}
        blockers[:] = [
            item for item in blockers
            if not (
                item.get("kind") == "finding_verification_status"
                and item.get("verification_status") == "unreviewed"
                and str(item.get("slug") or "") in unreviewed_slugs
            )
        ]
        for row in unreviewed_rows:
            slug = str(row["slug"] or "")
            blockers.append(_item(
                "unreviewed_findings",
                f"finding {slug} (severity={row['severity']}) is verification_status="
                    f"'unreviewed' and must be graded before the final report. Grade it with "
                    f"`vigil assess finding verify {slug} --status confirmed|downgraded|disputed "
                    f"--reason ...` (records a verification verdict).",
                slug=slug,
                title=str(row["title"] or ""),
                # ``severity`` on a readiness item names its gating class, so
                # the finding's own band travels under its own key.
                finding_severity=str(row["severity"] or ""),
                auth_context=str(row["auth_context"] or ""),
            ))

    # ── Submission-axis integrity, and the two backlogs nothing surfaced ──
    #
    # ``submission_status`` is orthogonal to ``workflow_status`` and no readiness
    # gate reads it, which is precisely why a withdrawn-but-still-reported finding
    # kept looking filable. Blocking on the CONTRADICTION is the honest fix: a
    # withdrawal that silently re-banded the finding would move an axis the
    # operator did not ask to move.
    with _common.get_connection() as connection:
        submission_rows = connection.execute(
            """
            SELECT slug, title, status, submission_status, submission_ref,
                   verification_status, details_json, notes
            FROM assessment_findings
            WHERE engagement_id = ?
              AND merged_into_finding_id IS NULL
            ORDER BY id ASC
            """,
            (engagement_id,),
        ).fetchall()
    for row in submission_rows:
        slug = str(row["slug"] or "")
        title = str(row["title"] or "")
        submission_status = str(row["submission_status"] or "none")
        if submission_status == "withdrawn" and str(row["status"] or "") == "reported":
            blockers.append(_item(
                "finding_withdrawn_but_reported",
                f"finding {slug} was withdrawn from the program but is still "
                    "workflow_status='reported', so the report still claims it. "
                    f"Move the workflow axis too: `vigil assess finding update {slug} "
                    "--status draft --reason 'withdrawn from program'`.",
                slug=slug,
                title=title,
            ))
        if submission_status != "none" and not str(row["submission_ref"] or "").strip():
            advisories.append(_item(
                "finding_submission_ref_missing",
                f"finding {slug} carries submission_status='{submission_status}' "
                    "with no submission_ref, so it cannot be joined back to the "
                    f"external report. Backfill it: `vigil assess finding update {slug} "
                    "--submission-ref <program-id> --submission-platform <platform>`.",
                slug=slug,
                title=title,
            ))
        row_details = _json_object(row["details_json"])
        if len(str(row["notes"] or "")) > FINDING_NOTES_MAX_LENGTH:
            advisories.append(_item(
                "finding_notes_over_cap",
                f"finding {slug} notes are {len(str(row['notes'] or ''))} characters, "
                    f"past the {FINDING_NOTES_MAX_LENGTH}-character append cap, so the "
                    "next checkpoint append will be refused. Rewrite them down to "
                    f"a summary with `vigil assess finding update {slug} "
                    "--notes-replace --notes '<summary>' --expected-row-version <n>` "
                    "— the prior text is kept on the transition ledger.",
                slug=slug,
                title=title,
            ))
        # A kill that names a settling test nobody ran is a real backlog item, and
        # ``false_positive`` findings are dropped from every report projection, so
        # without this it vanishes entirely. ADVISORY, never a blocker: the kill
        # itself is legitimate; what is missing is the follow-up.
        if str(row["verification_status"] or "") == "false_positive":
            followup = row_details.get("required_followup")
            if isinstance(followup, list) and any(
                isinstance(item, str) and item.strip() for item in followup
            ):
                blocked_items = ", ".join(
                    str(item).strip()
                    for item in followup
                    if isinstance(item, str) and item.strip()
                )
                advisories.append(_item(
                    "killed_finding_settling_test_outstanding",
                    f"killed finding {slug} names a settling test that was never "
                        f"run: {blocked_items.rstrip('.')}. If the experiment could not start, "
                        "`--status blocked` keeps it visible instead. If nothing is owed "
                        "after all, remove details.required_followup by sending the complete "
                        "details object without it: `vigil assess finding update "
                        f"{slug} --details-replace --details-inline '<details without "
                        "required_followup>' --expected-row-version <n>` (a details merge "
                        "cannot remove a key).",
                    slug=slug,
                    title=title,
                ))

    # A reportable finding with no root_cause_key has no mechanical duplicate
    # signal at all — the estate's only collision surface is that string.
    for row in candidates:
        if not str(row.get("root_cause_key", "") or "").strip():
            advisories.append(_item(
                "finding_root_cause_key_missing",
                "reportable finding carries no root_cause_key, so duplicate "
                    "detection has nothing to key on for it",
                slug=str(row.get("slug", "")),
                title=str(row.get("title", "")),
            ))

    payload = {
        "ready": len(blockers) == 0,
        "blocker_count": len(blockers),
        "blockers": [_gated(item, "block") for item in blockers],
        "advisories": [_gated(item, "advisory") for item in advisories],
        "advisory_count": len(advisories),
        "coverage": coverage,
        # Served standing, not a readiness blocker: the `complete` edge gates on it.
        "report_qc": report_qc_state(engagement_id),
    }
    return payload

def _as_string_list(value: Any) -> list[str]:
    """Coerce a details field that *should* be a string list into one.

    Agents occasionally record ``steps_to_reproduce`` as a single string (a
    numbered multi-step block) instead of a list. Downstream report renderers
    iterate it with ``.forEach`` / ``.join``; a raw string would crash them, so
    normalize here: a list keeps its (stringified, non-empty) items, a non-empty
    string becomes a one-element list (content preserved), anything else is ``[]``.
    """
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    if isinstance(value, str) and value.strip():
        return [value]
    return []


def _report_record(record: dict[str, Any], report_id: str) -> dict[str, Any]:
    item = dict(record)
    details = _json_object(item.get("details"))
    item["report_id"] = report_id
    # The waiver behind the verdict, projected to the top level beside
    # ``verification_status`` because that field alone cannot tell a
    # dispatch-verified `downgraded` from one the operator reached on their own
    # out-of-snapshot evidence. ADR 0043 lets the operator weaken this gate over
    # their own engagement; delivering the result as indistinguishable from
    # proof is the laundering that permission does not extend to. The WHOLE
    # stamp travels — ``intel_id`` and ``reason`` are what make the verdict
    # legible — and ``None`` is the ordinary case.
    item["operator_authority"] = operator_authority_stamp(item.get("provenance"))
    item["cvss_vector"] = details.get("cvss_vector", "")
    item["cvss_score"] = (
        details.get("cvss_score")
        if details.get("cvss_score") is not None
        else _vector_score(details)
    )
    item["remediation"] = details.get("remediation", "")
    item["steps_to_reproduce"] = _as_string_list(details.get("steps_to_reproduce"))
    # The command-run ids behind those steps, projected alongside them so a report
    # renderer can show what backs each reproduction without re-parsing details.
    item["repro_runs"] = _as_string_list(details.get("repro_runs"))
    item["cwe_id"] = details.get("cwe_id", "")
    item["owasp_category"] = details.get("owasp_category", "")
    item["impact"] = details.get("impact", item.get("summary", ""))
    item["evidence_detail"] = details.get("evidence", "")
    item["entry_point"] = details.get("entry_point", "")
    item["sink"] = details.get("sink", "")
    item["poc_code"] = details.get("poc_code", "")
    raw_req = details.get("poc_request")
    item["poc_request"] = raw_req if isinstance(raw_req, dict) else None
    raw_resp = details.get("poc_response")
    item["poc_response"] = raw_resp if isinstance(raw_resp, dict) else None
    raw_refs = details.get("references", [])
    item["references"] = raw_refs if isinstance(raw_refs, list) else []
    return item

def _report_finding_records(engagement_id: int, *, mode: str = "draft") -> list[dict[str, Any]]:
    rows = _report_candidate_records(engagement_id)
    if mode == "draft":
        # Both report projections contain only verification-reportable statuses.
        # There is no chain_required bypass — a held finding is never
        # report-durable. Also drop
        # ``workflow_status == "draft"`` findings: readiness blocks them until
        # triage closes, while both report projections intentionally omit unresolved
        # work so a renderer cannot mistake it for report-durable content.
        rows = [
            row
            for row in rows
            if row.get("verification_status") in {"confirmed", "downgraded"}
            and row.get("workflow_status") != "draft"
        ]
    elif mode == "final":
        rows = [
            row
            for row in rows
            if row.get("workflow_status") in {"active", "blocked", "exploited", "contained", "eradicated", "recovered", "reported"}
            and row.get("verification_status") in {"confirmed", "downgraded"}
        ]
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"unsupported report mode: {mode}")

    rows.sort(
        key=lambda row: (
            {
                "critical": 0,
                "high": 1,
                "medium": 2,
                "low": 3,
                "info": 4,
            }.get(str(row.get("severity", "")), 5),
            {
                "exploited": 0,
                "contained": 1,
                "eradicated": 2,
                "recovered": 3,
                "active": 4,
                "reported": 5,
                "blocked": 6,
                "draft": 7,
            }.get(str(row.get("workflow_status", "")), 5),
            -int(row.get("id", 0)),
        )
    )
    return [_report_record(row, f"{idx:03d}") for idx, row in enumerate(rows, start=1)]

def list_report_findings(engagement_id: int, *, mode: str = "draft") -> list[dict[str, Any]]:
    """Return findings formatted for report generation.

    Excludes merged and false-positive findings, orders by severity (critical
    first), and extracts structured fields from the ``details`` object so
    the report-writer has them at the top level without manual JSON parsing:
    CVSS, remediation, steps_to_reproduce, repro_runs, CWE, OWASP, impact,
    evidence, entry_point, sink, poc_code, poc_request, poc_response, and
    references.
    """
    return _report_finding_records(engagement_id, mode=mode)

def list_report_finding_groups(engagement_id: int, *, mode: str = "draft") -> dict[str, Any]:
    records = _report_finding_records(engagement_id, mode=mode)
    by_slug = {str(record.get("slug", "")): record for record in records if record.get("slug")}
    with _common.get_connection() as connection:
        rows = connection.execute(
            """
            SELECT links.*, findings.slug AS finding_slug
            FROM assessment_finding_links AS links
            JOIN assessment_findings AS findings ON findings.id = links.finding_id
            WHERE links.engagement_id = ?
              AND links.link_kind = ?
              AND links.target_kind = 'finding'
              AND links.retired_at IS NULL
            """,
            (engagement_id, ROOT_CAUSE_LINK_KIND),
        ).fetchall()
    groups: dict[str, dict[str, Any]] = {}
    linked_siblings: set[str] = set()
    for row in rows:
        link = dict(row)
        sibling_slug = str(link.get("finding_slug", "") or "")
        root_slug = str(link.get("target_ref", "") or "")
        sibling = by_slug.get(sibling_slug)
        root = by_slug.get(root_slug)
        if sibling is None or root is None:
            continue
        sibling_record = dict(sibling)
        sibling_record.update(_root_cause_link_metadata(link))
        group = groups.setdefault(
            root_slug,
            {
                "root": root,
                "siblings": [],
                "sibling_count": 0,
                "residual_path_count": 0,
                "highest_severity": root.get("severity", "info"),
            },
        )
        group["siblings"].append(sibling_record)
        linked_siblings.add(sibling_slug)

    for group in groups.values():
        siblings = group["siblings"]
        siblings.sort(
            key=lambda item: (
                item.get("sibling_order") if item.get("sibling_order") is not None else 999999,
                -SEVERITY_RANK.get(str(item.get("severity", "info")), 0),
                str(item.get("slug", "")),
            )
        )
        group["sibling_count"] = len(siblings)
        group["residual_path_count"] = sum(
            1 for item in siblings if item.get("root_cause_effect") == "eliminates_attack_path"
        )
        severities = [str(group["root"].get("severity", "info"))] + [str(item.get("severity", "info")) for item in siblings]
        group["highest_severity"] = max(severities, key=lambda sev: SEVERITY_RANK.get(sev, 0))

    groups_list = sorted(
        groups.values(),
        key=lambda group: (
            -SEVERITY_RANK.get(str(group.get("highest_severity", "info")), 0),
            str(group["root"].get("report_id", "")),
        ),
    )
    grouped_roots = {str(group["root"].get("slug", "")) for group in groups_list}
    standalone = [
        record for record in records
        if str(record.get("slug", "")) not in linked_siblings
        and str(record.get("slug", "")) not in grouped_roots
    ]
    return {
        "mode": mode,
        "groups": groups_list,
        "standalone": standalone,
        "group_count": len(groups_list),
        "standalone_count": len(standalone),
        "finding_count": len(records),
    }
